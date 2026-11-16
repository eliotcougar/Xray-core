package tun

import (
	"context"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/dns/fakedns"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/transport"
)

type udpTestOutbounds struct {
	outbound.Manager
	handlers map[string]*udpTestOutbound
}

func (m udpTestOutbounds) GetHandler(tag string) outbound.Handler { return m.handlers[tag] }
func (m udpTestOutbounds) GetDefaultHandler() outbound.Handler    { return m.handlers["direct"] }

type udpTestPolicy struct{ policy.Manager }

func (udpTestPolicy) ForLevel(uint32) policy.Session { return policy.Session{} }

type udpTestDelivery struct {
	tag, payload        string
	destination, target net.Destination
	association         uint64
}

type udpTestOutbound struct {
	outbound.Handler
	tag        string
	next       *atomic.Uint64
	deliveries chan<- udpTestDelivery
}

func (h *udpTestOutbound) Tag() string { return h.tag }

func (h *udpTestOutbound) Dispatch(ctx context.Context, link *transport.Link) {
	id := h.next.Add(1)
	target := session.OutboundsFromContext(ctx)[0].Target
	for {
		packets, err := link.Reader.ReadMultiBuffer()
		for _, packet := range packets {
			h.deliveries <- udpTestDelivery{h.tag, string(packet.Bytes()), *packet.UDP, target, id}
			packet.Release()
		}
		if err != nil {
			return
		}
	}
}

func TestUDPDispatchKeepsAssociationsWithinRoute(t *testing.T) {
	if runtime.GOOS == "android" {
		t.Skip("synthetic packets have no Android socket owner")
	}
	const fakeDomain = "udp.example"
	instance := new(core.Instance)
	ctx := context.WithValue(t.Context(), core.XrayKey(1), instance)
	fake, err := fakedns.NewFakeDNSHolder()
	if err != nil {
		t.Fatal(err)
	}
	defer fake.Close()
	if err := instance.AddFeature(fake); err != nil {
		t.Fatal(err)
	}
	fakeIP := fake.GetFakeIPForDomain(fakeDomain)[0]
	domains, err := geodata.ParseDomainRules([]string{"full:" + fakeDomain}, geodata.Domain_Full)
	if err != nil {
		t.Fatal(err)
	}

	var next atomic.Uint64
	deliveries := make(chan udpTestDelivery, 8)
	om := udpTestOutbounds{handlers: make(map[string]*udpTestOutbound)}
	for _, tag := range []string{"direct", "dns", "fake"} {
		om.handlers[tag] = &udpTestOutbound{tag: tag, next: &next, deliveries: deliveries}
	}
	r := new(router.Router)
	if err := r.Init(ctx, &router.Config{Rule: []*router.RoutingRule{
		{TargetTag: &router.RoutingRule_Tag{Tag: "fake"}, Domain: domains},
		{TargetTag: &router.RoutingRule_Tag{Tag: "dns"}, PortList: &net.PortList{Range: []*net.PortRange{{From: 53, To: 53}}}},
	}}, nil, om, nil); err != nil {
		t.Fatal(err)
	}
	d := new(dispatcher.DefaultDispatcher)
	if err := d.Init(&dispatcher.Config{}, om, r, udpTestPolicy{}, nil); err != nil {
		t.Fatal(err)
	}
	h := &Handler{ctx: ctx, config: &Config{}, dispatcher: d, tag: "tun",
		sniffingRequest: session.SniffingRequest{Enabled: true, OverrideDestinationForProtocol: []string{"fakedns"}}}
	s, err := NewStack(ctx, StackOptions{MTU: 1500}, h)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	src := net.UDPDestination(net.ParseAddress("10.90.0.1"), 53001)
	deliver := func(address net.Address, port net.Port, tag string) udpTestDelivery {
		t.Helper()
		dst := net.UDPDestination(address, port)
		const payload = "keep this datagram through sniffing"
		s.(*stack).udp.HandlePacket(src, dst, buf.FromBytes([]byte(payload)))
		select {
		case result := <-deliveries:
			if result.tag != tag || result.destination != dst || result.payload != payload {
				t.Fatalf("UDP to %v delivered as %+v, want %s", dst, result, tag)
			}
			return result
		case <-time.After(3 * time.Second):
			t.Fatalf("no UDP delivery to %v", dst)
			return udpTestDelivery{}
		}
	}

	ip := net.ParseAddress("192.0.2.1")
	first := deliver(ip, 443, "direct")
	if dns := deliver(ip, 53, "dns"); dns.association == first.association {
		t.Fatal("different route inherited the first association")
	}
	if same := deliver(ip, 444, "direct"); same.association != first.association {
		t.Fatal("same route lost its FullCone association")
	}
	a := deliver(fakeIP, 445, "fake")
	b := deliver(fakeIP, 446, "fake")
	if a.association == b.association || a.target.Address.String() != fakeDomain || b.target.Address.String() != fakeDomain {
		t.Fatalf("FakeDNS targets were not dispatched separately: %+v and %+v", a, b)
	}
}
