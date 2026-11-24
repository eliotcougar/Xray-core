package tun

import (
	"context"
	"io"
	"strconv"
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
func (h *udpTestOutbound) UDPFullConeMode(d net.Destination) session.UDPFullConeMode {
	switch d.Port {
	case 447, 448:
		return session.UDPFullConeNone
	case 450, 451:
		return session.UDPFullConeMux
	}
	return session.UDPFullConeNative
}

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
		{TargetTag: &router.RoutingRule_Tag{Tag: "dns"}, Process: []string{"2000"}, PortList: &net.PortList{Range: []*net.PortRange{{From: 449, To: 449}}}},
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
	var uid atomic.Int32
	uid.Store(2000)
	s.(*stack).udp.routes.owner = func(net.Destination, net.Destination) *session.SocketProcess {
		id := int(uid.Load())
		return &session.SocketProcess{ID: id, Name: strconv.Itoa(id)}
	}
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
	if a, b := deliver(ip, 447, "direct"), deliver(ip, 448, "direct"); a.association == first.association || a.association == b.association {
		t.Fatal("fixed-target UDP links were shared")
	}
	if a, b := deliver(ip, 450, "direct"), deliver(ip, 451, "direct"); a.association == first.association || a.association != b.association {
		t.Fatal("compatible packet links did not share a separate mapping")
	}
	a := deliver(fakeIP, 445, "fake")
	b := deliver(fakeIP, 446, "fake")
	if a.association == b.association || a.target.Address.String() != fakeDomain || b.target.Address.String() != fakeDomain {
		t.Fatalf("FakeDNS targets were not dispatched separately: %+v and %+v", a, b)
	}
	owner := deliver(ip, 449, "dns")
	uid.Store(10001)
	if next := deliver(ip, 449, "direct"); next.association == owner.association {
		t.Fatal("a reused tuple inherited the previous owner's association")
	}
	if err := r.ReloadRules(&router.Config{Rule: []*router.RoutingRule{
		{TargetTag: &router.RoutingRule_Tag{Tag: "dns"}, Networks: []net.Network{net.Network_UDP}},
	}}, false); err != nil {
		t.Fatal(err)
	}
	deliver(ip, 444, "dns") // The same tuple was previously an alias of the direct route.
}

func TestUDPDestinationAliasesYieldToNewFlows(t *testing.T) {
	var h *udpConnectionHandler
	bound := make(chan *udpConn, 1)
	h = newUdpConnectionHandler(func(conn net.Conn, dst net.Destination) {
		c := conn.(*udpConn)
		ctx := session.ContextWithInbound(t.Context(), &session.Inbound{})
		ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{OriginalTarget: dst, Target: dst, Tag: "direct"}})
		if h.routes.bind(c, ctx, "udp", session.UDPFullConeNative) {
			bound <- c
		} else {
			bound <- nil
		}
	}, nil)
	h.routes = newUDPRoutes(nil)
	h.routes.owner = nil
	defer h.routes.close()
	src := net.UDPDestination(net.ParseAddress("10.8.0.2"), 36000)
	ip := net.ParseAddress("192.0.2.3")
	send := func(src net.Destination, port net.Port) *udpConn {
		t.Helper()
		h.HandlePacket(src, net.UDPDestination(ip, port), buf.FromBytes([]byte{1}))
		select {
		case c := <-bound:
			return c
		case <-time.After(3 * time.Second):
			t.Fatal("new UDP tuple was not admitted")
			return nil
		}
	}
	primary := send(src, 1)
	if primary == nil {
		t.Fatal("missing initial association")
	}
	for i := 2; i <= udpAliasLimit+2; i++ {
		if send(src, net.Port(i)) != nil {
			t.Fatal("compatible destination opened a new socket")
		}
		packets, err := primary.ReadMultiBuffer()
		buf.ReleaseMulti(packets)
		if err != nil {
			t.Fatal(err)
		}
	}
	other := net.UDPDestination(src.Address, src.Port+1)
	if send(other, 53) == nil {
		t.Fatal("an unrelated DNS flow was rejected")
	}
	if send(src, 2) != nil {
		t.Fatal("evicting a cold alias closed its shared socket")
	}
	expired := udpFlowKey{src, net.UDPDestination(ip, 4)}
	h.routes.mu.Lock()
	entry := h.routes.aliases[expired]
	alias := entry.Value.(udpAlias)
	alias.expires = time.Now().Add(-time.Second)
	entry.Value = alias
	h.routes.mu.Unlock()
	if send(src, 4) != nil {
		t.Fatal("the expired alias did not rejoin the existing socket")
	}
}

func TestUDPOwnerCheckKeepsTUNReaderFree(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	ready := make(chan *udpConn, 1)
	h := newUdpConnectionHandler(func(conn net.Conn, _ net.Destination) { ready <- conn.(*udpConn) }, nil)
	h.routes = newUDPRoutes(nil)
	defer h.routes.close()
	h.routes.owner = func(src, _ net.Destination) *session.SocketProcess {
		if src.Port == 4200 {
			close(entered)
			<-release
		}
		return &session.SocketProcess{ID: 2000}
	}
	dst := net.UDPDestination(net.ParseAddress("192.0.2.4"), 443)
	src := net.UDPDestination(net.ParseAddress("10.8.0.2"), 4200)
	h.HandlePacket(src, dst, buf.FromBytes([]byte{1}))
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("lookup did not start")
	}
	src.Port++
	h.HandlePacket(src, dst, buf.FromBytes([]byte{2}))
	if c := awaitUDPConn(t, ready); c.src != src {
		t.Fatal("unrelated UDP was blocked by the first lookup")
	}
}

func TestUDPDownlinkRejectsPreviousOwnerBeforeUplink(t *testing.T) {
	var uid atomic.Int32
	uid.Store(2000)
	ready := make(chan *udpConn, 1)
	var replies int
	h := newUdpConnectionHandler(func(conn net.Conn, _ net.Destination) { ready <- conn.(*udpConn) },
		func([]byte, net.Destination, net.Destination) error { replies++; return nil })
	h.routes = newUDPRoutes(nil)
	defer h.routes.close()
	h.routes.owner = func(net.Destination, net.Destination) *session.SocketProcess {
		return &session.SocketProcess{ID: int(uid.Load())}
	}
	src := net.UDPDestination(net.ParseAddress("10.8.0.2"), 4200)
	dst := net.UDPDestination(net.ParseAddress("192.0.2.4"), 443)
	h.HandlePacket(src, dst, buf.FromBytes([]byte{1}))
	old := awaitUDPConn(t, ready)
	if _, err := old.Write([]byte{1}); err != nil || replies != 1 {
		t.Fatal("the original app did not receive its response")
	}
	uid.Store(10001)
	if _, err := old.Write([]byte{2}); err != nil || replies != 1 {
		t.Fatal("a delayed response reached the new owner")
	}
	h.HandlePacket(src, dst, buf.FromBytes([]byte{3}))
	current := awaitUDPConn(t, ready)
	if _, err := current.Write([]byte{4}); err != nil || replies != 2 {
		t.Fatal("the new owner did not receive its own response")
	}
}

func TestUDPDequeueSkipsExpiredAliasAndReassignedSocket(t *testing.T) {
	bound := make(chan *udpConn, 1)
	var h *udpConnectionHandler
	h = newUdpConnectionHandler(func(conn net.Conn, dst net.Destination) {
		c := conn.(*udpConn)
		ctx := session.ContextWithInbound(t.Context(), &session.Inbound{Process: c.route.owner})
		ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: dst, OriginalTarget: dst, Tag: "direct"}})
		if !h.routes.bind(c, ctx, "direct", session.UDPFullConeNative) {
			c = nil
		}
		bound <- c
	}, nil)
	h.routes = newUDPRoutes(nil)
	t.Cleanup(h.routes.close)
	var reusedUID atomic.Int32
	reusedUID.Store(2000)
	h.routes.owner = func(_, dst net.Destination) *session.SocketProcess {
		if dst.Port == 3 {
			return &session.SocketProcess{ID: int(reusedUID.Load())}
		}
		return &session.SocketProcess{ID: 2000}
	}
	src := net.UDPDestination(net.ParseAddress("10.8.0.2"), 4200)
	dst := net.UDPDestination(net.ParseAddress("192.0.2.4"), 1)
	h.HandlePacket(src, dst, buf.FromBytes([]byte{1}))
	conn := awaitUDPConn(t, bound)
	if conn == nil {
		t.Fatal("the initial destination was not admitted")
	}
	for _, port := range []net.Port{2, 3} {
		dst.Port = port
		h.HandlePacket(src, dst, buf.FromBytes([]byte{byte(port)}))
		if awaitUDPConn(t, bound) != nil {
			t.Fatal("a destination on the same route failed to join the shared UDP flow")
		}
	}
	dst.Port = 2
	h.routes.mu.Lock()
	entry := conn.route.aliases[dst]
	if entry == nil {
		h.routes.mu.Unlock()
		t.Fatal("the second destination was not registered as an alias")
	}
	alias := entry.Value.(udpAlias)
	alias.expires = time.Now().Add(-time.Second)
	entry.Value = alias
	h.routes.mu.Unlock()
	reusedUID.Store(10001)

	last := buf.FromBytes([]byte{4})
	peer := conn.dst
	last.UDP = &peer
	if !conn.queue.push(last) {
		last.Release()
		t.Fatal("could not queue a packet for the still-valid destination")
	}
	got := make(chan []byte, 1)
	go func() {
		first := make([]byte, 1)
		n, _ := conn.Read(first)
		mb, _ := conn.ReadMultiBuffer()
		defer buf.ReleaseMulti(mb)
		if n == 1 && len(mb) == 1 {
			got <- []byte{first[0], mb[0].Byte(0)}
		}
	}()
	select {
	case bytes := <-got:
		if bytes[0] != 1 || bytes[1] != 4 {
			t.Fatalf("dequeued stale destination or ownership: %v", bytes)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the valid destination did not receive its queued packets")
	}
}

func TestUDPRouteRevisionRetiresQueuedAndIdleFlows(t *testing.T) {
	var revision atomic.Uint64
	ready := make(chan *udpConn, 2)
	h := newUdpConnectionHandler(func(conn net.Conn, _ net.Destination) { ready <- conn.(*udpConn) }, nil)
	h.routes = newUDPRoutes(nil)
	defer h.routes.close()
	h.routes.policy = func() (uint64, bool) { return revision.Load(), false }
	src := net.UDPDestination(net.ParseAddress("10.8.0.2"), 4200)
	dst := net.UDPDestination(net.ParseAddress("192.0.2.4"), 443)
	h.HandlePacket(src, dst, buf.FromBytes([]byte{1}))
	queued := awaitUDPConn(t, ready)
	src.Port++
	h.HandlePacket(src, dst, buf.FromBytes([]byte{2}))
	idle := awaitUDPConn(t, ready)
	revision.Add(1)
	if mb, err := queued.ReadMultiBuffer(); err != io.EOF || len(mb) != 0 {
		buf.ReleaseMulti(mb)
		t.Fatal("old queued traffic escaped after the policy changed")
	}
	src.Port++
	h.HandlePacket(src, dst, buf.FromBytes([]byte{3}))
	current := awaitUDPConn(t, ready)
	h.routes.mu.Lock()
	count := len(h.routes.flows)
	h.routes.mu.Unlock()
	if count != 1 || !idle.route.retired.Load() || !current.routeActive() {
		t.Fatalf("expected only the new generation's flow, got %d entries", count)
	}
}

func TestUDPQueueByteBudgetIsSharedAndReleased(t *testing.T) {
	var budget atomic.Int64
	left, right := newPacketQueue(2), newPacketQueue(2)
	left.budget, right.budget = &budget, &budget
	first, second := buf.New(), buf.New()
	budget.Store(udpQueueBytes - int64(first.Cap()))
	if !left.push(first) || right.push(second) {
		t.Fatal("queues did not share the same byte budget")
	}
	left.moveTo(right)
	if budget.Load() != udpQueueBytes {
		t.Fatal("moving a packet changed the reserved bytes")
	}
	got, ok := right.pop()
	if !ok || got != first || !right.push(second) {
		t.Fatal("reading a packet did not free its reservation")
	}
	got.Release()
	right.moveTo(nil)
	if budget.Load() != udpQueueBytes-int64(buf.Size) {
		t.Fatal("discarding a packet did not free its reservation")
	}
}

func awaitUDPConn(t *testing.T, ready <-chan *udpConn) *udpConn {
	t.Helper()
	select {
	case c := <-ready:
		return c
	case <-time.After(3 * time.Second):
		t.Fatal("UDP flow was not admitted")
		return nil
	}
}
