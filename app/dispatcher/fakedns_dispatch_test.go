package dispatcher

import (
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

type syntheticAddressPool struct {
	dns.FakeDNSEngineRev0
	address net.Address
}

func (p syntheticAddressPool) IsIPInIPPool(address net.Address) bool { return address == p.address }

func TestUnresolvedFakeDNSDestinationStopsBeforeRouting(t *testing.T) {
	target := net.UDPDestination(net.ParseAddress("198.18.0.10"), 443)
	pool := syntheticAddressPool{address: target.Address}
	sniffing := session.SniffingRequest{Enabled: true, OverrideDestinationForProtocol: []string{"fakedns"}}
	ctx := session.ContextWithContent(t.Context(), &session.Content{SniffingRequest: sniffing})
	uplink, write := pipe.New()
	downlink, reply := pipe.New()

	d := &DefaultDispatcher{fdns: pool}
	d.routedDispatch(ctx, &transport.Link{Reader: uplink, Writer: reply}, target)
	if err := write.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte{1})}); err == nil {
		t.Fatal("the rejected destination's uplink is still open")
	}
	if data, err := downlink.ReadMultiBufferTimeout(time.Second); err == nil || err == buf.ErrReadTimeout {
		buf.ReleaseMulti(data)
		t.Fatal("the rejected destination's downlink is still open")
	}
	if unresolvedFakeDNS(pool, sniffing, net.DomainAddress("recovered.example")) {
		t.Fatal("the recovered domain was rejected")
	}
	sniffing.Enabled = false
	if unresolvedFakeDNS(pool, sniffing, target.Address) {
		t.Fatal("the destination was rejected with FakeDNS recovery disabled")
	}
}
