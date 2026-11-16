package outbound

import (
	"testing"

	"github.com/xtls/xray-core/common/mux"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/proxy"
)

type packetOutbound struct{ proxy.Outbound }

func (packetOutbound) SupportsUDPFullCone(net.Destination) bool { return true }

func TestUDPFullConeModeHonorsUDP443Policy(t *testing.T) {
	h := &Handler{mux: &mux.ClientManager{Enabled: true}, proxy: packetOutbound{}}
	ip := net.ParseAddress("192.0.2.1")
	for _, tt := range []struct {
		policy string
		port   net.Port
		want   session.UDPFullConeMode
	}{
		{"reject", 444, session.UDPFullConeMux},
		{"reject", 443, session.UDPFullConeNone},
		{"skip", 443, session.UDPFullConeNative},
		{"allow", 443, session.UDPFullConeMux},
	} {
		h.udp443 = tt.policy
		if got := h.UDPFullConeMode(net.UDPDestination(ip, tt.port)); got != tt.want {
			t.Errorf("UDP/%d with %q: association mode %v, want %v", tt.port, tt.policy, got, tt.want)
		}
	}
}
