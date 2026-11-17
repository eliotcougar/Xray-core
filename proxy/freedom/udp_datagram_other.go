//go:build !linux

package freedom

import (
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
)

func readFullUDP(conn net.PacketConn) (*buf.Buffer, net.Addr, error) {
	return readUDP(conn, buf.NewWithSize(maxUDPDatagram), maxUDPDatagram)
}
