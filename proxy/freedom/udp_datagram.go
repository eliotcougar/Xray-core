package freedom

import (
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
)

const maxUDPDatagram = 1 << 16

func readUDP(conn net.PacketConn, b *buf.Buffer, size int32) (*buf.Buffer, net.Addr, error) {
	n, peer, err := conn.ReadFrom(b.Extend(size))
	if err != nil {
		b.Release()
		return nil, nil, err
	}
	b.Resize(0, int32(n))
	return b, peer, nil
}
