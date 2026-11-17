package freedom

import (
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"golang.org/x/sys/unix"
)

func readFullUDP(conn net.PacketConn) (*buf.Buffer, net.Addr, error) {
	udp, ok := conn.(*net.UDPConn)
	if !ok {
		return readUDP(conn, buf.NewWithSize(maxUDPDatagram), maxUDPDatagram)
	}
	raw, err := udp.SyscallConn()
	if err != nil {
		return nil, nil, err
	}
	// PacketReader is the only receiver. Peek the datagram size before
	// allocating so an idle Android socket holds no large receive buffer.
	var size int
	var peekErr error
	if err := raw.Read(func(fd uintptr) bool {
		for {
			size, _, _, _, peekErr = unix.Recvmsg(int(fd), nil, nil, unix.MSG_PEEK|unix.MSG_TRUNC)
			if peekErr != unix.EINTR {
				return peekErr != unix.EAGAIN
			}
		}
	}); err != nil {
		return nil, nil, err
	}
	if peekErr != nil {
		return nil, nil, peekErr
	}
	return readUDP(udp, buf.NewWithSize(int32(size)), int32(size))
}
