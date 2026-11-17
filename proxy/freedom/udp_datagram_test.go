package freedom

import (
	"bytes"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
)

func TestDirectTUNKeepsWholeUDPDatagram(t *testing.T) {
	listen := func() *net.UDPConn {
		t.Helper()
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.LocalHostIP.IP()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	receiver, sender := listen(), listen()
	peer := sender.LocalAddr().(*net.UDPAddr)
	conn := &net.PacketConnWrapper{PacketConn: receiver, Dest: peer}
	reader := NewPacketReader(conn, &Handler{}, nil, net.Destination{}, net.DestinationFromAddr(peer)).(*PacketReader)
	reader.fullDatagrams = true
	if err := receiver.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{0, 64, buf.Size, 12000, 65507, 64} {
		payload := bytes.Repeat([]byte{0x75}, size)
		if _, err := sender.WriteToUDP(payload, receiver.LocalAddr().(*net.UDPAddr)); err != nil {
			t.Fatal(err)
		}
		mb, err := reader.ReadMultiBuffer()
		if err != nil {
			t.Fatalf("read %d bytes: %v", size, err)
		}
		ok := len(mb) == 1 && bytes.Equal(mb[0].Bytes(), payload) && *mb[0].UDP == net.DestinationFromAddr(peer)
		buf.ReleaseMulti(mb)
		if !ok {
			t.Fatalf("datagram of %d bytes or its reply address was altered", size)
		}
	}
}
