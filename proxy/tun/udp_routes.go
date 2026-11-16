package tun

import (
	"context"
	"io"
	"runtime"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

type udpFlowKey struct {
	src, dst net.Destination
}

type udpConeKey struct {
	src            net.Destination
	uid            int
	rule, outbound string
}

type udpRouteState struct {
	cone    udpConeKey
	aliases []net.Destination
	cancel  context.CancelFunc
	pending bool
}

const (
	udpFlowLimit    = 16384
	udpPendingLimit = 4096
	udpPendingQueue = 128
)

// udpRoutes is used by the TUN inbound. Embedded network stacks continue
// using the source-only table for their own connection handlers.
type udpRoutes struct {
	mu      sync.RWMutex
	flows   map[udpFlowKey]*udpConn
	cones   map[udpConeKey]*udpConn
	pending int
	closed  bool
}

func newUDPRoutes() *udpRoutes {
	return &udpRoutes{
		flows: make(map[udpFlowKey]*udpConn),
		cones: make(map[udpConeKey]*udpConn),
	}
}

func (u *udpRoutes) packet(h *udpConnectionHandler, src, dst net.Destination, b *buf.Buffer) {
	key := udpFlowKey{src, dst}
	u.mu.RLock()
	if c := u.flows[key]; c != nil {
		if !c.queue.push(b) {
			b.Release()
		}
		u.mu.RUnlock()
		return
	}
	u.mu.RUnlock()

	u.mu.Lock()
	defer u.mu.Unlock()
	c := u.flows[key]
	if c == nil {
		if u.closed || len(u.flows) >= udpFlowLimit || u.pending >= udpPendingLimit {
			b.Release()
			return
		}
		c = &udpConn{handler: h, src: src, dst: dst, queue: newPacketQueue(udpPendingQueue),
			route: udpRouteState{pending: true}}
		u.flows[key] = c
		u.pending++
		go h.handleConnection(c, dst)
	}
	if !c.queue.push(b) {
		b.Release()
	}
}

func (u *udpRoutes) track(c *udpConn, cancel context.CancelFunc) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.flows[udpFlowKey{c.src, c.dst}] != c {
		return false
	}
	c.route.cancel = cancel
	return true
}

func (c *udpConn) socketOwner() *session.SocketProcess {
	if runtime.GOOS != "android" {
		return nil
	}
	// FakeDNS and sniffing can replace the routed destination. Android needs
	// the tuple as it appeared on the VPN interface.
	id, name, path, err := net.FindProcess("udp", c.src.Address.String(), uint16(c.src.Port),
		c.dst.Address.String(), uint16(c.dst.Port))
	return &session.SocketProcess{ID: id, Name: name, Path: path, Err: err}
}

func (c *udpConn) routeDispatch(ctx context.Context) *session.TUNUDPDispatch {
	count := 0
	return &session.TUNUDPDispatch{
		Peek: func(b *buf.Buffer, timeout time.Duration) error {
			count++
			return c.queue.peek(ctx, b, count, timeout)
		},
		Bind: func(ctx context.Context, rule string) bool {
			return c.handler.routes.bind(c, ctx, rule)
		},
	}
}

func (u *udpRoutes) bind(c *udpConn, ctx context.Context, rule string) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	key := udpFlowKey{c.src, c.dst}
	if u.flows[key] != c || ctx.Err() != nil {
		return false
	}
	u.pending--
	c.route.pending = false
	c.queue.mu.Lock()
	c.queue.limit = udpQueueLimit
	c.queue.mu.Unlock()

	outbounds := session.OutboundsFromContext(ctx)
	out := outbounds[len(outbounds)-1]
	// A rewritten target needs its own reverse mapping on the TUN side.
	if out.Target != out.OriginalTarget {
		return true
	}
	cone := udpConeKey{src: c.src, rule: rule, outbound: out.Tag}
	if owner := session.InboundFromContext(ctx).Process; owner != nil {
		if owner.Err != nil || owner.ID < 0 {
			return true
		}
		cone.uid = owner.ID
	}
	if active := u.cones[cone]; active != nil {
		c.queue.moveTo(active.queue)
		u.flows[key] = active
		active.route.aliases = append(active.route.aliases, c.dst)
		return false
	}
	c.route.cone = cone
	u.cones[cone] = c
	return true
}

func (u *udpRoutes) finish(c *udpConn) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.remove(c)
}

func (u *udpRoutes) remove(c *udpConn) {
	key := udpFlowKey{c.src, c.dst}
	if u.flows[key] != c {
		return
	}
	delete(u.flows, key)
	for _, dst := range c.route.aliases {
		delete(u.flows, udpFlowKey{c.src, dst})
	}
	if u.cones[c.route.cone] == c {
		delete(u.cones, c.route.cone)
	}
	if c.route.pending {
		u.pending--
	}
	if c.route.cancel != nil {
		c.route.cancel()
	}
	c.queue.moveTo(nil)
}

func (u *udpRoutes) close() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.closed = true
	for _, c := range u.flows {
		u.remove(c)
	}
}

// peek uses the sniffing budget without taking packets from the flow's queue.
func (q *packetQueue) peek(ctx context.Context, b *buf.Buffer, count int, timeout time.Duration) error {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		q.mu.Lock()
		if q.closed {
			q.mu.Unlock()
			return io.EOF
		}
		if len(q.items) >= count || timeout <= 0 {
			b.Clear()
			p := b.Extend(b.Cap())
			n := 0
			for _, packet := range q.items[:min(count, len(q.items))] {
				n += copy(p[n:], packet.Bytes())
				if n == len(p) {
					break
				}
			}
			b.Resize(0, int32(n))
			q.mu.Unlock()
			return nil
		}
		q.mu.Unlock()
		select {
		case <-q.notify:
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			timeout = 0
		}
	}
}

// moveTo transfers ownership of queued packets before the route table points
// this destination at its shared queue.
func (q *packetQueue) moveTo(to *packetQueue) {
	q.mu.Lock()
	packets := q.items
	q.items = nil
	if !q.closed {
		q.closed = true
		close(q.notify)
	}
	q.mu.Unlock()
	for _, packet := range packets {
		if to == nil || !to.push(packet) {
			packet.Release()
		}
	}
}
