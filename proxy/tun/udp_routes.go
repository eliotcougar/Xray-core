package tun

import (
	"container/list"
	"context"
	"io"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
)

type udpFlowKey struct {
	src, dst net.Destination
}

type udpConeKey struct {
	src            net.Destination
	uid            int
	rule, outbound string
	revision       uint64
	family         net.AddressFamily
	mode           session.UDPFullConeMode
}

type udpRouteState struct {
	cone     udpConeKey
	aliases  map[net.Destination]*list.Element
	cancel   context.CancelFunc
	pending  bool
	revision uint64
	owner    *session.SocketProcess
	retired  atomic.Bool
}

const (
	udpFlowLimit    = 16384
	udpPendingLimit = 4096
	udpPendingQueue = 128
)

// udpRoutes is used by the TUN inbound. Embedded network stacks continue
// using the source-only table for their own connection handlers.
type udpRoutes struct {
	mu      sync.Mutex
	flows   map[udpFlowKey]*udpConn
	cones   map[udpConeKey]*udpConn
	aliases list.List // least recently used alias first
	pending int
	closed  bool
	policy  func() (revision uint64, checkOwner bool)
	owner   func(net.Destination, net.Destination) *session.SocketProcess
}

func newUDPRoutes(dispatcher routing.Dispatcher) *udpRoutes {
	policy := func() (uint64, bool) { return 0, true }
	if d, ok := dispatcher.(interface{ UDPRoutePolicy() (uint64, bool) }); ok {
		policy = d.UDPRoutePolicy
	}
	return &udpRoutes{
		flows:  make(map[udpFlowKey]*udpConn),
		cones:  make(map[udpConeKey]*udpConn),
		policy: policy,
		owner:  androidUDPOwner,
	}
}

func (u *udpRoutes) packet(h *udpConnectionHandler, src, dst net.Destination, b *buf.Buffer) {
	key := udpFlowKey{src, dst}
	revision, checkOwner := u.policy()
	var owner *session.SocketProcess
	// The same tuple can be reused immediately by a different app. When a
	// route can match the owner, validate it before accepting each packet.
	if checkOwner {
		owner = u.owner(src, dst)
	}

	u.mu.Lock()
	defer u.mu.Unlock()
	if current, _ := u.policy(); revision != current {
		// This datagram arrived while the routing policy was changing.
		b.Release()
		return
	}
	c := u.flows[key]
	if c != nil && (c.route.revision != revision || owner != nil && socketUID(c.route.owner) != socketUID(owner)) {
		u.remove(c)
		c = nil
	}
	if c == nil {
		if u.closed || u.pending >= udpPendingLimit {
			b.Release()
			return
		}
		if len(u.flows) >= udpFlowLimit {
			oldest := u.aliases.Front()
			if oldest == nil {
				b.Release()
				return
			}
			// Evict a cached decision, leaving its shared socket alive.
			oldKey := oldest.Value.(udpFlowKey)
			delete(u.flows[oldKey].route.aliases, oldKey.dst)
			delete(u.flows, oldKey)
			u.aliases.Remove(oldest)
		}
		c = &udpConn{handler: h, src: src, dst: dst, queue: newPacketQueue(udpPendingQueue),
			route: udpRouteState{pending: true, revision: revision, owner: owner}}
		u.flows[key] = c
		u.pending++
		go h.handleConnection(c, dst)
	} else if alias := c.route.aliases[dst]; alias != nil {
		u.aliases.MoveToBack(alias)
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

func androidUDPOwner(src, dst net.Destination) *session.SocketProcess {
	if runtime.GOOS != "android" {
		return nil
	}
	// FakeDNS and sniffing can replace the routed destination. Android needs
	// the tuple as it appeared on the VPN interface.
	id, name, path, err := net.FindProcess("udp", src.Address.String(), uint16(src.Port), dst.Address.String(), uint16(dst.Port))
	return &session.SocketProcess{ID: id, Name: name, Path: path, Err: err}
}

func socketUID(owner *session.SocketProcess) int {
	if owner == nil || owner.Err != nil || owner.ID < 0 {
		return -1
	}
	return owner.ID
}

func (c *udpConn) socketOwner() *session.SocketProcess {
	if c.route.owner != nil {
		return c.route.owner
	}
	return c.handler.routes.owner(c.src, c.dst)
}

func (c *udpConn) canReply() bool {
	if routes := c.handler.routes; routes != nil {
		revision, _ := routes.policy()
		return c.route.revision == revision && !c.route.retired.Load()
	}
	return true
}

func (c *udpConn) routeDispatch(ctx context.Context) *session.TUNUDPDispatch {
	count := 0
	return &session.TUNUDPDispatch{
		Peek: func(b *buf.Buffer, timeout time.Duration) error {
			count++
			return c.queue.peek(ctx, b, count, timeout)
		},
		Bind: func(ctx context.Context, rule string, mode session.UDPFullConeMode) bool {
			return c.handler.routes.bind(c, ctx, rule, mode)
		},
	}
}

func (u *udpRoutes) bind(c *udpConn, ctx context.Context, rule string, mode session.UDPFullConeMode) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	key := udpFlowKey{c.src, c.dst}
	revision, _ := u.policy()
	if u.flows[key] != c || c.route.revision != revision || ctx.Err() != nil {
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
	if mode == session.UDPFullConeNone || out.Target != out.OriginalTarget {
		return true
	}
	cone := udpConeKey{src: c.src, rule: rule, outbound: out.Tag, revision: revision,
		family: out.Target.Address.Family(), mode: mode}
	if owner := session.InboundFromContext(ctx).Process; owner != nil {
		cone.uid = socketUID(owner)
		if cone.uid < 0 {
			return true
		}
	}
	if active := u.cones[cone]; active != nil {
		c.queue.moveTo(active.queue)
		u.flows[key] = active
		if active.route.aliases == nil {
			active.route.aliases = make(map[net.Destination]*list.Element)
		}
		active.route.aliases[c.dst] = u.aliases.PushBack(key)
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
	c.route.retired.Store(true)
	delete(u.flows, key)
	for dst, alias := range c.route.aliases {
		delete(u.flows, udpFlowKey{c.src, dst})
		u.aliases.Remove(alias)
	}
	c.route.aliases = nil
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
