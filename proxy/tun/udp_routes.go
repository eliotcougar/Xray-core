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

type udpAlias struct {
	key     udpFlowKey
	conn    *udpConn
	expires time.Time
}

type udpConeKey struct {
	src            net.Destination
	uid            int
	rule, outbound string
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
	udpAliasLimit   = 16384
	udpAliasTTL     = time.Minute
	udpPendingLimit = 4096
	udpPendingQueue = 128
	udpQueueBytes   = 64 << 20
)

// udpRoutes is used by the TUN inbound. Embedded network stacks continue
// using the source-only table for their own connection handlers.
type udpRoutes struct {
	mu         sync.Mutex
	flows      map[udpFlowKey]*udpConn
	cones      map[udpConeKey]*udpConn
	aliases    map[udpFlowKey]*list.Element
	aliasOrder list.List // earliest expiry first
	pending    int
	revision   uint64
	closed     bool
	queued     atomic.Int64
	policy     func() (revision uint64, checkOwner bool)
	owner      func(net.Destination, net.Destination) *session.SocketProcess
	owners     udpOwnerChecks
}

func newUDPRoutes(dispatcher routing.Dispatcher) *udpRoutes {
	policy := func() (uint64, bool) { return 0, true }
	if d, ok := dispatcher.(interface{ UDPRoutePolicy() (uint64, bool) }); ok {
		policy = d.UDPRoutePolicy
	}
	u := &udpRoutes{
		flows:   make(map[udpFlowKey]*udpConn),
		cones:   make(map[udpConeKey]*udpConn),
		aliases: make(map[udpFlowKey]*list.Element),
		policy:  policy,
		owners:  newUDPOwnerChecks(),
	}
	if runtime.GOOS == "android" {
		u.owner = androidUDPOwner
	}
	return u
}

func (u *udpRoutes) packet(h *udpConnectionHandler, src, dst net.Destination, b *buf.Buffer) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		b.Release()
		return
	}
	revision, checkOwner := u.policy()
	if revision != u.revision {
		u.discardPendingOwnerChecks()
		for _, c := range u.flows {
			u.remove(c)
		}
		u.revision = revision
	}
	key := udpFlowKey{src, dst}
	if checkOwner && u.owner != nil {
		u.enqueueOwnerCheck(h, udpIngress{key, revision, b})
		return
	}
	u.forward(h, key, b, nil)
}

// forward runs with mu held and takes ownership of b.
func (u *udpRoutes) forward(h *udpConnectionHandler, key udpFlowKey, b *buf.Buffer, owner *session.SocketProcess) {
	c := u.flows[key]
	if entry := u.aliases[key]; entry != nil {
		alias := entry.Value.(udpAlias)
		if time.Now().Before(alias.expires) {
			c = alias.conn
		} else {
			u.removeAlias(entry)
		}
	}
	if c != nil && owner != nil && socketUID(c.route.owner) != socketUID(owner) {
		u.remove(c)
		c = nil
	}
	if c == nil {
		if len(u.flows) >= udpFlowLimit || u.pending >= udpPendingLimit {
			b.Release()
			return
		}
		queue := newPacketQueue(udpPendingQueue)
		queue.budget = &u.queued
		if !queue.push(b) {
			b.Release()
			return
		}
		c = &udpConn{handler: h, src: key.src, dst: key.dst, queue: queue,
			route: udpRouteState{pending: true, revision: u.revision, owner: owner}}
		u.flows[key] = c
		u.pending++
		go h.handleConnection(c, key.dst)
		return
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
	return c.handler.routes.lookupOwner(udpFlowKey{c.src, c.dst})
}

func (c *udpConn) routeActive() bool {
	if routes := c.handler.routes; routes != nil {
		revision, _ := routes.policy()
		return c.route.revision == revision && !c.route.retired.Load()
	}
	return true
}

func (c *udpConn) readPacket() (*buf.Buffer, bool) {
	routes := c.handler.routes
	if routes == nil {
		return c.queue.pop()
	}
	for {
		b, ok := c.queue.pop()
		if !ok {
			return nil, false
		}
		active, permitted := routes.packetBelongsTo(c, b.UDP)
		if permitted {
			if uid := socketUID(c.route.owner); uid >= 0 {
				// A queued datagram can outlive the original Android socket.
				// Keep the platform lookup outside the route table lock.
				current := socketUID(routes.lookupOwner(udpFlowKey{c.src, *b.UDP}))
				active, permitted = routes.packetBelongsTo(c, b.UDP)
				permitted = permitted && current == uid
			}
			if permitted {
				return b, true
			}
		}
		b.Release()
		if !active {
			return nil, false
		}
	}
}

func (u *udpRoutes) packetBelongsTo(c *udpConn, destination *net.Destination) (active, permitted bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if !c.routeActive() || u.flows[udpFlowKey{c.src, c.dst}] != c {
		return false, false
	}
	if c.route.pending || destination == nil {
		return true, false
	}
	if *destination == c.dst {
		return true, true
	}
	if entry := c.route.aliases[*destination]; entry != nil {
		return true, time.Now().Before(entry.Value.(udpAlias).expires)
	}
	return true, false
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
	cone := udpConeKey{src: c.src, rule: rule, outbound: out.Tag,
		family: out.Target.Address.Family(), mode: mode}
	if owner := session.InboundFromContext(ctx).Process; owner != nil {
		cone.uid = socketUID(owner)
		if cone.uid < 0 {
			return true
		}
	}
	if active := u.cones[cone]; active != nil {
		c.queue.moveTo(active.queue)
		delete(u.flows, key)
		u.addAlias(key, active)
		return false
	}
	c.route.cone = cone
	u.cones[cone] = c
	return true
}

func (u *udpRoutes) addAlias(key udpFlowKey, conn *udpConn) {
	now := time.Now()
	for entry := u.aliasOrder.Front(); entry != nil; entry = u.aliasOrder.Front() {
		if len(u.aliases) < udpAliasLimit && now.Before(entry.Value.(udpAlias).expires) {
			break
		}
		u.removeAlias(entry)
	}
	entry := u.aliasOrder.PushBack(udpAlias{key, conn, now.Add(udpAliasTTL)})
	u.aliases[key] = entry
	if conn.route.aliases == nil {
		conn.route.aliases = make(map[net.Destination]*list.Element)
	}
	conn.route.aliases[key.dst] = entry
}

func (u *udpRoutes) removeAlias(entry *list.Element) {
	alias := entry.Value.(udpAlias)
	delete(u.aliases, alias.key)
	delete(alias.conn.route.aliases, alias.key.dst)
	u.aliasOrder.Remove(entry)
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
	for _, alias := range c.route.aliases {
		u.removeAlias(alias)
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
	if u.closed {
		return
	}
	u.closed = true
	u.closeOwnerChecks()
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
		if q.budget != nil {
			q.budget.Add(-int64(packet.Cap()))
		}
		if to == nil || !to.push(packet) {
			packet.Release()
		}
	}
}
