package tun

import (
	"sync/atomic"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/session"
)

const udpOwnerWorkers = 8

type udpIngress struct {
	key      udpFlowKey
	revision uint64
	packet   *buf.Buffer
}

type udpOwnerChecks struct {
	lanes [udpOwnerWorkers]chan udpIngress
	slots chan struct{}
	done  chan struct{}
}

func newUDPOwnerChecks() udpOwnerChecks {
	return udpOwnerChecks{slots: make(chan struct{}, udpOwnerWorkers), done: make(chan struct{})}
}

// A lane serializes the packets from a local port while unrelated traffic can
// continue through the TUN reader. The lane never blocks that reader.
func (u *udpRoutes) enqueueOwnerCheck(h *udpConnectionHandler, job udpIngress) {
	if !reserveUDPBytes(&u.queued, job.packet) {
		job.packet.Release()
		return
	}
	lane := &u.owners.lanes[int(job.key.src.Port)%udpOwnerWorkers]
	if *lane == nil {
		*lane = make(chan udpIngress, udpPendingQueue)
		go u.checkIngressOwners(h, *lane)
	}
	select {
	case *lane <- job:
	default:
		u.queued.Add(-int64(job.packet.Cap()))
		job.packet.Release()
	}
}

func (u *udpRoutes) checkIngressOwners(h *udpConnectionHandler, jobs <-chan udpIngress) {
	for job := range jobs {
		var owner *session.SocketProcess
		if revision, _ := u.policy(); job.revision == revision {
			owner = u.lookupOwner(job.key)
		}
		u.mu.Lock()
		u.queued.Add(-int64(job.packet.Cap()))
		if revision, _ := u.policy(); !u.closed && owner != nil && job.revision == revision && job.revision == u.revision {
			u.forward(h, job.key, job.packet, owner)
		} else {
			job.packet.Release()
		}
		u.mu.Unlock()
	}
}

func (u *udpRoutes) lookupOwner(key udpFlowKey) *session.SocketProcess {
	if u.owner == nil {
		return nil
	}
	select {
	case <-u.owners.done:
		return nil
	case u.owners.slots <- struct{}{}:
	}
	defer func() { <-u.owners.slots }()
	select {
	case <-u.owners.done:
		return nil
	default:
		return u.owner(key.src, key.dst)
	}
}

func (u *udpRoutes) closeOwnerChecks() {
	close(u.owners.done)
	u.discardPendingOwnerChecks()
	for _, lane := range u.owners.lanes {
		if lane != nil {
			close(lane)
		}
	}
}

func (u *udpRoutes) discardPendingOwnerChecks() {
	for _, lane := range u.owners.lanes {
		for len(lane) != 0 {
			select {
			case job := <-lane:
				u.queued.Add(-int64(job.packet.Cap()))
				job.packet.Release()
			default:
			}
		}
	}
}

func reserveUDPBytes(budget *atomic.Int64, b *buf.Buffer) bool {
	size := int64(b.Cap())
	if budget.Add(size) <= udpQueueBytes {
		return true
	}
	budget.Add(-size)
	return false
}
