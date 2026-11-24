package pipe

import (
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/signal/done"
)

// Reader is a buf.Reader that reads content from a pipe.
type Reader struct {
	pipe *pipe
}

// ReadMultiBuffer implements buf.Reader.
func (r *Reader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	return r.pipe.readMultiBuffer(nil)
}

// ReadMultiBufferUntil stops this read without closing or draining the pipe.
func (r *Reader) ReadMultiBufferUntil(stop <-chan struct{}) (buf.MultiBuffer, error) {
	packets, err := r.pipe.readMultiBuffer(stop)
	select {
	case <-stop:
		// Relay a wake the detached reader may have received just before stopping.
		r.pipe.readSignal.Signal()
	default:
	}
	return packets, err
}

// Detach makes the handoff atomic with dequeue. A previously dequeued buffer
// belongs to the old reader; the replacement owns any unread buffers.
func (r *Reader) Detach(stop *done.Instance) {
	r.pipe.Lock()
	defer r.pipe.Unlock()
	_ = stop.Close()
}

// ReadMultiBufferTimeout reads content from a pipe within the given duration, or returns buf.ErrTimeout otherwise.
func (r *Reader) ReadMultiBufferTimeout(d time.Duration) (buf.MultiBuffer, error) {
	return r.pipe.ReadMultiBufferTimeout(d)
}

// Interrupt implements common.Interruptible.
func (r *Reader) Interrupt() {
	r.pipe.Interrupt()
}

// ReturnAnError makes ReadMultiBuffer return an error, only once.
func (r *Reader) ReturnAnError(err error) {
	r.pipe.errChan <- err
}

// Recover catches an error set by ReturnAnError, if exists.
func (r *Reader) Recover() (err error) {
	select {
	case err = <-r.pipe.errChan:
	default:
	}
	return
}
