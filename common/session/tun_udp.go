package session

import (
	"context"
	"time"

	"github.com/xtls/xray-core/common/buf"
)

// TUNUDPDispatch lets the TUN inbound retain its queued datagrams during
// sniffing, then reuse a compatible association after routing has selected
// the actual outbound.
type TUNUDPDispatch struct {
	Peek func(*buf.Buffer, time.Duration) error
	Bind func(context.Context, string) bool
}

type tunUDPDispatchKey struct{}

func ContextWithTUNUDPDispatch(ctx context.Context, flow *TUNUDPDispatch) context.Context {
	return context.WithValue(ctx, tunUDPDispatchKey{}, flow)
}

func TUNUDPDispatchFromContext(ctx context.Context) *TUNUDPDispatch {
	flow, _ := ctx.Value(tunUDPDispatchKey{}).(*TUNUDPDispatch)
	return flow
}
