package observatory

import (
	"context"

	"google.golang.org/protobuf/proto"
)

type Observatory interface {
	GetObservation(ctx context.Context) (proto.Message, error)
}

type BurstObservatory interface {
	Observatory
	Check(tag []string)
}

// StatefulObservatory carries probe history between instances on the same network.
// RestoreObservation must be called before Start. Only allowed outbound tags are restored.
type StatefulObservatory interface {
	Observatory
	SnapshotObservation() ([]byte, error)
	RestoreObservation(state []byte, allowed []string) error
}
