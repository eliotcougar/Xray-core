package multiplex

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
)

func TestXUDPAssociationKeyScopesTargetAndAuthenticatedInbound(t *testing.T) {
	user := &protocol.MemoryUser{Email: "first"}
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Tag: "test", User: user})
	meta := FrameMetadata{GlobalID: [8]byte{1}, Target: net.UDPDestination(net.LocalHostIP, 53)}
	original := associationKey(ctx, &meta)
	meta.Target.Port = 443
	if associationKey(ctx, &meta) == original {
		t.Fatal("different targets have the same key")
	}
	meta.Target.Port = 53
	for _, inbound := range []*session.Inbound{
		{Tag: "other", User: user},
		{Tag: "test", User: &protocol.MemoryUser{Email: "second"}},
	} {
		if associationKey(session.ContextWithInbound(context.Background(), inbound), &meta) == original {
			t.Fatal("different authenticated inbounds have the same key")
		}
	}
}
