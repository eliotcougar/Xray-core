package core

import (
	"testing"

	"github.com/xtls/xray-core/app/observatory"
	"github.com/xtls/xray-core/app/observatory/burst"
)

func TestObservatoriesPreserveRoutingSelection(t *testing.T) {
	s := new(Instance)
	first, second := new(observatory.Observer), new(burst.Observer)
	s.Observatory = second
	s.AddComponents(first, second)
	all := s.Observatories()
	if len(all) != 2 || all[0] != first || all[1] != second {
		t.Fatal("expected both observers in startup order")
	}
	all[0] = nil
	if s.Observatory != second || s.Observatories()[0] != first {
		t.Fatal("snapshot changed the runtime observers")
	}
}
