package matrix

import (
	"testing"
)

// Regression/gate for the FIRE_STARTER_ALLOW_LOOPBACK_TARGET hatch: loopback
// targets stay dropped by default (anti-self-scan guard) and become
// schedulable only under the explicit opt-in.
func TestAddIPLoopbackDroppedByDefaultAllowedByHatch(t *testing.T) {
	kg := NewKnowledgeGraph()
	kg.SetTargetScope([]string{"127.0.0.1"}, "127.0.0.1")
	kg.AddAllowedIP("127.0.0.1")
	kg.AddIP("127.0.0.1")
	if pending := kg.GetPendingTargets(nil); len(pending) != 0 {
		t.Fatalf("loopback IP registered without opt-in: %v", pending)
	}

	kg2 := NewKnowledgeGraph()
	kg2.SetTargetScope([]string{"127.0.0.1"}, "127.0.0.1")
	kg2.AddAllowedIP("127.0.0.1")
	t.Setenv("FIRE_STARTER_ALLOW_LOOPBACK_TARGET", "true")
	kg2.AddIP("127.0.0.1")
	pending := kg2.GetPendingTargets(nil)
	if len(pending) != 1 || pending[0] != "127.0.0.1" {
		t.Fatalf("loopback IP not schedulable under opt-in: %v", pending)
	}
}

func TestAddURLLoopbackHostDroppedByDefaultAllowedByHatch(t *testing.T) {
	kg := NewKnowledgeGraph()
	kg.SetTargetScope([]string{"127.0.0.1"}, "127.0.0.1")
	kg.AddAllowedIP("127.0.0.1")
	kg.AddURL("http://127.0.0.1:8099", "http://127.0.0.1:8099")
	if pending := kg.GetPendingTargets(nil); len(pending) != 0 {
		t.Fatalf("loopback URL registered without opt-in: %v", pending)
	}

	kg2 := NewKnowledgeGraph()
	kg2.SetTargetScope([]string{"127.0.0.1"}, "127.0.0.1")
	kg2.AddAllowedIP("127.0.0.1")
	t.Setenv("FIRE_STARTER_ALLOW_LOOPBACK_TARGET", "1")
	kg2.AddURL("http://127.0.0.1:8099", "http://127.0.0.1:8099")
	pending := kg2.GetPendingTargets(nil)
	if len(pending) != 1 || pending[0] != "127.0.0.1:8099" {
		t.Fatalf("loopback URL not schedulable under opt-in: %v", pending)
	}
}

func TestUnspecifiedAddressesStayDroppedUnderHatch(t *testing.T) {
	t.Setenv("FIRE_STARTER_ALLOW_LOOPBACK_TARGET", "true")

	kg := NewKnowledgeGraph()
	kg.AddIP("0.0.0.0")
	if pending := kg.GetPendingTargets(nil); len(pending) != 0 {
		t.Fatalf("0.0.0.0 registered under opt-in: %v", pending)
	}
}

func TestLoopbackTargetsAllowedEnvValues(t *testing.T) {
	for _, tc := range []struct {
		val  string
		want bool
	}{
		{"true", true}, {"TRUE", true}, {"1", true}, {"yes", true},
		{"false", false}, {"0", false}, {"", false}, {"on", false},
	} {
		t.Setenv("FIRE_STARTER_ALLOW_LOOPBACK_TARGET", tc.val)
		if got := loopbackTargetsAllowed(); got != tc.want {
			t.Fatalf("loopbackTargetsAllowed(%q) = %v, want %v", tc.val, got, tc.want)
		}
	}
}
