package matrix_test

import (
	"testing"

	"fire_starter/src/matrix"
)

func TestPhaseRank(t *testing.T) {
	cases := []struct {
		phase matrix.Phase
		want  int
	}{
		{matrix.PhasePreEngagement, 0},
		{matrix.PhaseReconnaissance, 1},
		{matrix.PhaseScanning, 2},
		{matrix.PhaseVulnerabilityAnalysis, 3},
		{matrix.PhaseExploitation, 4},
		{matrix.PhasePostExploitation, 5},
		{matrix.PhaseReporting, 6},
		{matrix.Phase(""), 0},
		{matrix.Phase("nonsense"), 0},
	}
	for _, tc := range cases {
		if got := matrix.PhaseRank(tc.phase); got != tc.want {
			t.Errorf("PhaseRank(%q) = %d, want %d", tc.phase, got, tc.want)
		}
	}
}

// The rank must stay aligned with the lifecycle: walking it via NextPhase
// moves to adjacent ranks, so a constant reorder cannot silently desync
// PhaseRank.
func TestPhaseRankAlignedWithNextPhase(t *testing.T) {
	for p := matrix.PhasePreEngagement; p != matrix.PhaseReporting; p = matrix.NextPhase(p) {
		next := matrix.NextPhase(p)
		if matrix.PhaseRank(next) != matrix.PhaseRank(p)+1 {
			t.Fatalf("PhaseRank(%q) -> %q is not adjacent (%d -> %d)", p, next, matrix.PhaseRank(p), matrix.PhaseRank(next))
		}
	}
}
