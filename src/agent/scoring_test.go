package agent

import (
	"testing"

	"fire_starter/src/matrix"
)

// TestCanCompleteTargetEfficiencyReconGate pins the A5 contract: efficiency
// mode may skip a target only after recon completed — a target still in the
// reconnaissance phase can never be completed turn-1, with or without
// efficiency mode, while post-recon efficiency targets complete as before.
func TestCanCompleteTargetEfficiencyReconGate(t *testing.T) {
	reconSnapshot := matrix.KnowledgeSnapshot{
		TargetPhases: map[string]matrix.Phase{"t": matrix.PhaseReconnaissance},
	}
	exploitSnapshot := matrix.KnowledgeSnapshot{
		TargetPhases:       map[string]matrix.Phase{"t": matrix.PhaseExploitation},
		VulnerabilityCount: 0,
	}
	reportingSnapshot := matrix.KnowledgeSnapshot{
		TargetPhases: map[string]matrix.Phase{"t": matrix.PhaseReporting},
	}

	// Efficiency + recon phase: must NOT complete.
	ok, reason := canCompleteTarget(reconSnapshot, "t", true)
	if ok {
		t.Fatalf("efficiency mode completed a recon-phase target: %q", reason)
	}

	// Efficiency + post-recon phase: completes early as before.
	ok, reason = canCompleteTarget(exploitSnapshot, "t", true)
	if !ok {
		t.Fatalf("efficiency mode refused a post-recon target: %q", reason)
	}
	if reason != "efficiency mode: recon complete, skipping remaining phases" {
		t.Errorf("efficiency skip reason = %q", reason)
	}

	// Reporting phase completes regardless of efficiency mode.
	if ok, _ = canCompleteTarget(reportingSnapshot, "t", true); !ok {
		t.Error("reporting-phase target must complete in efficiency mode")
	}
	if ok, _ = canCompleteTarget(reportingSnapshot, "t", false); !ok {
		t.Error("reporting-phase target must complete without efficiency mode")
	}

	// Non-efficiency mode is unchanged: recon target with no findings stays
	// open, while the pre-existing post-recon early-exit rule still applies.
	ok, _ = canCompleteTarget(reconSnapshot, "t", false)
	if ok {
		t.Error("non-efficiency recon-phase target must not complete")
	}
	ok, reason = canCompleteTarget(exploitSnapshot, "t", false)
	if !ok {
		t.Fatalf("non-efficiency post-recon target must keep the existing early-exit rule: %q", reason)
	}

	// Per-target gate: findings on a different target must not block this
	// target's early exit, while findings on the target itself must block it
	// even after recon completed.
	otherTargetVulns := matrix.KnowledgeSnapshot{
		TargetPhases:              map[string]matrix.Phase{"t": matrix.PhaseExploitation},
		TargetVulnerabilityCounts: map[string]int{"other.example.com": 3},
		VulnerabilityCount:        3,
	}
	ok, reason = canCompleteTarget(otherTargetVulns, "t", false)
	if !ok {
		t.Fatalf("findings on another target must not block this target's early exit: %q", reason)
	}
	if reason != "no vulnerabilities found on this target and target completed recon, early exit allowed" {
		t.Errorf("per-target early-exit reason = %q", reason)
	}

	ownVulns := matrix.KnowledgeSnapshot{
		TargetPhases:              map[string]matrix.Phase{"t": matrix.PhaseExploitation},
		TargetVulnerabilityCounts: map[string]int{"t": 2},
		VulnerabilityCount:        2,
	}
	ok, reason = canCompleteTarget(ownVulns, "t", false)
	if ok {
		t.Fatal("findings on the target itself must block post-recon early exit")
	}
	if reason != "vulnerabilities found on this target; must exhaust target before completing" {
		t.Errorf("per-target block reason = %q", reason)
	}

	// A recon-phase target with its own findings stays open as before.
	ownVulnsRecon := matrix.KnowledgeSnapshot{
		TargetPhases:              map[string]matrix.Phase{"t": matrix.PhaseReconnaissance},
		TargetVulnerabilityCounts: map[string]int{"t": 2},
	}
	if ok, _ = canCompleteTarget(ownVulnsRecon, "t", false); ok {
		t.Error("recon-phase target with own findings must not complete")
	}
}
