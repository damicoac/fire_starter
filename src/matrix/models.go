package matrix

// Phase represents a professional red team engagement phase
type Phase string

const (
	PhasePreEngagement         Phase = "pre-engagement"
	PhaseReconnaissance        Phase = "reconnaissance"
	PhaseScanning              Phase = "scanning-enumeration"
	PhaseVulnerabilityAnalysis Phase = "vulnerability-analysis"
	PhaseExploitation          Phase = "exploitation"
	PhasePostExploitation      Phase = "post-exploitation"
	PhaseReporting             Phase = "reporting"
)

// IsValidPhase reports whether the given phase name matches a defined
// engagement phase. Used to hard-fail on catalog drift at startup.
func IsValidPhase(phase string) bool {
	switch Phase(phase) {
	case PhasePreEngagement, PhaseReconnaissance, PhaseScanning,
		PhaseVulnerabilityAnalysis, PhaseExploitation, PhasePostExploitation,
		PhaseReporting:
		return true
	}
	return false
}

// PhaseRank maps an engagement phase to its ordinal position in the
// lifecycle (PreEngagement=0 … Reporting=6); unknown or empty phases rank 0.
// Must stay aligned with the constant order above; NextPhase moves between
// adjacent ranks.
func PhaseRank(p Phase) int {
	switch p {
	case PhaseReconnaissance:
		return 1
	case PhaseScanning:
		return 2
	case PhaseVulnerabilityAnalysis:
		return 3
	case PhaseExploitation:
		return 4
	case PhasePostExploitation:
		return 5
	case PhaseReporting:
		return 6
	default: // PhasePreEngagement, unknown, empty
		return 0
	}
}

func NextPhase(current Phase) Phase {
	switch current {
	case PhasePreEngagement:
		return PhaseReconnaissance
	case PhaseReconnaissance:
		return PhaseScanning
	case PhaseScanning:
		return PhaseVulnerabilityAnalysis
	case PhaseVulnerabilityAnalysis:
		return PhaseExploitation
	case PhaseExploitation:
		return PhasePostExploitation
	case PhasePostExploitation:
		return PhaseReporting
	default:
		return PhaseReporting
	}
}
