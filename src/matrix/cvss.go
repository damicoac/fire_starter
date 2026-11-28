// Package matrix — cvss.go implements deterministic CVSS 3.1 base scoring so
// vulnerability severities come from the FIRST specification formula instead
// of free-text LLM output. Pure Go, no external dependencies.
package matrix

import (
	"fmt"
	"math"
	"strings"
)

// CVSSMetrics holds the eight CVSS 3.1 base metrics as their vector-string
// abbreviations (e.g. AV "N", PR "L", S "C").
type CVSSMetrics struct {
	AV string // Attack Vector: N, A, L, P
	AC string // Attack Complexity: L, H
	PR string // Privileges Required: N, L, H
	UI string // User Interaction: N, R
	S  string // Scope: U, C
	C  string // Confidentiality Impact: H, L, N
	I  string // Integrity Impact: H, L, N
	A  string // Availability Impact: H, L, N
}

// cvssVectorWeights are the official CVSS 3.1 metric weights from the FIRST
// specification. Privileges Required depends on Scope, so it is resolved at
// scoring time.
var (
	cvssAVWeights     = map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
	cvssACWeights     = map[string]float64{"L": 0.77, "H": 0.44}
	cvssUIWeights     = map[string]float64{"N": 0.85, "R": 0.62}
	cvssPRUnchanged   = map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	cvssPRChanged     = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.50}
	cvssImpactWeights = map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
)

// cvssMetricValues lists the allowed abbreviations per base metric.
var cvssMetricValues = map[string][]string{
	"AV": {"N", "A", "L", "P"},
	"AC": {"L", "H"},
	"PR": {"N", "L", "H"},
	"UI": {"N", "R"},
	"S":  {"U", "C"},
	"C":  {"H", "L", "N"},
	"I":  {"H", "L", "N"},
	"A":  {"H", "L", "N"},
}

// ParseCVSSVector parses a CVSS 3.1 base vector string (optionally prefixed
// with "CVSS:3.1/") into its metrics. Every base metric must be present
// exactly once; unknown metrics or values are rejected.
func ParseCVSSVector(vector string) (CVSSMetrics, error) {
	v := strings.TrimSpace(vector)
	if v == "" {
		return CVSSMetrics{}, fmt.Errorf("empty CVSS vector")
	}
	parts := strings.Split(v, "/")
	if strings.EqualFold(parts[0], "CVSS:3.1") {
		parts = parts[1:]
	}
	if len(parts) == 0 {
		return CVSSMetrics{}, fmt.Errorf("no CVSS metrics in vector %q", vector)
	}

	seen := map[string]string{}
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			return CVSSMetrics{}, fmt.Errorf("empty CVSS metric in vector %q", vector)
		}
		metric, value, found := strings.Cut(part, ":")
		if !found {
			return CVSSMetrics{}, fmt.Errorf("malformed CVSS metric %q in vector %q", part, vector)
		}
		metric = strings.ToUpper(metric)
		allowed, ok := cvssMetricValues[metric]
		if !ok {
			return CVSSMetrics{}, fmt.Errorf("unknown CVSS metric %q in vector %q", metric, vector)
		}
		if _, dup := seen[metric]; dup {
			return CVSSMetrics{}, fmt.Errorf("duplicate CVSS metric %q in vector %q", metric, vector)
		}
		value = strings.ToUpper(value)
		valid := false
		for _, a := range allowed {
			if a == value {
				valid = true
				break
			}
		}
		if !valid {
			return CVSSMetrics{}, fmt.Errorf("invalid value %q for CVSS metric %q in vector %q", value, metric, vector)
		}
		seen[metric] = value
	}

	for metric := range cvssMetricValues {
		if _, ok := seen[metric]; !ok {
			return CVSSMetrics{}, fmt.Errorf("missing CVSS metric %q in vector %q", metric, vector)
		}
	}
	return CVSSMetrics{
		AV: seen["AV"], AC: seen["AC"], PR: seen["PR"], UI: seen["UI"],
		S: seen["S"], C: seen["C"], I: seen["I"], A: seen["A"],
	}, nil
}

// BaseScore computes the CVSS 3.1 base score for the given metrics using the
// FIRST specification formula, rounded up to one decimal place per the spec.
func BaseScore(metrics CVSSMetrics) float64 {
	avw := cvssAVWeights[metrics.AV]
	acw := cvssACWeights[metrics.AC]
	uiw := cvssUIWeights[metrics.UI]

	// Impact sub-score (ISS): 1 - (1-C)(1-I)(1-A).
	iss := 1 - (1-cvssImpactWeights[metrics.C])*(1-cvssImpactWeights[metrics.I])*(1-cvssImpactWeights[metrics.A])

	var prw, impact float64
	if metrics.S == "U" {
		prw = cvssPRUnchanged[metrics.PR]
		impact = 6.42 * iss
	} else {
		prw = cvssPRChanged[metrics.PR]
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}

	// FIRST specification: when the impact sub-score is zero or lower the
	// base score is 0 regardless of exploitability (e.g. C:N/I:N/A:N).
	if impact <= 0 {
		return 0
	}

	exploitability := 8.22 * avw * acw * prw * uiw

	var raw float64
	if metrics.S == "U" {
		raw = math.Min(impact+exploitability, 10)
	} else {
		raw = math.Min(1.08*(impact+exploitability), 10)
	}
	return cvssRoundUp(raw)
}

// cvssRoundUp implements the CVSS 3.1 roundup: values with more than one
// decimal place are rounded up to one decimal, per the FIRST specification.
func cvssRoundUp(input float64) float64 {
	intInput := math.Round(input * 100000)
	if int(intInput)%10000 == 0 {
		return intInput / 100000
	}
	return (math.Floor(intInput/10000) + 1) / 10
}

// SeverityFromScore maps a CVSS base score to the fire_starter severity enum:
// >=9.0 critical, >=7.0 high, >=4.0 medium, >=0.1 low, otherwise informational.
func SeverityFromScore(score float64) string {
	switch {
	case score >= 9.0:
		return VulnerabilitySeverityCritical
	case score >= 7.0:
		return VulnerabilitySeverityHigh
	case score >= 4.0:
		return VulnerabilitySeverityMedium
	case score >= 0.1:
		return VulnerabilitySeverityLow
	default:
		return VulnerabilitySeverityInformational
	}
}
