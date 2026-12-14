package api

import (
	"encoding/json"
	"time"
)

// KGSnapshot is the wire shape of the worker's kg events (v1). It mirrors
// only the fields the Web UI consumes from matrix.KnowledgeGraph's
// ToJSONWithoutTestCases output; the site map travels as raw JSON and is
// decoded by the Web UI's sitemap view. api
// deliberately does NOT import src/matrix (that would invert the layering:
// matrix is a lower layer than api). kg_test.go fails when matrix's json
// tags change without this DTO following.
type KGSnapshot struct {
	V                    int                    `json:"v"`
	Targets              map[string]KGTargetDTO `json:"targets"`
	VulnerabilityRecords []KGVulnerabilityDTO   `json:"vulnerability_records"`
}

// KGTargetDTO mirrors matrix.Target's Web-UI-consumed fields. SiteMap is a
// passthrough: bytes in, bytes out — matrix's type stays authoritative.
type KGTargetDTO struct {
	Value           string          `json:"value"`
	Type            string          `json:"type"`
	Score           int             `json:"score"`
	CurrentPhase    string          `json:"current_phase"`
	OpenPorts       []int           `json:"open_ports,omitempty"`
	Tokens          []string        `json:"tokens,omitempty"`
	Vulnerabilities []string        `json:"vulnerabilities,omitempty"`
	Credentials     []Credential    `json:"credentials,omitempty"`
	SiteMap         json.RawMessage `json:"site_map,omitempty"`
}

// KGVulnerabilityDTO mirrors the marshaled form of matrix.VulnInfo — every
// field except the internal ID row key. VulnInfo's fields carry no json
// tags, so encoding/json emits the Go field names and the wire keys are
// capitalized.
type KGVulnerabilityDTO struct {
	TargetDomain    string    `json:"TargetDomain"`
	Finding         string    `json:"Finding"`
	Status          string    `json:"Status"`
	Severity        string    `json:"Severity"`
	VulnID          string    `json:"VulnID"`
	TestCode        string    `json:"TestCode"`
	Exploitable     string    `json:"Exploitable"`
	PoCResponse     string    `json:"PoCResponse"`
	PoCStatus       int       `json:"PoCStatus"`
	CVSSVector      string    `json:"CVSSVector"`
	CVSSScore       float64   `json:"CVSSScore"`
	AttackTechnique string    `json:"AttackTechnique"`
	DateTime        time.Time `json:"DateTime"`
}

// ParseKGSnapshot decodes a matrix.KnowledgeGraph.ToJSONWithoutTestCases
// payload into the snapshot DTO, stamping the protocol version (1) when the
// source carries none — legacy emissions predate the "v" field.
func ParseKGSnapshot(data []byte) (KGSnapshot, error) {
	var s KGSnapshot
	if err := json.Unmarshal(data, &s); err != nil {
		return KGSnapshot{}, err
	}
	if s.V == 0 {
		s.V = 1
	}
	return s, nil
}

// Marshal emits the snapshot as JSON, stamping the protocol version when
// the caller left it unset.
func (s KGSnapshot) Marshal() ([]byte, error) {
	if s.V == 0 {
		s.V = 1
	}
	return json.Marshal(s)
}
