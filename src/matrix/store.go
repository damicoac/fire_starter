package matrix

import (
	"context"
	"database/sql"
	"os"
	"strings"
	"time"
)

// StoredScan represents a persisted scan record and its associated artifacts
// (latest knowledge-graph snapshot, final markdown report, and machine-readable
// exports). Storing these in the configured Store makes the HTTP server
// stateless across restarts and container replacements.
type StoredScan struct {
	ID             string
	Target         string
	NormTarget     string
	Provider       string
	Model          string
	ConfigJSON     string
	Status         string
	CreatedAt      time.Time
	FinishedAt     *time.Time
	Result         string
	Error          string
	ReportReady    bool
	LastKGJSON     []byte
	ReportMarkdown string
	FindingsJSON   string
	FindingsSARIF  string
}

// SteeringMessage is one operator steering row for a scan (mid-scan
// guidance). IDs are monotonic per database; CreatedAt is RFC3339 UTC.
type SteeringMessage struct {
	ID        int64
	ScanID    string
	Message   string
	CreatedAt string
}

// Store is the pluggable persistence contract for Fire Starter. Concrete
// backends (PostgreSQL, SQLite, in-memory, or custom third-party drivers)
// implement Store and register themselves via RegisterStore.
type Store interface {
	Backend() string
	Ping(ctx context.Context) error
	Close() error

	// Execution logs and vulnerability lifecycle records.
	LogExecution(targetDomain string, jsonOutput string) error
	LogVulnerabilityWithStatus(vulnID string, targetDomain string, finding string, testCode string, exploitable string, status string, severity string, evidence VulnEvidence) error
	MarkVulnerabilityDisproven(vulnID string) error
	GetVulnerabilities() ([]VulnInfo, error)
	GetVulnerabilitiesByTarget(targetDomain string) ([]VulnInfo, error)
	VulnerabilityStatusByID(vulnID string) (status string, found bool, err error)

	// Executed-payload deduplication.
	IsPayloadExecuted(payloadHash, target string) (bool, error)
	RecordPayloadExecuted(payloadHash, toolName, target string) error

	// Per-target engagement state.
	SaveTargetState(st StoredTargetState) error
	SaveTargetExecutedTools(targetDomain string, executedTools []string) error
	SaveTargetCredentials(targetDomain string, creds []CredentialInfo) error
	SaveTargetPortServices(targetDomain string, services map[int]string) error
	LoadTargetStates() ([]StoredTargetState, error)
	ResetTargetState(targetDomain string) error

	// Operator steering: append-only per-scan guidance queue. Reads are
	// cursor-based (id > afterID, ascending) and never consume — a
	// restarted worker re-reads the scan's full steering history.
	AddSteeringMessage(scanID string, message string) (SteeringMessage, error)
	ListSteeringMessages(scanID string, afterID int64) ([]SteeringMessage, error)

	// Scan registry and report/finding artifacts.
	CreateScan(sc StoredScan) error
	UpdateScan(sc StoredScan) error
	UpdateScanKG(id string, kgJSON []byte) error
	SaveScanArtifacts(id string, reportMD, findingsJSON, findingsSARIF string) error
	GetScan(id string) (StoredScan, bool, error)
	ListScans(limit int) ([]StoredScan, error)
	DeleteScan(id string) error
	MarkRunningScansInterrupted(reason string) (int, error)
}

// SQLDBProvider is optionally implemented by SQL-backed Store implementations
// to expose the underlying *sql.DB handle (used by InitDB for callers and
// schema-inspection tests).
type SQLDBProvider interface {
	SQLDB() *sql.DB
}

// ActiveScanID returns the scan ID associated with the current process via the
// FIRE_STARTER_SCAN_ID environment variable (inherited by worker subprocesses).
func ActiveScanID() string {
	return strings.TrimSpace(os.Getenv("FIRE_STARTER_SCAN_ID"))
}
