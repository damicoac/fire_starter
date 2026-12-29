package matrix

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/charmbracelet/log"

	"fire_starter/src/executor"
)

var (
	storeInstance Store
	dbInstance    *sql.DB
	dbDSNUsed     string
	dbMu          sync.RWMutex
)

// ErrDBNotInitialized is returned by every db accessor when no store has been
// opened with InitDB or InitStore. Consumers use errors.Is to distinguish
// "no DB configured" (fallback behavior) from real database failures.
var ErrDBNotInitialized = errors.New("database not initialized")

func normalizeStoreKey(dsn string) string {
	trimmed := strings.TrimSpace(dsn)
	if DetectBackend(trimmed) == "postgres" {
		return EnsureConnectTimeout(trimmed)
	}
	return trimmed
}

// InitStore initializes the active Store singleton for dsn (resolving via
// ResolveDBURI when empty) and returns it. Calling it again with the same
// resolved DSN returns the existing Store; calling it with a different DSN
// after initialization is an error.
func InitStore(dsn string) (Store, error) {
	dbMu.Lock()
	defer dbMu.Unlock()

	if strings.TrimSpace(dsn) == "" {
		dsn = ResolveDBURI()
	}
	backend := DetectBackend(dsn)
	if strings.TrimSpace(dsn) == "" {
		return nil, fmt.Errorf("%w: backend %q requires a connection URI (set FIRE_STARTER_DB_URI or DATABASE_URL)", ErrDBNotInitialized, backend)
	}

	key := backend + "|" + normalizeStoreKey(dsn)
	if storeInstance != nil {
		if dbDSNUsed != key {
			return nil, fmt.Errorf("database already initialized at %s; refusing to re-initialize with %s", RedactDSN(strings.SplitN(dbDSNUsed, "|", 2)[1]), RedactDSN(dsn))
		}
		return storeInstance, nil
	}

	st, err := OpenStoreWithBackend(backend, dsn)
	if err != nil {
		return nil, err
	}
	storeInstance = st
	dbDSNUsed = key
	if sqlProv, ok := st.(SQLDBProvider); ok {
		dbInstance = sqlProv.SQLDB()
	} else {
		dbInstance = nil
	}
	return storeInstance, nil
}

// InitDB initializes the configured database backend and applies pending
// schema migrations, returning the underlying *sql.DB when the backend is SQL
// based (nil for non-SQL backends such as memory).
func InitDB(dsn string) (*sql.DB, error) {
	st, err := InitStore(dsn)
	if err != nil {
		return nil, err
	}
	if sqlProv, ok := st.(SQLDBProvider); ok {
		return sqlProv.SQLDB(), nil
	}
	return nil, nil
}

// activeStore returns the active Store singleton, or ErrDBNotInitialized.
func activeStore() (Store, error) {
	dbMu.RLock()
	defer dbMu.RUnlock()
	if storeInstance == nil {
		return nil, ErrDBNotInitialized
	}
	return storeInstance, nil
}

// CloseDB closes the active database store if one is open.
func CloseDB() error {
	dbMu.Lock()
	defer dbMu.Unlock()

	if storeInstance != nil {
		err := storeInstance.Close()
		storeInstance = nil
		dbInstance = nil
		dbDSNUsed = ""
		return err
	}
	return nil
}

// ResetDBForTest closes the currently open store (if any) so tests can
// re-initialize it with a fresh DSN. Intended for test use only.
func ResetDBForTest() {
	_ = CloseDB()
}

func getDB() (*sql.DB, error) {
	dbMu.RLock()
	defer dbMu.RUnlock()

	if dbInstance == nil {
		return nil, ErrDBNotInitialized
	}
	return dbInstance, nil
}

func retryExec(maxAttempts int, initialBackoff, maxBackoff time.Duration, isRetryable func(error) bool, fn func() error) error {
	backoff := initialBackoff
	var err error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		err = fn()
		if err == nil || !isRetryable(err) {
			return err
		}
		if attempt < maxAttempts {
			time.Sleep(backoff)
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
		}
	}
	return err
}

// LogExecution writes an execution output to the active store.
func LogExecution(targetDomain string, jsonOutput string) error {
	st, err := activeStore()
	if err != nil {
		return err
	}
	return st.LogExecution(targetDomain, jsonOutput)
}

// VulnInfo holds vulnerability details retrieved from the database.
type VulnInfo struct {
	ID              int
	VulnID          string
	DateTime        time.Time
	TargetDomain    string
	Finding         string
	TestCode        string
	Exploitable     string
	Status          string
	Severity        string
	PoCResponse     string
	PoCStatus       int
	CVSSVector      string
	CVSSScore       float64
	AttackTechnique string
}

// VulnEvidence carries the defensible-evidence columns: stored PoC response
// with HTTP status code, CVSS 3.1 vector and computed base score, and MITRE
// ATT&CK technique.
type VulnEvidence struct {
	PoCResponse     string
	PoCStatus       int
	CVSSVector      string
	CVSSScore       float64
	AttackTechnique string
}

const (
	VulnerabilityStatusCandidate     = "candidate"
	VulnerabilityStatusConfirmed     = "confirmed"
	VulnerabilityStatusDisproven     = "disproven"
	VulnerabilityStatusInformational = "informational"

	VulnerabilitySeverityCritical      = "critical"
	VulnerabilitySeverityHigh          = "high"
	VulnerabilitySeverityMedium        = "medium"
	VulnerabilitySeverityLow           = "low"
	VulnerabilitySeverityInformational = "informational"
	VulnerabilitySeverityUnknown       = "unknown"
)

func IsValidVulnerabilityStatus(status string) bool {
	switch status {
	case VulnerabilityStatusCandidate, VulnerabilityStatusConfirmed, VulnerabilityStatusDisproven, VulnerabilityStatusInformational:
		return true
	default:
		return false
	}
}

func NormalizeVulnerabilityStatus(status string) string {
	if IsValidVulnerabilityStatus(status) {
		return status
	}
	return VulnerabilityStatusCandidate
}

func IsValidVulnerabilitySeverity(severity string) bool {
	switch severity {
	case VulnerabilitySeverityCritical, VulnerabilitySeverityHigh, VulnerabilitySeverityMedium, VulnerabilitySeverityLow, VulnerabilitySeverityInformational, VulnerabilitySeverityUnknown:
		return true
	default:
		return false
	}
}

func NormalizeVulnerabilitySeverity(severity string) string {
	if IsValidVulnerabilitySeverity(severity) {
		return severity
	}
	return VulnerabilitySeverityUnknown
}

// vulnColumns is the canonical vuln column list shared by INSERT and SELECTs.
const vulnColumns = "vuln_id, date_time, target_domain, finding, test_code, exploitable, status, severity, poc_response, poc_status, cvss_vector, cvss_score, attack_technique"

// prepareVulnParams validates status/severity and applies authoritative CVSS
// 3.1 base-score derivation shared by every Store implementation.
func prepareVulnParams(status, severity string, evidence VulnEvidence) (resolvedSeverity, cvssVector string, cvssScore float64, err error) {
	if !IsValidVulnerabilityStatus(status) {
		return "", "", 0, fmt.Errorf("invalid vulnerability status: %s", status)
	}
	if !IsValidVulnerabilitySeverity(severity) {
		return "", "", 0, fmt.Errorf("invalid vulnerability severity: %s", severity)
	}
	cvssVector = evidence.CVSSVector
	cvssScore = evidence.CVSSScore
	resolvedSeverity = severity
	if cvssVector != "" {
		metrics, parseErr := ParseCVSSVector(cvssVector)
		if parseErr != nil {
			log.Warnf("CVSS vector %q failed to parse; keeping supplied severity %q: %v", cvssVector, severity, parseErr)
		} else {
			cvssScore = BaseScore(metrics)
			resolvedSeverity = SeverityFromScore(cvssScore)
		}
	}
	return resolvedSeverity, cvssVector, cvssScore, nil
}

func LogVulnerabilityWithStatus(vulnID string, targetDomain string, finding string, testCode string, exploitable string, status string, severity string, evidence VulnEvidence) error {
	st, err := activeStore()
	if err != nil {
		return err
	}
	return st.LogVulnerabilityWithStatus(vulnID, targetDomain, finding, testCode, exploitable, status, severity, evidence)
}

// ResolveAttackTechnique maps a finding to its ATT&CK technique by locating
// the most recent TestCase in kg that matches it.
func ResolveAttackTechnique(kg *KnowledgeGraph, vulnID string, targetDomain string, finding string) string {
	if kg == nil || vulnID == "" {
		return ""
	}
	targets := kg.GetTargetsSnapshot()
	for _, t := range targets {
		target := NormalizeURL(t.Value)
		if target != NormalizeURL(targetDomain) && !strings.EqualFold(t.Value, targetDomain) {
			continue
		}
		for i := len(t.TestCases) - 1; i >= 0; i-- {
			tc := t.TestCases[i]
			if tc.VulnID != vulnID && !strings.EqualFold(strings.TrimSpace(tc.Description), strings.TrimSpace(finding)) {
				continue
			}
			if id := executor.AttackIDForTool(tc.ToolName); id != "" {
				return id
			}
		}
	}
	return ""
}

// FilterResolvedVulnerabilities keeps only findings with a terminal resolved
// status (confirmed or informational) for publication in report dumps.
func FilterResolvedVulnerabilities(records []VulnInfo) []VulnInfo {
	filtered := make([]VulnInfo, 0, len(records))
	for _, r := range records {
		if r.Status == VulnerabilityStatusConfirmed || r.Status == VulnerabilityStatusInformational {
			filtered = append(filtered, r)
		}
	}
	return filtered
}

func MarkVulnerabilityDisproven(vulnID string) error {
	st, err := activeStore()
	if err != nil {
		return err
	}
	return st.MarkVulnerabilityDisproven(vulnID)
}

func scanVulnRows(rows *sql.Rows) ([]VulnInfo, error) {
	var vulns []VulnInfo
	for rows.Next() {
		var v VulnInfo
		var dt sql.NullTime
		var vulnID sql.NullString
		if err := rows.Scan(&v.ID, &vulnID, &dt, &v.TargetDomain, &v.Finding, &v.TestCode, &v.Exploitable, &v.Status, &v.Severity, &v.PoCResponse, &v.PoCStatus, &v.CVSSVector, &v.CVSSScore, &v.AttackTechnique); err != nil {
			return nil, err
		}
		v.Status = NormalizeVulnerabilityStatus(v.Status)
		v.Severity = NormalizeVulnerabilitySeverity(v.Severity)
		if vulnID.Valid {
			v.VulnID = vulnID.String
		}
		if dt.Valid {
			v.DateTime = dt.Time
		} else {
			v.DateTime = time.Now()
		}
		vulns = append(vulns, v)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return vulns, nil
}

func scanTargetStateRows(rows *sql.Rows) ([]StoredTargetState, error) {
	var states []StoredTargetState
	for rows.Next() {
		var s StoredTargetState
		var portsStr, tokensStr, toolsStr, credsStr, servicesStr, siteMapStr string
		if err := rows.Scan(&s.TargetDomain, &s.Type, &s.CurrentPhase, &s.Score, &portsStr, &tokensStr, &toolsStr, &credsStr, &servicesStr, &siteMapStr); err != nil {
			return nil, err
		}
		if portsStr != "" {
			_ = json.Unmarshal([]byte(portsStr), &s.OpenPorts)
		}
		if tokensStr != "" {
			_ = json.Unmarshal([]byte(tokensStr), &s.Tokens)
		}
		if toolsStr != "" {
			_ = json.Unmarshal([]byte(toolsStr), &s.ExecutedTools)
		}
		if credsStr != "" {
			_ = json.Unmarshal([]byte(credsStr), &s.Credentials)
		}
		if servicesStr != "" {
			_ = json.Unmarshal([]byte(servicesStr), &s.PortServices)
		}
		if siteMapStr != "" {
			s.SiteMapJSON = siteMapStr
		}
		states = append(states, s)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return states, nil
}

func scanSingleScanRow(scanner interface{ Scan(dest ...any) error }) (StoredScan, error) {
	var sc StoredScan
	var finished sql.NullTime
	var kgStr string
	if err := scanner.Scan(
		&sc.ID, &sc.Target, &sc.NormTarget, &sc.Provider, &sc.Model, &sc.ConfigJSON,
		&sc.Status, &sc.CreatedAt, &finished, &sc.Result, &sc.Error, &sc.ReportReady,
		&kgStr, &sc.ReportMarkdown, &sc.FindingsJSON, &sc.FindingsSARIF,
	); err != nil {
		return StoredScan{}, err
	}
	if finished.Valid {
		t := finished.Time
		sc.FinishedAt = &t
	}
	if kgStr != "" {
		sc.LastKGJSON = []byte(kgStr)
	}
	return sc, nil
}

func scanScanRows(rows *sql.Rows) ([]StoredScan, error) {
	var out []StoredScan
	for rows.Next() {
		sc, err := scanSingleScanRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sc)
	}
	return out, rows.Err()
}

// GetVulnerabilities retrieves all vulnerability findings from the active store.
func GetVulnerabilities() ([]VulnInfo, error) {
	st, err := activeStore()
	if err != nil {
		return nil, err
	}
	return st.GetVulnerabilities()
}

// GetVulnerabilitiesByTarget retrieves vulnerability findings filtered by a target domain.
func GetVulnerabilitiesByTarget(targetDomain string) ([]VulnInfo, error) {
	st, err := activeStore()
	if err != nil {
		return nil, err
	}
	return st.GetVulnerabilitiesByTarget(targetDomain)
}

// VulnerabilityStatusByID returns the persisted status of vulnID.
func VulnerabilityStatusByID(vulnID string) (status string, found bool, err error) {
	st, err := activeStore()
	if err != nil {
		return "", false, err
	}
	return st.VulnerabilityStatusByID(vulnID)
}

// IsPayloadExecuted reports whether payloadHash was already executed against target.
func IsPayloadExecuted(payloadHash, target string) (bool, error) {
	st, err := activeStore()
	if err != nil {
		return false, err
	}
	return st.IsPayloadExecuted(payloadHash, target)
}

// RecordPayloadExecuted records a tool execution hash in the active store.
func RecordPayloadExecuted(payloadHash, toolName, target string) error {
	st, err := activeStore()
	if err != nil {
		return err
	}
	return st.RecordPayloadExecuted(payloadHash, toolName, target)
}

type StoredTargetState struct {
	TargetDomain  string
	Type          string
	CurrentPhase  string
	Score         int
	OpenPorts     []int
	Tokens        []string
	ExecutedTools []string
	Credentials   []CredentialInfo
	PortServices  map[int]string
	SiteMapJSON   string
}

var targetStateJSONColumns = map[string]bool{
	"executed_tools": true,
	"credentials":    true,
	"port_services":  true,
}

// AddSteeringMessage appends one operator steering row for a scan.
func AddSteeringMessage(scanID string, message string) (SteeringMessage, error) {
	store, err := activeStore()
	if err != nil {
		return SteeringMessage{}, err
	}
	return store.AddSteeringMessage(scanID, message)
}

// ListSteeringMessages returns the scan's steering rows with ID > afterID in
// ascending id order (cursor-based; nothing is consumed).
func ListSteeringMessages(scanID string, afterID int64) ([]SteeringMessage, error) {
	store, err := activeStore()
	if err != nil {
		return nil, err
	}
	return store.ListSteeringMessages(scanID, afterID)
}

func SaveTargetState(st StoredTargetState) error {
	store, err := activeStore()
	if err != nil {
		return err
	}
	return store.SaveTargetState(st)
}

func SaveTargetExecutedTools(targetDomain string, executedTools []string) error {
	store, err := activeStore()
	if err != nil {
		return err
	}
	return store.SaveTargetExecutedTools(targetDomain, executedTools)
}

func SaveTargetCredentials(targetDomain string, creds []CredentialInfo) error {
	store, err := activeStore()
	if err != nil {
		return err
	}
	return store.SaveTargetCredentials(targetDomain, creds)
}

func SaveTargetPortServices(targetDomain string, services map[int]string) error {
	store, err := activeStore()
	if err != nil {
		return err
	}
	return store.SaveTargetPortServices(targetDomain, services)
}

func LoadTargetStates() ([]StoredTargetState, error) {
	store, err := activeStore()
	if err != nil {
		return nil, err
	}
	return store.LoadTargetStates()
}

func ResetTargetState(targetDomain string) error {
	store, err := activeStore()
	if err != nil {
		return err
	}
	return store.ResetTargetState(targetDomain)
}

func targetKeyVariants(target string) (exact []string, prefixes []string) {
	raw := strings.TrimSpace(target)
	exact = append(exact, raw)

	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		if host := u.Hostname(); host != "" && host != raw {
			exact = append(exact, host)
		}
		// The origin itself always matches (raw and origin may be equal;
		// duplicate exact entries are harmless in an OR clause).
		origin := strings.TrimSuffix(u.Scheme+"://"+u.Host, "/")
		exact = append(exact, origin)
		// Prefix matches must stop at an origin boundary: ':' (port or a
		// bare-hostname continuation) or '/' (path). A bare origin prefix
		// would also match distinct hosts whose key merely starts with the
		// target's origin ("http://app.local.evil.com" vs "http://app.local").
		prefixes = append(prefixes,
			escapeLikePrefix(origin+":")+"%",
			escapeLikePrefix(origin+"/")+"%",
		)
		// DNS root-dot spelling of the same origin: rows may be stored under
		// the dotless origin (and its port/path variants) — the previous
		// unbounded prefix cleared them, so keep clearing them via exact +
		// boundary patterns for the trimmed spelling. The dotted origin and
		// its own variants are already covered by the entries above. The
		// boundary chars stay ':' and '/'; a '.' inside the name must NOT
		// become a boundary, or "http://app.local." would again swallow
		// "http://app.local.evil.com".
		if trimmedHost := strings.TrimSuffix(u.Host, "."); trimmedHost != u.Host {
			trimmedOrigin := u.Scheme + "://" + trimmedHost
			exact = append(exact, trimmedOrigin)
			prefixes = append(prefixes,
				escapeLikePrefix(trimmedOrigin+":")+"%",
				escapeLikePrefix(trimmedOrigin+"/")+"%",
			)
		}
		return exact, prefixes
	}

	// Bare-host input: the http(s) origins are exact matches and their
	// boundary patterns are prefixes, so port- and path-qualified keys for
	// this host are cleared while distinct hosts sharing the string prefix
	// ("app.local.evil.com", "app.local2") survive. FQDN root-dot spellings
	// of the same host are cleared in both directions: a dotted target's
	// origins carry the dot, and a dotless target additionally emits the
	// dotted origin variants — mirroring what the old unbounded prefix
	// cleared without its over-match.
	for _, scheme := range []string{"http", "https"} {
		origin := scheme + "://" + raw
		exact = append(exact, origin)
		prefixes = append(prefixes,
			escapeLikePrefix(origin+":")+"%",
			escapeLikePrefix(origin+"/")+"%",
		)
		// FQDN root-dot spelling of the same host: rows stored under the
		// dotted origin (or its port/path variants) used to be cleared by
		// the old unbounded prefix, so emit exact + boundary patterns for
		// the dotted spelling too. Boundaries stay ':' and '/', so
		// "http://app.local.evil.com" still never matches.
		if !strings.HasSuffix(raw, ".") {
			dotted := scheme + "://" + raw + "."
			exact = append(exact, dotted)
			prefixes = append(prefixes,
				escapeLikePrefix(dotted+":")+"%",
				escapeLikePrefix(dotted+"/")+"%",
			)
		}
	}
	return exact, prefixes
}

func escapeLikePrefix(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch r {
		case '\\', '%', '_':
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

func targetMatchClause(column string, exact, prefixes []string) (string, []any) {
	conds := make([]string, 0, len(exact)+len(prefixes))
	args := make([]any, 0, len(exact)+len(prefixes))
	param := 1
	for _, key := range exact {
		conds = append(conds, fmt.Sprintf("%s = $%d", column, param))
		args = append(args, key)
		param++
	}
	for _, pattern := range prefixes {
		conds = append(conds, fmt.Sprintf("%s LIKE $%d ESCAPE '\\'", column, param))
		args = append(args, pattern)
		param++
	}
	return strings.Join(conds, " OR "), args
}
