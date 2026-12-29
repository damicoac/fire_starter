package matrix

import (
	"context"
	"sort"
	"strings"
	"sync"
	"time"
)

func init() {
	RegisterStore("memory", openMemoryStore, pingMemoryStore)
}

type memoryStore struct {
	mu       sync.RWMutex
	nextID   int
	vulns    map[string]VulnInfo
	vulnSeq  []string
	payloads map[string]string // payloadHash -> target
	targets  map[string]StoredTargetState
	scans    map[string]StoredScan
	steering []SteeringMessage // append-only, ascending ID
	steerSeq int64
}

// NewMemoryStore constructs an isolated in-memory Store (handy for tests and
// dry-runs).
func NewMemoryStore() Store {
	return &memoryStore{
		vulns:    make(map[string]VulnInfo),
		payloads: make(map[string]string),
		targets:  make(map[string]StoredTargetState),
		scans:    make(map[string]StoredScan),
	}
}

func openMemoryStore(_ string) (Store, error)           { return NewMemoryStore(), nil }
func pingMemoryStore(_ context.Context, _ string) error { return nil }

func (m *memoryStore) Backend() string              { return "memory" }
func (m *memoryStore) Ping(_ context.Context) error { return nil }
func (m *memoryStore) Close() error                 { return nil }

func (m *memoryStore) LogExecution(_, _ string) error { return nil }

func (m *memoryStore) LogVulnerabilityWithStatus(vulnID string, targetDomain string, finding string, testCode string, exploitable string, status string, severity string, evidence VulnEvidence) error {
	severity, cvssVector, cvssScore, err := prepareVulnParams(status, severity, evidence)
	if err != nil {
		return err
	}
	now := time.Now().UTC()

	m.mu.Lock()
	defer m.mu.Unlock()
	existing, ok := m.vulns[vulnID]
	if !ok {
		m.nextID++
		m.vulns[vulnID] = VulnInfo{
			ID:              m.nextID,
			VulnID:          vulnID,
			DateTime:        now,
			TargetDomain:    targetDomain,
			Finding:         finding,
			TestCode:        testCode,
			Exploitable:     exploitable,
			Status:          status,
			Severity:        severity,
			PoCResponse:     evidence.PoCResponse,
			PoCStatus:       evidence.PoCStatus,
			CVSSVector:      cvssVector,
			CVSSScore:       cvssScore,
			AttackTechnique: evidence.AttackTechnique,
		}
		m.vulnSeq = append(m.vulnSeq, vulnID)
		return nil
	}

	// Preserve resolved row when a candidate upsert arrives later.
	preserveResolved := existing.Status != VulnerabilityStatusCandidate && status == VulnerabilityStatusCandidate
	if !preserveResolved {
		existing.DateTime = now
		existing.TargetDomain = targetDomain
		existing.Finding = finding
		existing.TestCode = testCode
		existing.Exploitable = exploitable
		existing.Status = status
		existing.Severity = severity
	}
	if evidence.PoCResponse != "" {
		existing.PoCResponse = evidence.PoCResponse
	}
	if evidence.PoCStatus != 0 {
		existing.PoCStatus = evidence.PoCStatus
	}
	if cvssVector != "" {
		existing.CVSSVector = cvssVector
		existing.CVSSScore = cvssScore
	}
	if evidence.AttackTechnique != "" {
		existing.AttackTechnique = evidence.AttackTechnique
	}
	m.vulns[vulnID] = existing
	return nil
}

func (m *memoryStore) MarkVulnerabilityDisproven(vulnID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if v, ok := m.vulns[vulnID]; ok {
		v.Status = VulnerabilityStatusDisproven
		v.Severity = VulnerabilitySeverityUnknown
		m.vulns[vulnID] = v
	}
	return nil
}

func (m *memoryStore) GetVulnerabilities() ([]VulnInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]VulnInfo, 0, len(m.vulnSeq))
	for _, id := range m.vulnSeq {
		if v, ok := m.vulns[id]; ok {
			out = append(out, v)
		}
	}
	return out, nil
}

func (m *memoryStore) GetVulnerabilitiesByTarget(targetDomain string) ([]VulnInfo, error) {
	normalized := NormalizeURL(targetDomain)
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []VulnInfo
	for _, id := range m.vulnSeq {
		v, ok := m.vulns[id]
		if !ok {
			continue
		}
		if v.TargetDomain == normalized || v.TargetDomain == targetDomain {
			out = append(out, v)
		}
	}
	return out, nil
}

func (m *memoryStore) VulnerabilityStatusByID(vulnID string) (string, bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v, ok := m.vulns[vulnID]
	if !ok {
		return "", false, nil
	}
	return v.Status, true, nil
}

func (m *memoryStore) IsPayloadExecuted(payloadHash, target string) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	t, ok := m.payloads[payloadHash]
	return ok && t == target, nil
}

func (m *memoryStore) RecordPayloadExecuted(payloadHash, _, target string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.payloads[payloadHash]; !exists {
		m.payloads[payloadHash] = target
	}
	return nil
}

func cloneTargetState(st StoredTargetState) StoredTargetState {
	cp := st
	if st.OpenPorts != nil {
		cp.OpenPorts = append([]int(nil), st.OpenPorts...)
	}
	if st.Tokens != nil {
		cp.Tokens = append([]string(nil), st.Tokens...)
	}
	if st.ExecutedTools != nil {
		cp.ExecutedTools = append([]string(nil), st.ExecutedTools...)
	}
	if st.Credentials != nil {
		cp.Credentials = append([]CredentialInfo(nil), st.Credentials...)
	}
	if st.PortServices != nil {
		cp.PortServices = make(map[int]string, len(st.PortServices))
		for k, v := range st.PortServices {
			cp.PortServices[k] = v
		}
	}
	return cp
}

func (m *memoryStore) SaveTargetState(st StoredTargetState) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.targets[st.TargetDomain] = cloneTargetState(st)
	return nil
}

func (m *memoryStore) ensureTargetStubLocked(targetDomain string) StoredTargetState {
	if st, ok := m.targets[targetDomain]; ok {
		return st
	}
	return StoredTargetState{
		TargetDomain: targetDomain,
		Type:         "url",
		CurrentPhase: "reconnaissance",
	}
}

func (m *memoryStore) AddSteeringMessage(scanID, message string) (SteeringMessage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.steerSeq++
	msg := SteeringMessage{
		ID:        m.steerSeq,
		ScanID:    scanID,
		Message:   message,
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	m.steering = append(m.steering, msg)
	return msg, nil
}

func (m *memoryStore) ListSteeringMessages(scanID string, afterID int64) ([]SteeringMessage, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]SteeringMessage, 0)
	for _, msg := range m.steering {
		if msg.ScanID == scanID && msg.ID > afterID {
			out = append(out, msg)
		}
	}
	return out, nil
}

func (m *memoryStore) SaveTargetExecutedTools(targetDomain string, executedTools []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.ensureTargetStubLocked(targetDomain)
	st.ExecutedTools = append([]string(nil), executedTools...)
	m.targets[targetDomain] = st
	return nil
}

func (m *memoryStore) SaveTargetCredentials(targetDomain string, creds []CredentialInfo) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.ensureTargetStubLocked(targetDomain)
	st.Credentials = append([]CredentialInfo(nil), creds...)
	m.targets[targetDomain] = st
	return nil
}

func (m *memoryStore) SaveTargetPortServices(targetDomain string, services map[int]string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.ensureTargetStubLocked(targetDomain)
	st.PortServices = make(map[int]string, len(services))
	for k, v := range services {
		st.PortServices[k] = v
	}
	m.targets[targetDomain] = st
	return nil
}

func (m *memoryStore) LoadTargetStates() ([]StoredTargetState, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]StoredTargetState, 0, len(m.targets))
	for _, st := range m.targets {
		out = append(out, cloneTargetState(st))
	}
	return out, nil
}

func matchesTargetVariants(val string, exact, prefixes []string) bool {
	for _, e := range exact {
		if val == e {
			return true
		}
	}
	for _, p := range prefixes {
		raw := strings.TrimSuffix(p, "%")
		raw = strings.ReplaceAll(raw, `\_`, `_`)
		raw = strings.ReplaceAll(raw, `\%`, `%`)
		raw = strings.ReplaceAll(raw, `\\`, `\`)
		if strings.HasPrefix(val, raw) {
			return true
		}
	}
	return false
}

func (m *memoryStore) ResetTargetState(targetDomain string) error {
	exact, prefixes := targetKeyVariants(targetDomain)
	m.mu.Lock()
	defer m.mu.Unlock()
	for k := range m.targets {
		if matchesTargetVariants(k, exact, prefixes) {
			delete(m.targets, k)
		}
	}
	for k, target := range m.payloads {
		if matchesTargetVariants(target, exact, prefixes) {
			delete(m.payloads, k)
		}
	}
	kept := m.vulnSeq[:0]
	for _, id := range m.vulnSeq {
		v, ok := m.vulns[id]
		if !ok {
			continue
		}
		if matchesTargetVariants(v.TargetDomain, exact, prefixes) {
			delete(m.vulns, id)
			continue
		}
		kept = append(kept, id)
	}
	m.vulnSeq = kept
	return nil
}

func cloneStoredScan(sc StoredScan) StoredScan {
	cp := sc
	if sc.FinishedAt != nil {
		t := *sc.FinishedAt
		cp.FinishedAt = &t
	}
	if sc.LastKGJSON != nil {
		cp.LastKGJSON = append([]byte(nil), sc.LastKGJSON...)
	}
	return cp
}

func (m *memoryStore) CreateScan(sc StoredScan) error {
	if sc.CreatedAt.IsZero() {
		sc.CreatedAt = time.Now().UTC()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.scans[sc.ID] = cloneStoredScan(sc)
	return nil
}

func (m *memoryStore) UpdateScan(sc StoredScan) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.scans[sc.ID]
	if !ok {
		return nil
	}
	cur.Status = sc.Status
	cur.FinishedAt = sc.FinishedAt
	cur.Result = sc.Result
	cur.Error = sc.Error
	cur.ReportReady = sc.ReportReady
	m.scans[sc.ID] = cloneStoredScan(cur)
	return nil
}

func (m *memoryStore) UpdateScanKG(id string, kgJSON []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.scans[id]
	if !ok {
		return nil
	}
	cur.LastKGJSON = append([]byte(nil), kgJSON...)
	m.scans[id] = cur
	return nil
}

func (m *memoryStore) SaveScanArtifacts(id string, reportMD, findingsJSON, findingsSARIF string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.scans[id]
	if !ok {
		return nil
	}
	cur.ReportMarkdown = reportMD
	cur.FindingsJSON = findingsJSON
	cur.FindingsSARIF = findingsSARIF
	cur.ReportReady = reportMD != ""
	m.scans[id] = cur
	return nil
}

func (m *memoryStore) GetScan(id string) (StoredScan, bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	sc, ok := m.scans[id]
	if !ok {
		return StoredScan{}, false, nil
	}
	return cloneStoredScan(sc), true, nil
}

func (m *memoryStore) ListScans(limit int) ([]StoredScan, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]StoredScan, 0, len(m.scans))
	for _, sc := range m.scans {
		out = append(out, cloneStoredScan(sc))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID > out[j].ID
		}
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *memoryStore) DeleteScan(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.scans, id)
	return nil
}

func (m *memoryStore) MarkRunningScansInterrupted(reason string) (int, error) {
	now := time.Now().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	count := 0
	for id, sc := range m.scans {
		if sc.Status == "running" {
			sc.Status = "stopped"
			t := now
			sc.FinishedAt = &t
			if sc.Error == "" {
				sc.Error = reason
			}
			m.scans[id] = sc
			count++
		}
	}
	return count, nil
}
