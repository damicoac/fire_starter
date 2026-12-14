package core

// tls_configuration_audit probes the TLS configuration of a single
// host:port endpoint directly with crypto/tls dials — no HTTP involved.
//
// Per endpoint it spends at most tlsAuditMaxDialsPerEndpoint dials, each with
// a tlsAuditDialTimeout deadline:
//   - one MinVersion=MaxVersion handshake per protocol version (TLS1.0,
//     TLS1.1, TLS1.2, TLS1.3) with InsecureSkipVerify=true (probing only);
//     a completed handshake means the version is accepted. An accepted
//     TLS1.0/TLS1.1 is a confirmed finding (deprecated protocol);
//   - the TLS1.2 handshake's peer certificate chain is then analyzed
//     offline: expired leaf, hostname mismatch against the dialed host,
//     and a chain validation against the system roots (nil Roots pool
//     semantics) whose UnknownAuthorityError reports a self-signed /
//     unknown-CA certificate. Each is a confirmed finding;
//   - per accepted version an informational row records the negotiated
//     cipher suite and curve.
//
// An endpoint where no version handshake succeeds yields one inconclusive
// row (unreachable or non-TLS) instead of an error, so a dead port never
// crashes the run. The module never uses session cookies — it is listed in
// real_executor.go's cookie exception set — and its Client field exists
// only to satisfy the house pattern.

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	// tlsAuditDialTimeout bounds each individual TLS dial.
	tlsAuditDialTimeout = 5 * time.Second
	// tlsAuditMaxDialsPerEndpoint caps total dials per host:port pair.
	tlsAuditMaxDialsPerEndpoint = 20
	// tlsAuditDefaultPort is used when the payload carries no usable ports list.
	tlsAuditDefaultPort = 443
)

// tlsConfigurationAuditResult is one finding row of the audit.
type tlsConfigurationAuditResult struct {
	Target string `json:"target"`
	Host   string `json:"host,omitempty"`
	Port   int    `json:"port,omitempty"`
	Check  string `json:"check"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// tlsConfigurationAudit executes the tls_configuration_audit technique.
type tlsConfigurationAudit struct {
	BaseModule
	Ports []int

	results []tlsConfigurationAuditResult
}

// newTLSConfigurationAudit creates a new instance. An empty ports list means
// the default 443.
func newTLSConfigurationAudit(target string, ports []int) *tlsConfigurationAudit {
	if len(ports) == 0 {
		ports = []int{tlsAuditDefaultPort}
	}
	return &tlsConfigurationAudit{
		// Target stays the payload's raw host:port pair; the audit dials it
		// directly, so no EnsureHTTPPrefix.
		BaseModule: BaseModule{
			Client:     NewHTTPClient(10 * time.Second),
			MaxThreads: 5,
			Target:     target,
		},
		Ports: ports,
	}
}

// parseTLSPortList accepts a payload "ports" value shaped as a comma
// separated string, a list of strings, or a list of numbers (JSON numbers
// arrive as float64 or json.Number). Malformed or out-of-range entries are
// dropped; a list with nothing usable falls back to the default port.
func parseTLSPortList(raw any) []int {
	ports := make([]int, 0, 4)
	appendPort := func(v any) {
		switch n := v.(type) {
		case string:
			if p, err := strconv.Atoi(strings.TrimSpace(n)); err == nil {
				ports = append(ports, p)
			}
		case int:
			ports = append(ports, n)
		case int64:
			ports = append(ports, int(n))
		case float64:
			ports = append(ports, int(n))
		case json.Number:
			if p, err := n.Int64(); err == nil {
				ports = append(ports, int(p))
			}
		}
	}

	switch v := raw.(type) {
	case nil:
	case string:
		for _, part := range strings.Split(v, ",") {
			appendPort(part)
		}
	case []any:
		for _, item := range v {
			appendPort(item)
		}
	case []string:
		for _, item := range v {
			appendPort(item)
		}
	default:
		appendPort(v)
	}

	filtered := ports[:0]
	for _, p := range ports {
		if p >= 1 && p <= 65535 {
			filtered = append(filtered, p)
		}
	}
	if len(filtered) == 0 {
		return []int{tlsAuditDefaultPort}
	}
	return filtered
}

// tlsVersionProbe names one protocol version probed for acceptance.
type tlsVersionProbe struct {
	version uint16
	name    string
}

var tlsAuditVersions = []tlsVersionProbe{
	{tls.VersionTLS10, "TLS1.0"},
	{tls.VersionTLS11, "TLS1.1"},
	{tls.VersionTLS12, "TLS1.2"},
	{tls.VersionTLS13, "TLS1.3"},
}

// Execute audits every configured host:port endpoint and returns the result
// rows. The context error is returned alongside the partial results when the
// run was cancelled.
func (m *tlsConfigurationAudit) Execute(ctx context.Context) ([]tlsConfigurationAuditResult, error) {
	m.results = make([]tlsConfigurationAuditResult, 0)

	host := ExtractHostIP(m.Target)
	if host == "" {
		host = ExtractTargetHost(m.Target)
	}
	if host == "" {
		m.addResult("", 0, "target", statusFromEvidence(EvidenceWeak, false),
			"Target could not be parsed into a host: "+m.Target)
		return m.results, ctx.Err()
	}

	ports := m.Ports
	if len(ports) == 0 {
		ports = []int{tlsAuditDefaultPort}
	}
	for _, port := range ports {
		if ctx.Err() != nil {
			break
		}
		m.auditEndpoint(ctx, host, port)
	}
	return m.results, ctx.Err()
}

// errDialBudgetExhausted is returned by the endpoint dial helper once the
// per-endpoint dial cap is spent.
var errDialBudgetExhausted = errors.New("dial budget exhausted")

// auditEndpoint spends the per-endpoint dial budget on version probes and
// analyzes the TLS1.2 peer certificate chain.
func (m *tlsConfigurationAudit) auditEndpoint(ctx context.Context, host string, port int) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	budget := tlsAuditMaxDialsPerEndpoint

	dial := func(cfg *tls.Config) (*tls.Conn, error) {
		if budget <= 0 {
			return nil, errDialBudgetExhausted
		}
		budget--
		dialer := &tls.Dialer{
			NetDialer: &net.Dialer{Timeout: tlsAuditDialTimeout},
			Config:    cfg,
		}
		conn, err := dialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, err
		}
		return conn.(*tls.Conn), nil
	}

	var lastErr error
	acceptedAny := false
	var tls12State *tls.ConnectionState

	for _, probe := range tlsAuditVersions {
		if ctx.Err() != nil {
			return
		}
		cfg := &tls.Config{
			MinVersion:         probe.version,
			MaxVersion:         probe.version,
			InsecureSkipVerify: true, // probing only; certificate trust is analyzed separately below
			ServerName:         host,
		}
		conn, err := dial(cfg)
		if err != nil {
			lastErr = err
			if errors.Is(err, errDialBudgetExhausted) || ctx.Err() != nil {
				break
			}
			continue
		}
		acceptedAny = true
		state := conn.ConnectionState()
		if probe.version == tls.VersionTLS12 {
			stored := state
			tls12State = &stored
		}
		m.recordAcceptedVersion(addr, host, port, probe, state, tlsAuditCertSummary(state.PeerCertificates))
		conn.Close()
	}

	if !acceptedAny {
		detail := fmt.Sprintf("No TLS version accepted on %s (%d version probes, %d of %d dial budget spent).",
			addr, len(tlsAuditVersions), tlsAuditMaxDialsPerEndpoint-budget, tlsAuditMaxDialsPerEndpoint)
		if lastErr != nil {
			detail += " Last error: " + lastErr.Error()
		}
		m.addResult(host, port, "endpoint", statusFromEvidence(EvidenceWeak, false), detail)
	}

	if tls12State != nil {
		m.auditCertificateChain(addr, host, port, tls12State.PeerCertificates)
	}
}

// recordAcceptedVersion emits the weak-version finding (TLS1.0/1.1), the
// informational negotiated-parameters row, and a handshake PoC for findings.
func (m *tlsConfigurationAudit) recordAcceptedVersion(addr string, host string, port int, probe tlsVersionProbe, state tls.ConnectionState, certSummary string) {
	cipher := tls.CipherSuiteName(state.CipherSuite)

	if probe.version == tls.VersionTLS10 || probe.version == tls.VersionTLS11 {
		summary := fmt.Sprintf("%s accepts deprecated %s (negotiated cipher %s); downgrade and legacy-protocol attacks apply.", addr, probe.name, cipher)
		m.addResult(host, port, strings.ToLower(probe.name)+"_accepted", statusFromEvidence(EvidenceConfirmed, false),
			formatEvidenceDetail(EvidenceConfirmed, summary))
		m.recordHandshakePoC(addr, probe.name, "handshake completed", certSummary, summary)
	}

	detail := fmt.Sprintf("%s negotiated %s with %s.", addr, probe.name, cipher)
	if state.CurveID != 0 {
		detail += " Curve: " + state.CurveID.String() + "."
	}
	m.addResult(host, port, "negotiated_parameters", "informational", detail)
}

// auditCertificateChain inspects the leaf certificate presented on the
// TLS1.2 handshake: expiry, hostname match, and trust against the system
// roots (UnknownAuthorityError => self-signed / unknown CA).
func (m *tlsConfigurationAudit) auditCertificateChain(addr string, host string, port int, certs []*x509.Certificate) {
	if len(certs) == 0 {
		m.addResult(host, port, "certificate", statusFromEvidence(EvidenceWeak, false),
			addr+" completed the TLS1.2 handshake without presenting a certificate; chain analysis skipped.")
		return
	}
	certSummary := tlsAuditCertSummary(certs)
	leaf := certs[0]

	if time.Now().After(leaf.NotAfter) {
		summary := fmt.Sprintf("%s serves an expired certificate: subject %q expired %s.",
			addr, leaf.Subject.String(), leaf.NotAfter.UTC().Format(time.RFC3339))
		m.addResult(host, port, "certificate_expired", statusFromEvidence(EvidenceConfirmed, false),
			formatEvidenceDetail(EvidenceConfirmed, summary))
		m.recordHandshakePoC(addr, "TLS1.2", "certificate expired", certSummary, summary)
	}

	if err := leaf.VerifyHostname(host); err != nil {
		summary := fmt.Sprintf("%s serves a certificate that does not match host %s: %v.", addr, host, err)
		m.addResult(host, port, "certificate_hostname_mismatch", statusFromEvidence(EvidenceConfirmed, false),
			formatEvidenceDetail(EvidenceConfirmed, summary))
		m.recordHandshakePoC(addr, "TLS1.2", "hostname mismatch", certSummary, summary)
	}

	intermediates := x509.NewCertPool()
	for _, cert := range certs[1:] {
		intermediates.AddCert(cert)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Intermediates: intermediates,
		// Roots nil: verify against the system root pool. The dialed host is
		// not set as DNSName so hostname checking stays in the dedicated row.
	}); err != nil {
		var authorityErr x509.UnknownAuthorityError
		if errors.As(err, &authorityErr) {
			summary := fmt.Sprintf("%s serves a certificate signed by an unknown authority (self-signed or private CA): subject %q issuer %q fingerprint sha256:%s.",
				addr, leaf.Subject.String(), leaf.Issuer.String(), tlsAuditCertFingerprint(leaf))
			m.addResult(host, port, "certificate_self_signed", statusFromEvidence(EvidenceConfirmed, false),
				formatEvidenceDetail(EvidenceConfirmed, summary))
			m.recordHandshakePoC(addr, "TLS1.2", "unknown authority", certSummary, summary)
		}
	}
}

// recordHandshakePoC stores a handshake transcript as a full PoC: no HTTP is
// involved, so the "request" is the dial description, the "response" the
// outcome plus peer-certificate summary, and there is no status code.
func (m *tlsConfigurationAudit) recordHandshakePoC(addr, version, outcome, certSummary, summary string) {
	request := fmt.Sprintf("tls.DialWithDialer tcp %s MinVersion=MaxVersion=%s InsecureSkipVerify=true timeout=%s",
		addr, version, tlsAuditDialTimeout)
	response := fmt.Sprintf("Handshake outcome: %s. Peer certificates: %s", outcome, certSummary)
	m.RecordFullPoC("TLS configuration finding on "+addr+": "+summary, request, response, 0)
}

// tlsAuditCertSummary renders one line per presented certificate.
func tlsAuditCertSummary(certs []*x509.Certificate) string {
	if len(certs) == 0 {
		return "none presented"
	}
	var b strings.Builder
	for i, cert := range certs {
		if i > 0 {
			b.WriteString("; ")
		}
		fmt.Fprintf(&b, "cert[%d] subject=%q issuer=%q notAfter=%s",
			i, cert.Subject.String(), cert.Issuer.String(), cert.NotAfter.UTC().Format(time.RFC3339))
	}
	return b.String()
}

// tlsAuditCertFingerprint returns the leaf certificate's SHA-256 fingerprint.
func tlsAuditCertFingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

func (m *tlsConfigurationAudit) addResult(host string, port int, check, status, detail string) {
	m.results = append(m.results, tlsConfigurationAuditResult{
		Target: m.Target,
		Host:   host,
		Port:   port,
		Check:  check,
		Status: status,
		Detail: detail,
	})
}

func init() {
	RegisterModule("tls_configuration_audit", func(payload map[string]any, onLog func(string)) (ExecutableModule, error) {
		target := PayloadString(payload, "url", "")
		if target == "" {
			target = PayloadString(payload, "target", "")
		}
		if target == "" {
			target = PayloadString(payload, "ip", "")
		}
		onLog(fmt.Sprintf("Starting TLSConfigurationAudit on: %s", target))

		tester := newTLSConfigurationAudit(target, parseTLSPortList(payload["ports"]))

		return ModuleWrapper{
			Module: tester,
			ExecuteFunc: func(ctx context.Context) (any, error) {
				return tester.Execute(ctx)
			},
		}, nil
	})
}
