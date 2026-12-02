package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/charmbracelet/log"
)

// PortScanningResult holds the result of the PortScanning module execution.
type PortScanningResult struct {
	Target string `json:"target"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// PortScanning executes the port_scanning security technique.
type PortScanning struct {
	BaseModule
	Target  string
	results []PortScanningResult
	// scanPorts is the resolved port list from the scan_mode payload key
	// (empty = default common ports), and scanDialTimeout its optional
	// per-socket dial deadline override.
	scanPorts       []int
	scanDialTimeout time.Duration
	// scan is an optional test hook replacing the default PortScanner run.
	scan func(ctx context.Context) ([]portResult, error)
}

// NewPortScanning creates a new instance.
func NewPortScanning(target string) *PortScanning {
	return &PortScanning{
		BaseModule: BaseModule{
			Client:     NewHTTPClient(10 * time.Second),
			MaxThreads: 5,
		},
		Target: target,
	}
}

func (m *PortScanning) Execute(ctx context.Context) ([]PortScanningResult, error) {
	m.results = make([]PortScanningResult, 0)

	targetHost := ExtractTargetHost(m.Target)

	var portResults []portResult
	var err error
	if m.scan != nil {
		portResults, err = m.scan(ctx)
	} else {
		scanner := NewPortScanner(targetHost, m.scanPorts)
		scanner.SetThreads(m.MaxThreads)
		if m.scanDialTimeout > 0 {
			scanner.Timeout = m.scanDialTimeout
		}
		if len(m.scanPorts) > 0 {
			portResults, err = scanner.Scan(ctx)
		} else {
			// Use the existing PortScanner component and scan top common ports.
			portResults, err = scanner.ScanCommonPorts(ctx)
		}
	}
	if err != nil && ctx.Err() == nil {
		return m.results, err
	}

	openCount, closedCount, dialFailures := 0, 0, 0
	for _, pr := range portResults {
		switch pr.State {
		case "open":
			openCount++
			detail := fmt.Sprintf("Port %d is open. Banner: %s", pr.Port, pr.Banner)
			if pr.Service != "" {
				detail = fmt.Sprintf("Port %d is open. Service: %s. Banner: %s", pr.Port, pr.Service, pr.Banner)
			}
			m.results = append(m.results, PortScanningResult{
				Target: m.Target,
				Status: statusFromEvidence(EvidenceWeak, false),
				Detail: detail,
			})
		case "closed":
			closedCount++
		case "filtered":
			dialFailures++
		}
	}

	if openCount == 0 && ctx.Err() == nil {
		switch {
		case closedCount > 0 && dialFailures == 0:
			// A clean "all closed" verdict requires every scanned port to have
			// been definitively refused; any dial failure leaves those ports
			// unverified, so the run stays inconclusive.
			m.results = append(m.results, PortScanningResult{
				Target: m.Target,
				Status: statusFromEvidence(EvidenceConfirmed, true),
				Detail: "Target host was reachable and all scanned common ports are closed.",
			})
		default:
			m.results = append(m.results, PortScanningResult{
				Target: m.Target,
				Status: statusFromEvidence(EvidenceWeak, false),
				Detail: fmt.Sprintf("Port scan could not verify all common ports on %s: %d closed, %d of %d dial attempts errored (filtered); unverified ports need a reachable-network re-scan.", targetHost, closedCount, dialFailures, len(portResults)),
			})
		}
	}

	return m.results, ctx.Err()
}

func init() {
	RegisterModule("port_scanning", func(payload map[string]any, onLog func(string)) (ExecutableModule, error) {

		target := PayloadString(payload, "url", "")
		onLog(fmt.Sprintf("Starting PortScanning on: %s", target))

		tester := NewPortScanning(target)

		// scan_mode selects the port list ("common" by default, "top100",
		// "full", or "custom" driven by the ports payload key); absent or
		// invalid values fall back to "common" inside ResolveScanPorts.
		scanPorts, scanDialTimeout := ResolveScanPorts(PayloadString(payload, "scan_mode", "common"), PayloadString(payload, "ports", ""))
		tester.scanPorts = scanPorts
		tester.scanDialTimeout = scanDialTimeout

		return ModuleWrapper{
			Module: tester,
			ExecuteFunc: func(ctx context.Context) (any, error) {
				return tester.Execute(ctx)
			},
		}, nil
	})
}

// PortScanner performs TCP port scanning on a target host
type PortScanner struct {
	Target  string
	Ports   []int
	Timeout time.Duration
	Threads int
	results map[int]portResult
	mu      sync.Mutex
}

type portResult struct {
	Port    int    `json:"port"`
	State   string `json:"state"`
	Banner  string `json:"banner,omitempty"`
	Service string `json:"service,omitempty"`
}

// NewPortScanner creates a new port scanner instance
func NewPortScanner(target string, ports []int) *PortScanner {
	return &PortScanner{
		Target:  target,
		Ports:   ports,
		Timeout: 2 * time.Second,
		Threads: 100,
		results: make(map[int]portResult),
	}
}

// SetThreads sets the number of concurrent scanning threads (default: 100)
func (ps *PortScanner) SetThreads(count int) {
	if count < 1 {
		count = 1
	}
	ps.Threads = count
}

// Scan performs the port scan and returns results
func (ps *PortScanner) Scan(ctx context.Context) ([]portResult, error) {
	var wg sync.WaitGroup
	jobs := make(chan int, len(ps.Ports))

	// Distribute port jobs across worker goroutines
	for i := 0; i < ps.Threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for port := range jobs {
				if ctx.Err() != nil {
					return
				}
				result := ps.scanPort(ctx, port)
				ps.mu.Lock()
				ps.results[port] = result
				ps.mu.Unlock()
			}
		}()
	}

	// Send all ports to the job channel
	for _, port := range ps.Ports {
		jobs <- port
	}
	close(jobs)

	// Wait for all workers to complete
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		return ps.sortAndReturnResults(), nil
	case <-ctx.Done():
		<-done
		return ps.getPartialResults(), ctx.Err()
	}
}

// scanPort performs a TCP connect scan on a single port
func (ps *PortScanner) scanPort(ctx context.Context, port int) portResult {
	addr := net.JoinHostPort(ps.Target, fmt.Sprintf("%d", port))

	if ctx.Err() != nil {
		// Ports in flight at cancellation must not be recorded as "closed";
		// report a neutral state instead.
		return portResult{Port: port, State: "skipped"}
	}

	dialer := net.Dialer{Timeout: ps.Timeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		if ctx.Err() != nil {
			return portResult{Port: port, State: "skipped"}
		}
		if errors.Is(err, syscall.ECONNREFUSED) {
			// Immediate RST means the host is reachable and the port is closed.
			return portResult{Port: port, State: "closed"}
		}
		return portResult{Port: port, State: "filtered"}
	}
	defer conn.Close()

	// Try to read banner for open ports
	_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buffer := make([]byte, 1024)
	n, _ := conn.Read(buffer)

	if n > 0 {
		banner := string(buffer[:n])
		service := classifyService(banner)
		// Clean up banner for display
		if len(banner) > 200 {
			banner = banner[:200]
		}
		return portResult{Port: port, State: "open", Banner: banner, Service: service}
	}

	return portResult{Port: port, State: "open"}
}

// sortAndReturnResults sorts results by port number and returns them as a slice
func (ps *PortScanner) sortAndReturnResults() []portResult {
	ps.mu.Lock()
	defer ps.mu.Unlock()

	sorted := make([]int, 0, len(ps.results))
	for port := range ps.results {
		sorted = append(sorted, port)
	}

	sort.Ints(sorted)

	orderedResults := make([]portResult, len(sorted))
	for i, port := range sorted {
		orderedResults[i] = ps.results[port]
	}
	return orderedResults
}

// getPartialResults returns currently collected results during cancellation
func (ps *PortScanner) getPartialResults() []portResult {
	return ps.sortAndReturnResults()
}

// ScanCommonPorts scans a minimal set of highly common web and remote administration ports
func (ps *PortScanner) ScanCommonPorts(ctx context.Context) ([]portResult, error) {
	ps.Ports = append([]int(nil), commonScanPorts...)
	return ps.Scan(ctx)
}

// commonScanPorts is the default minimal set of highly common web and
// remote administration ports, preserved from the original hardcoded scan.
var commonScanPorts = []int{
	21, 22, 80, 443, 3306, 5432, 8080, 8443,
}

// top100ScanPorts is the canonical nmap top-100 TCP port list, copied from
// the public nmap-services frequency order (https://svn.nmap.org/nmap/nmap-services),
// used by scan_mode "top100".
var top100ScanPorts = []int{
	80, 23, 443, 21, 22, 25, 3389, 110, 445, 139, 143, 53, 135, 3306, 8080,
	1723, 111, 995, 993, 5900, 1025, 587, 8888, 199, 1720, 465, 548, 113, 81,
	6001, 10000, 514, 5060, 179, 1026, 2000, 8443, 8000, 32768, 554, 26, 1433,
	49152, 2001, 515, 8008, 49154, 1027, 5666, 646, 5000, 5631, 631, 49153,
	8081, 2049, 88, 79, 5800, 106, 2121, 1110, 49155, 6000, 513, 990, 5357,
	427, 49156, 543, 544, 5101, 144, 7, 389, 8009, 3128, 444, 9999, 5009,
	7070, 5190, 3000, 5432, 1900, 3986, 13, 1029, 9, 5051, 6646, 49157, 1028,
	873, 1755, 2717, 4899, 9100, 119, 37,
}

// fullPortDialTimeout is the per-socket connect deadline for scan_mode
// "full": a 1-65535 sweep only completes under the configured threads when
// unreachable ports do not each wait out the scanner's full dial timeout.
const fullPortDialTimeout = 500 * time.Millisecond

// ParsePortList parses a comma-separated list of TCP port numbers. Any
// malformed or out-of-range entry invalidates the whole list, which is
// reported as an empty slice so callers fall back to the common ports.
func ParsePortList(spec string) []int {
	ports := make([]int, 0, 8)
	for _, field := range strings.Split(spec, ",") {
		field = strings.TrimSpace(field)
		port, err := strconv.Atoi(field)
		if err != nil || port < 1 || port > 65535 {
			return nil
		}
		ports = append(ports, port)
	}
	return ports
}

// FullPortList returns every TCP port from 1 to 65535 in ascending order,
// for scan_mode "full".
func FullPortList() []int {
	ports := make([]int, 0, 65535)
	for port := 1; port <= 65535; port++ {
		ports = append(ports, port)
	}
	return ports
}

// ResolveScanPorts resolves a scan_mode payload key with its "ports"
// companion into the port list to scan plus the per-socket dial deadline
// (0 keeps the scanner's default). An absent mode, an unrecognized mode, or
// a custom list that fails to parse falls back to the common ports with a
// logged warning.
func ResolveScanPorts(scanMode string, portsSpec string) ([]int, time.Duration) {
	switch scanMode {
	case "", "common":
		return append([]int(nil), commonScanPorts...), 0
	case "top100":
		return append([]int(nil), top100ScanPorts...), 0
	case "full":
		return FullPortList(), fullPortDialTimeout
	case "custom":
		ports := ParsePortList(portsSpec)
		if len(ports) == 0 {
			log.Warnf("scan_mode \"custom\": malformed ports %q; falling back to common ports", portsSpec)
			return append([]int(nil), commonScanPorts...), 0
		}
		return ports, 0
	default:
		log.Warnf("scan_mode %q not recognized; falling back to common ports", scanMode)
		return append([]int(nil), commonScanPorts...), 0
	}
}

// serviceSignatures identifies well-known application protocols from
// connection banners read during the scan.
var (
	// Banners such as "220 ProFTPD Server ready" or "220 Welcome to FTP".
	ftpBannerPattern = regexp.MustCompile(`^220[ -][^\r\n]*FTP`)
	// Redis error replies like "-ERR unknown command 'GET'...Redis".
	redisErrorPattern = regexp.MustCompile(`^-ERR[^\r\n]*Redis`)
)

// classifyService maps a connection banner to a well-known service name;
// an empty string means no signature matched.
func classifyService(banner string) string {
	lower := strings.ToLower(banner)
	switch {
	case strings.Contains(banner, "SSH-"):
		return "SSH"
	case strings.Contains(banner, "HTTP/1"):
		return "HTTP"
	case strings.Contains(banner, "MySQL"), strings.Contains(banner, "MariaDB"):
		return "MySQL"
	case strings.Contains(banner, "PostgreSQL"):
		return "PostgreSQL"
	case ftpBannerPattern.MatchString(banner):
		return "FTP"
	case strings.Contains(lower, "smtp"):
		return "SMTP"
	case redisErrorPattern.MatchString(banner), strings.Contains(banner, "+PONG"):
		return "Redis"
	case strings.Contains(banner, "MongoDB"), strings.Contains(banner, "mongod"):
		return "MongoDB"
	}
	return ""
}
