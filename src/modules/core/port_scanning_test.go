package core

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestPortScanning_Execute_OpenPort(t *testing.T) {
	module := newPortScanning("http://example.com")
	module.scan = func(ctx context.Context) ([]portResult, error) {
		return []portResult{
			{Port: 80, State: "open", Banner: "nginx"},
			{Port: 22, State: "closed"},
		}, nil
	}

	result, err := module.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	if len(result) != 1 {
		t.Fatalf("Expected exactly 1 result for the open port, got %d: %+v", len(result), result)
	}
	if result[0].Status != "inconclusive" {
		t.Errorf("Expected status %q for an open-port finding, got %q", "inconclusive", result[0].Status)
	}
	if !strings.Contains(result[0].Detail, "Port 80 is open") {
		t.Errorf("Expected detail to describe the open port, got %q", result[0].Detail)
	}
}

func TestPortScanning_Execute_AllClosedSecure(t *testing.T) {
	module := newPortScanning("http://example.com")
	module.scan = func(ctx context.Context) ([]portResult, error) {
		return []portResult{
			{Port: 80, State: "closed"},
			{Port: 443, State: "closed"},
		}, nil
	}

	result, err := module.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	if len(result) != 1 {
		t.Fatalf("Expected exactly 1 summary result, got %d: %+v", len(result), result)
	}
	if result[0].Status != "secure" {
		t.Errorf("Expected status %q when all ports are closed, got %q", "secure", result[0].Status)
	}
}

func TestPortScanning_Execute_AllDialsErrored(t *testing.T) {
	module := newPortScanning("http://dead-host.invalid")
	module.scan = func(ctx context.Context) ([]portResult, error) {
		return []portResult{
			{Port: 80, State: "filtered"},
			{Port: 443, State: "filtered"},
		}, nil
	}

	result, err := module.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	// A dead host must not be reported as silently clean.
	if len(result) != 1 {
		t.Fatalf("Expected exactly 1 inconclusive result for a dead host, got %d: %+v", len(result), result)
	}
	if result[0].Status != "inconclusive" {
		t.Errorf("Expected status %q when every dial errored, got %q", "inconclusive", result[0].Status)
	}
	if !strings.Contains(result[0].Detail, "errored") {
		t.Errorf("Expected detail to mention dial failures, got %q", result[0].Detail)
	}
}

func TestPortScanning_Execute_MixedClosedAndFilteredInconclusive(t *testing.T) {
	module := newPortScanning("http://example.com")
	module.scan = func(ctx context.Context) ([]portResult, error) {
		return []portResult{
			{Port: 80, State: "closed"},
			{Port: 443, State: "closed"},
			{Port: 22, State: "filtered"},
		}, nil
	}

	result, err := module.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	// Filtered dials leave those ports unverified: the "all ports closed"
	// secure summary must not fire while any dial attempt errored.
	if len(result) != 1 {
		t.Fatalf("Expected exactly 1 summary result, got %d: %+v", len(result), result)
	}
	if result[0].Status != "inconclusive" {
		t.Errorf("Expected inconclusive while filtered ports remain unverified, got %q", result[0].Status)
	}
	if !strings.Contains(result[0].Detail, "unverified") {
		t.Errorf("Expected detail to name unverified ports, got %q", result[0].Detail)
	}
}

func TestPortScanning_Execute_ScanError(t *testing.T) {
	module := newPortScanning("http://example.com")
	module.scan = func(ctx context.Context) ([]portResult, error) {
		return nil, errors.New("scan exploded")
	}

	_, err := module.Execute(context.Background())
	if err == nil || err.Error() != "scan exploded" {
		t.Fatalf("Expected scan error to propagate, got %v", err)
	}
}

func TestPortScanning_Execute_CanceledContext(t *testing.T) {
	module := newPortScanning("http://example.com")
	module.scan = func(ctx context.Context) ([]portResult, error) {
		return nil, ctx.Err()
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := module.Execute(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Expected context.Canceled, got %v", err)
	}
}

func TestPortScanning_ExtractTargetHost(t *testing.T) {
	cases := []struct {
		target   string
		expected string
	}{
		{"http://example.com", "example.com"},
		{"http://example.com:8080/app", "example.com"},
		{"https://example.com", "example.com"},
		{"http://[::1]:8080/app", "::1"},
		{"http://[::1]/", "::1"},
		{"example.com", "example.com"},
		{"[::1]:443", "::1"},
		{"example.com:8443", "example.com"},
	}

	for _, tc := range cases {
		if got := ExtractTargetHost(tc.target); got != tc.expected {
			t.Errorf("ExtractTargetHost(%q) = %q, expected %q", tc.target, got, tc.expected)
		}
	}
}

func TestNewPortScanner(t *testing.T) {
	target := "127.0.0.1"
	ports := []int{80, 443}
	scanner := newPortScanner(target, ports)

	if scanner.Target != target {
		t.Errorf("Expected target %s, got %s", target, scanner.Target)
	}

	if len(scanner.Ports) != len(ports) {
		t.Errorf("Expected %d ports, got %d", len(ports), len(scanner.Ports))
	}
}

func TestSetThreads(t *testing.T) {
	scanner := newPortScanner("127.0.0.1", []int{80})
	scanner.SetThreads(50)

	if scanner.Threads != 50 {
		t.Errorf("Expected 50 threads, got %d", scanner.Threads)
	}

	// Test boundary
	scanner.SetThreads(0)
	if scanner.Threads != 1 {
		t.Errorf("Expected threads to default to 1 when set to <1, got %d", scanner.Threads)
	}
}

func TestPortScanner_Scan(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Failed to start listener: %v", err)
	}
	defer ln.Close()

	addr := ln.Addr().(*net.TCPAddr)
	port := addr.Port

	scanner := newPortScanner("127.0.0.1", []int{port, port + 1, port + 2})

	ctx := context.Background()

	_, err = scanner.Scan(ctx)
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	results := scanner.sortAndReturnResults()

	found := false
	for _, res := range results {
		if res.Port == port && res.State == "open" {
			found = true
			break
		}
	}

	if !found {
		t.Errorf("Expected to find port %d open, got results: %+v", port, results)
	}
}

func TestPortScanner_Execute_CanceledContext(t *testing.T) {
	scanner := newPortScanner("example.com", []int{80})
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Cancel immediately

	_, _ = scanner.Scan(ctx)
}

func TestPortScanner_Execute_InvalidURL(t *testing.T) {
	scanner := newPortScanner("invalid-url-:foo", []int{80})
	ctx := context.Background()
	_, _ = scanner.Scan(ctx)
}

// TestPortScanner_Scan_ClosedPortRefused pins the closed-vs-filtered semantics:
// an immediate ECONNREFUSED from a reachable host must classify as "closed",
// not as "filtered".
func TestPortScanner_Scan_ClosedPortRefused(t *testing.T) {
	// Grab a port, then release it so nothing is listening on it.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Failed to reserve listener: %v", err)
	}
	closedPort := ln.Addr().(*net.TCPAddr).Port
	if err := ln.Close(); err != nil {
		t.Fatalf("Failed to release listener: %v", err)
	}

	scanner := newPortScanner("127.0.0.1", []int{closedPort})
	results, err := scanner.Scan(context.Background())
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	if len(results) != 1 {
		t.Fatalf("Expected 1 result, got %d: %+v", len(results), results)
	}
	if results[0].State != "closed" {
		t.Errorf("Expected state %q for connection-refused port, got %q", "closed", results[0].State)
	}
}

// TestPortScanner_ScanPort_CancelledContext pins that ports in flight at
// cancellation report a neutral state instead of being recorded as "closed".
func TestPortScanner_ScanPort_CancelledContext(t *testing.T) {
	scanner := newPortScanner("127.0.0.1", []int{59999})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	result := scanner.scanPort(ctx, 59999)
	if result.State != "skipped" {
		t.Errorf("Expected neutral state %q for port in flight at cancellation, got %q", "skipped", result.State)
	}
	if result.Banner != "" {
		t.Errorf("Expected empty banner for a skipped port, got %q", result.Banner)
	}
}

// startBannerListener opens a TCP listener on an ephemeral loopback port and
// serves banner to every accepted connection (mimicking a banner-first
// service such as SSH).
func startBannerListener(t *testing.T, banner string) (net.Listener, int) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Failed to open listener: %v", err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_, _ = io.WriteString(conn, banner)
			conn.Close()
		}
	}()
	return listener, listener.Addr().(*net.TCPAddr).Port
}

func TestResolveScanPorts(t *testing.T) {
	commonPorts := []int{21, 22, 80, 443, 3306, 5432, 8080, 8443}

	t.Run("default and common preserve behavior", func(t *testing.T) {
		for _, mode := range []string{"", "common"} {
			ports, dialTimeout := ResolveScanPorts(mode, "")
			if dialTimeout != 0 {
				t.Errorf("mode %q: expected default dial timeout, got %v", mode, dialTimeout)
			}
			if fmt.Sprint(ports) != fmt.Sprint(commonPorts) {
				t.Errorf("mode %q: expected common ports, got %v", mode, ports)
			}
		}
	})

	t.Run("unrecognized mode falls back to common", func(t *testing.T) {
		ports, _ := ResolveScanPorts("aggressive", "")
		if fmt.Sprint(ports) != fmt.Sprint(commonPorts) {
			t.Errorf("expected common ports for unrecognized mode, got %v", ports)
		}
	})

	t.Run("top100 is the canonical nmap list", func(t *testing.T) {
		ports, dialTimeout := ResolveScanPorts("top100", "")
		if len(ports) != 100 {
			t.Fatalf("expected 100 ports, got %d", len(ports))
		}
		if dialTimeout != 0 {
			t.Errorf("expected default dial timeout for top100, got %v", dialTimeout)
		}
		seen := make(map[int]bool, len(ports))
		for _, port := range ports {
			if seen[port] {
				t.Errorf("duplicate port %d in top100 list", port)
			}
			seen[port] = true
		}
		for _, want := range []int{80, 443, 8080, 8443, 3306, 5432} {
			if !seen[want] {
				t.Errorf("top100 list missing common port %d", want)
			}
		}
		// Frequency order: 80 must be first, per public nmap-services data.
		if ports[0] != 80 {
			t.Errorf("expected port 80 first in frequency order, got %d", ports[0])
		}
	})

	t.Run("custom parses comma-separated ports", func(t *testing.T) {
		ports, _ := ResolveScanPorts("custom", "1521, 8443")
		if fmt.Sprint(ports) != "[1521 8443]" {
			t.Errorf("expected [1521 8443], got %v", ports)
		}
	})

	t.Run("malformed custom falls back to common", func(t *testing.T) {
		for _, spec := range []string{"", "abc", "80,,443", "-1", "70000", "80;443"} {
			ports, _ := ResolveScanPorts("custom", spec)
			if fmt.Sprint(ports) != fmt.Sprint(commonPorts) {
				t.Errorf("custom %q: expected common fallback, got %v", spec, ports)
			}
		}
	})

	t.Run("full returns the complete TCP range", func(t *testing.T) {
		ports, dialTimeout := ResolveScanPorts("full", "")
		if len(ports) != 65535 || ports[0] != 1 || ports[65534] != 65535 {
			t.Fatalf("expected ports 1-65535, got len %d first %d last %d", len(ports), ports[0], ports[len(ports)-1])
		}
		if dialTimeout != 500*time.Millisecond {
			t.Errorf("expected 500ms full-mode dial deadline, got %v", dialTimeout)
		}
	})
}

func TestParsePortList(t *testing.T) {
	if got := ParsePortList("21, 8080,65535"); fmt.Sprint(got) != "[21 8080 65535]" {
		t.Errorf("expected [21 8080 65535], got %v", got)
	}
	for _, spec := range []string{"", "abc", "0", "65536", "1,2,x"} {
		if got := ParsePortList(spec); len(got) != 0 {
			t.Errorf("expected empty result for %q, got %v", spec, got)
		}
	}
}

func TestPortScanner_ScanCustomFindsListener(t *testing.T) {
	listener, port := startBannerListener(t, "")
	defer listener.Close()

	ports, _ := ResolveScanPorts("custom", strconv.Itoa(port))
	scanner := newPortScanner("127.0.0.1", ports)
	results, err := scanner.Scan(context.Background())
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	found := false
	for _, result := range results {
		if result.Port == port && result.State == "open" {
			found = true
		}
	}
	if !found {
		t.Fatalf("Expected ephemeral port %d to be found open, got %+v", port, results)
	}
}

func TestPortScanner_Top100IncludesListener(t *testing.T) {
	// Bind the listener to the first free port from the top100 list so the
	// scan in top100 mode can be asserted to include it.
	var listener net.Listener
	var port int
	for _, candidate := range top100ScanPorts {
		l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", candidate))
		if err != nil {
			continue
		}
		listener, port = l, candidate
		break
	}
	if listener == nil {
		t.Fatal("No port from the top100 list was free to bind")
	}
	defer listener.Close()

	ports, _ := ResolveScanPorts("top100", "")
	scanner := newPortScanner("127.0.0.1", ports)
	scanner.SetThreads(100)
	results, err := scanner.Scan(context.Background())
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	found := false
	for _, result := range results {
		if result.Port == port && result.State == "open" {
			found = true
		}
	}
	if !found {
		t.Fatalf("Expected top100 scan to include listener port %d as open, got %+v", port, results)
	}
}

func TestPortScanner_ServiceFromBanner(t *testing.T) {
	listener, port := startBannerListener(t, "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4\r\n")
	defer listener.Close()

	scanner := newPortScanner("127.0.0.1", []int{port})
	results, err := scanner.Scan(context.Background())
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}
	if len(results) != 1 || results[0].State != "open" {
		t.Fatalf("Expected the banner port to be open, got %+v", results)
	}
	if results[0].Service != "SSH" {
		t.Errorf("Expected Service \"SSH\" from an OpenSSH banner, got %q", results[0].Service)
	}
	if results[0].Banner != "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4\r\n" {
		t.Errorf("Expected banner to be preserved verbatim, got %q", results[0].Banner)
	}
}

func TestPortScanner_FullModeBoundedToPortSlice(t *testing.T) {
	listener, port := startBannerListener(t, "")
	defer listener.Close()

	// Full mode resolves 1-65535; the scanner's port list is injectable, so
	// bound the sweep to a small slice that includes the listener.
	fullPorts := FullPortList()
	if len(fullPorts) != 65535 || fullPorts[0] != 1 || fullPorts[len(fullPorts)-1] != 65535 {
		t.Fatalf("Expected FullPortList to cover 1-65535, got len %d", len(fullPorts))
	}
	scanner := newPortScanner("127.0.0.1", []int{port - 1, port, port + 1})
	scanner.SetThreads(2)
	results, err := scanner.Scan(context.Background())
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}
	if len(results) != 3 {
		t.Fatalf("Expected results for the 3 injected ports, got %+v", results)
	}
	if results[0].State != "closed" || results[2].State != "closed" {
		t.Errorf("Expected neighbors to be closed, got %+v", results)
	}
	if results[1].Port != port || results[1].State != "open" {
		t.Errorf("Expected listener port %d open, got %+v", port, results[1])
	}
}

func TestClassifyService(t *testing.T) {
	cases := map[string]string{
		"SSH-2.0-OpenSSH_9.6":                           "SSH",
		"HTTP/1.1 200 OK\r\nServer: nginx":              "HTTP",
		"5.5.5-10.6.7-MariaDB\x00":                      "MySQL",
		"PostgreSQL 15.4":                               "PostgreSQL",
		"220 ProFTPD Server ready":                      "FTP",
		"220 Welcome to the FTP service":                "FTP",
		"220 smtp.example.com ESMTP Postfix":            "SMTP",
		"220 mail.example.com ESMTP Exim":               "SMTP",
		"-ERR unknown command 'GET', with args...Redis": "Redis",
		"+PONG": "Redis",
		"It looks like you are trying to connect to MongoDB": "MongoDB",
		"mongod 6.0.2":        "MongoDB",
		"nginx is the answer": "",
	}
	for banner, want := range cases {
		if got := classifyService(banner); got != want {
			t.Errorf("classifyService(%q) = %q, want %q", banner, got, want)
		}
	}
}
