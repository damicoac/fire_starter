package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBindHostFromAddr(t *testing.T) {
	cases := map[string]string{
		"127.0.0.1:8765": "127.0.0.1",
		"0.0.0.0:8765":   "0.0.0.0",
		":8765":          "0.0.0.0",
		"[::1]:8765":     "::1",
		"localhost:9000": "localhost",
	}
	for in, want := range cases {
		if got := bindHostFromAddr(in); got != want {
			t.Errorf("bindHostFromAddr(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestResolveServeAddrEnvPrecedence(t *testing.T) {
	t.Setenv("FIRE_STARTER_ADDR", "")
	t.Setenv("PORT", "")
	if got := resolveServeAddr(); got != "127.0.0.1:8765" {
		t.Fatalf("default addr = %q, want 127.0.0.1:8765", got)
	}

	t.Setenv("PORT", "9090")
	if got := resolveServeAddr(); got != "0.0.0.0:9090" {
		t.Fatalf("PORT addr = %q, want 0.0.0.0:9090", got)
	}

	t.Setenv("FIRE_STARTER_ADDR", "0.0.0.0:7777")
	if got := resolveServeAddr(); got != "0.0.0.0:7777" {
		t.Fatalf("FIRE_STARTER_ADDR = %q, want 0.0.0.0:7777", got)
	}
}

func TestResolveReportsDirByMode(t *testing.T) {
	t.Setenv("FIRE_STARTER_REPORTS_DIR", "")
	if got := resolveReportsDir(false); got != "reports" {
		t.Errorf("TUI mode default reportsDir = %q, want reports", got)
	}
	if got := resolveReportsDir(true); got != "" {
		t.Errorf("serve mode default reportsDir = %q, want empty (stateless)", got)
	}
	t.Setenv("FIRE_STARTER_REPORTS_DIR", "/data/reports")
	if got := resolveReportsDir(true); got != "/data/reports" {
		t.Errorf("env reportsDir = %q, want /data/reports", got)
	}
}

func TestResolveDenyCIDRsEnv(t *testing.T) {
	t.Setenv("FIRE_STARTER_DENY_CIDRS", "")
	if got := resolveDenyCIDRsEnv("127.0.0.1"); got != "" {
		t.Errorf("loopback deny CIDRs = %q, want empty", got)
	}
	if got := resolveDenyCIDRsEnv("0.0.0.0"); !strings.Contains(got, "169.254.169.254/32") {
		t.Errorf("non-loopback deny CIDRs = %q, want metadata CIDR", got)
	}
	t.Setenv("FIRE_STARTER_DENY_CIDRS", "10.0.0.0/8")
	if got := resolveDenyCIDRsEnv("0.0.0.0"); got != "10.0.0.0/8" {
		t.Errorf("override deny CIDRs = %q, want 10.0.0.0/8", got)
	}
}

func TestReadEnvOrFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(p, []byte("from-file-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEST_FS_SECRET", "")
	t.Setenv("TEST_FS_SECRET_FILE", p)
	if got := readEnvOrFile("TEST_FS_SECRET"); got != "from-file-secret" {
		t.Fatalf("readEnvOrFile = %q, want from-file-secret", got)
	}
	t.Setenv("TEST_FS_SECRET", "from-env")
	if got := readEnvOrFile("TEST_FS_SECRET"); got != "from-env" {
		t.Fatalf("readEnvOrFile env precedence = %q, want from-env", got)
	}
}
