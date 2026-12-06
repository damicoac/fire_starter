package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"fire_starter/src/agent"
	"fire_starter/src/executor"
	"fire_starter/src/matrix"
	"fire_starter/src/mcp"
	core "fire_starter/src/modules/core"
	"fire_starter/src/server"
	"fire_starter/src/tui"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/log"
)

// CLI flags live at package scope so applyFlagOverrides (and the replay
// branch) can read them directly.
var (
	configPath   = flag.String("config", "", "Path to JSON config file")
	target       = flag.String("target", "", "Target IP or URL to test")
	provider     = flag.String("provider", "", "LLM provider (openai, anthropic, gemini, local)")
	modelName    = flag.String("model", "", "Model ID to use")
	baseURL      = flag.String("base-url", "", "Custom base URL for the provider")
	maxIters     = flag.Int("max-iters", 0, "Maximum execution loop iterations")
	verbose      = flag.Bool("verbose", false, "Enable verbose logging")
	efficiency   = flag.Bool("efficiency", true, "Enable efficiency mode to skip low value targets (default true, use -efficiency=false to disable)")
	mcpMode      = flag.Bool("mcp", false, "Run in Model Context Protocol (MCP) server mode via STDIO")
	insecureTLS  = flag.Bool("insecure-tls", false, "Skip TLS certificate verification (for self-signed lab endpoints only)")
	oobHost      = flag.String("oob-host", "", "Public host[:port] of this scanner reachable by targets for out-of-band (OOB) callbacks; required for remote blind OOB testing")
	fresh        = flag.Bool("fresh", false, "start a clean assessment: clear persisted engagement state (phase, tools, sitemap, findings) for the target before running")
	replayPath   = flag.String("replay", "", "DSN of the findings Postgres database (default: FIRE_STARTER_DB_URI / DATABASE_URL / built-in default); re-issue stored PoC requests and report which findings still reproduce (no LLM required)")
	serveMode    = flag.Bool("serve", false, "run the headless REST API server (no TUI)")
	serveAddr    = flag.String("addr", "127.0.0.1:8765", "listen address for -serve (and the embedded API server's guard)")
	serverURL    = flag.String("server", "", "drive a remote fire_starter API server from the TUI, e.g. http://127.0.0.1:8765")
	apiToken     = flag.String("api-token", "", "API bearer token required for non-loopback binds (env: FIRE_STARTER_API_TOKEN)")
	corsOrigin   = flag.String("cors-origin", "", "Allow cross-origin API requests from this origin (e.g. http://localhost:3000 or *)")
	maxScansFlag = flag.Int("max-scans", 2, "maximum concurrent API-driven scans")
	scanWorker   = flag.Bool("scan-worker", false, "internal: run one scan as a worker subprocess (used by the API server)")
)

func main() {
	flag.Parse()

	// Load the engagement config up front: the replay and MCP branches both
	// need it before the run-mode block, and without -config it yields the
	// defaults (db_uri stays empty; the DSN chain resolves at use time).
	cfg, err := agent.LoadConfig(*configPath)
	if err != nil {
		log.Fatalf("Failed loading config: %v", err)
	}

	if *replayPath != "" {
		if *target != "" {
			fmt.Fprintln(os.Stderr, "Error: -replay and -target are mutually exclusive.")
			os.Exit(2)
		}

		defer matrix.CloseDB()

		// -insecure-tls applies in replay mode exactly as in run mode: the
		// config file's tls_skip_verify is the default and an explicitly
		// passed flag overrides it.
		replayInsecure := cfg.TLSSkipVerify
		if flagSet("insecure-tls") {
			replayInsecure = *insecureTLS
		}

		report, err := agent.RunReplay(*replayPath, replayInsecure)
		if err != nil {
			log.Fatalf("Replay failed: %v", err)
		}
		fmt.Print(report)
		return
	}

	if *mcpMode {
		kg := matrix.NewKnowledgeGraph()
		defer kg.Close()
		defer matrix.CloseDB()

		// Persistence in MCP mode: initialize the findings database so
		// vulnerability and target-state records are actually written
		// instead of silently no-op'ing. A failure is logged but must not
		// abort the server.
		if _, err := matrix.InitDB(cfg.DBURI); err != nil {
			log.Warnf("Failed to init findings database: %v", err)
		}

		decisions, err := executor.LoadDecisions()
		if err != nil {
			log.Fatalf("Failed to load decisions: %v", err)
		}
		executor, err := executor.New(decisions)
		if err != nil {
			log.Fatalf("Failed to initialize executor: %v", err)
		}
		// Blind-OOB modules must call back to the configured public host
		// instead of silently falling back to loopback.
		executor.SetOOBPublicHost(cfg.OOBPublicHost)

		// Scope guard for MCP tool execution. Without a config file there is
		// no declared engagement scope, so we fail closed and only accept
		// loopback targets; with -config the allowed set is ip_whitelist
		// plus every IP the configured target resolves to.
		guard := agent.LoopbackScopeGuard()
		if *configPath != "" {
			guard = agent.ConfigScopeGuard(cfg)
		}
		server := mcp.NewMCPServer(kg, executor, guard)

		// Install TLS posture and the connect-time dial guard once, before
		// ServeSTDIO: the dial guard re-checks every resolved address the
		// shared transport actually connects to, closing the DNS-rebinding
		// window the check-time payload guard cannot see.
		// -insecure-tls applies in MCP mode exactly as in run mode: the
		// config file's tls_skip_verify is the default and an explicitly
		// passed flag overrides it.
		mcpTLS := cfg.TLSSkipVerify
		if flagSet("insecure-tls") {
			mcpTLS = *insecureTLS
		}
		if err := core.ConfigureTransport(core.TransportConfig{
			InsecureSkipVerify: mcpTLS,
			GuardDial:          guard.DialGuard(),
		}); err != nil {
			log.Fatalf("Failed to configure transport: %v", err)
		}

		if err := server.ServeSTDIO(os.Stdin, os.Stdout); err != nil {
			log.Fatalf("MCP Server error: %v", err)
		}
		return
	}
	// The worker branch sits before the DB defer so its exit path stays clean.
	if *scanWorker {
		if *configPath == "" {
			fmt.Fprintln(os.Stderr, "Error: -scan-worker requires -config.")
			os.Exit(2)
		}
		events := os.Stdout
		os.Stdout = os.Stderr // stray fmt.Print from modules must not corrupt the JSON protocol stream
		if err := server.RunScanWorker(*configPath, events); err != nil {
			os.Exit(1)
		}
		return
	}
	defer matrix.CloseDB()

	cfg = applyFlagOverrides(cfg)

	if cfg.Verbose {
		log.SetLevel(log.DebugLevel)
	}

	token := *apiToken
	if token == "" {
		token = os.Getenv("FIRE_STARTER_API_TOKEN")
	}

	// Remote TUI-only client mode.
	if *serverURL != "" {
		client := &tui.Client{BaseURL: strings.TrimRight(*serverURL, "/"), Token: token}
		p := tea.NewProgram(tui.NewAppModel(client), tea.WithAltScreen(), tea.WithMouseCellMotion())
		if _, err := p.Run(); err != nil {
			fmt.Printf("Alas, there's been an error: %v", err)
			os.Exit(1)
		}
		return
	}

	// Embedded (default) or headless (-serve) API server.
	addr := "127.0.0.1:0" // embedded: ephemeral loopback port
	bindHost := "127.0.0.1"
	if *serveMode {
		addr = *serveAddr
		bindHost = bindHostFromAddr(addr)
	}
	srv, err := server.New(server.WithHost(bindHost), server.WithToken(token), server.WithMaxScans(*maxScansFlag), server.WithCORSOrigin(*corsOrigin))
	if err != nil {
		log.Fatalf("API server: %v", err)
	}

	// Fail fast before binding/serving: with the findings store in
	// Postgres, a server without its database would only hand out errors.
	// Never bind the port when the DB is down.
	dsn := matrix.ResolveDBURI()
	pingCtx, pingCancel := context.WithTimeout(context.Background(), 5*time.Second)
	if err := matrix.Ping(pingCtx, dsn); err != nil {
		pingCancel()
		log.Errorf("postgres unreachable: %v (dsn: %s)", err, matrix.RedactDSN(dsn))
		log.Errorf("start the database with: scripts/start-db.sh start")
		os.Exit(1)
	}
	pingCancel()

	// Back-compat: -target X or a config-file target auto-starts one scan
	// through the same API path the TUI uses. No target opens the TUI on
	// the Scans tab instead (the old behavior fataled here).
	if cfg.Target != "" {
		if _, err := srv.StartScan(context.Background(), cfg); err != nil {
			log.Warnf("Failed to auto-start scan: %v", err)
		}
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("API listen on %s: %v", addr, err)
	}
	httpSrv := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() {
		if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Errorf("API server: %v", err)
		}
	}()
	apiBaseURL := fmt.Sprintf("http://%s", ln.Addr())

	if *serveMode {
		log.Infof("fire_starter API listening on %s", apiBaseURL)
		log.Infof("Web UI available at %s/", apiBaseURL)
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
		<-sig
	} else {
		client := &tui.Client{BaseURL: apiBaseURL, Token: token}
		p := tea.NewProgram(tui.NewAppModel(client), tea.WithAltScreen(), tea.WithMouseCellMotion())
		if _, err := p.Run(); err != nil {
			fmt.Printf("Alas, there's been an error: %v", err)
			os.Exit(1)
		}
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx) // stops all worker subprocesses
	_ = httpSrv.Shutdown(shutdownCtx)
}

// applyFlagOverrides applies the explicitly passed CLI flags onto the loaded
// config (extracted verbatim from the former inline block).
func applyFlagOverrides(cfg agent.Config) agent.Config {
	if *target != "" {
		cfg.Target = *target
	}
	if *provider != "" {
		cfg.Provider = *provider
	}
	if *modelName != "" {
		cfg.Model = *modelName
	}
	if *baseURL != "" {
		cfg.BaseURL = *baseURL
	}
	if *maxIters > 0 {
		cfg.MaxIters = *maxIters
	}
	if *verbose {
		cfg.Verbose = true
	}

	// Efficiency precedence: the config's efficiency_mode applies by default,
	// but an explicitly passed -efficiency flag overrides it — including
	// -efficiency=false over a defaulted true.
	if flagSet("efficiency") {
		cfg.EfficiencyMode = *efficiency
	}

	// TLS skip-verify precedence: the config file's tls_skip_verify applies
	// by default, but an explicitly passed -insecure-tls flag overrides it
	// (checked via flagSet, since flag.Bool defaults to false).
	if flagSet("insecure-tls") {
		cfg.TLSSkipVerify = *insecureTLS
	}

	// OOB host precedence: the config file's oob_public_host applies by
	// default, but an explicitly passed -oob-host flag overrides it.
	if flagSet("oob-host") {
		cfg.OOBPublicHost = *oobHost
	}

	if flagSet("fresh") {
		cfg.FreshRun = *fresh
	}

	return cfg
}

// flagSet reports whether the named command-line flag was explicitly passed
// (as opposed to keeping its default), via flag.Visit.
func flagSet(name string) bool {
	set := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == name {
			set = true
		}
	})
	return set
}

// bindHostFromAddr extracts the host component of a listen address for the
// loopback guard. The empty host (":8765") is a wildcard bind on every
// interface, so it must be judged non-loopback, never empty==loopback.
func bindHostFromAddr(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	if host == "" {
		return "0.0.0.0"
	}
	return host
}
