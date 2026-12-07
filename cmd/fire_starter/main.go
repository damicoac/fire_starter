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
	"strconv"
	"strings"
	"syscall"
	"time"

	"fire_starter/src/agent"
	"fire_starter/src/executor"
	"fire_starter/src/matrix"
	"fire_starter/src/mcp"
	core "fire_starter/src/modules/core"
	"fire_starter/src/scope"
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
	oobHost      = flag.String("oob-host", "", "Public host[:port] of this scanner reachable by targets for out-of-band (OOB) callbacks (env: FIRE_STARTER_OOB_HOST)")
	oobAddr      = flag.String("oob-addr", "", "Optional dedicated listen address for the multiplexed OOB callback listener in -serve mode (env: FIRE_STARTER_OOB_ADDR); empty serves callbacks on /oob/{id} on the main HTTP port")
	fresh        = flag.Bool("fresh", false, "start a clean assessment: clear persisted engagement state (phase, tools, sitemap, findings) for the target before running")
	replayPath   = flag.String("replay", "", "Database URI or local SQLite path to replay stored PoC requests from (no LLM required)")
	dbBackend    = flag.String("db-backend", "", "Database backend (sqlite, postgres, memory; env: FIRE_STARTER_DB_BACKEND)")
	dbURI        = flag.String("db-uri", "", "Database connection URI or local SQLite path (env: FIRE_STARTER_DB_URI / DATABASE_URL)")
	serveMode    = flag.Bool("serve", false, "run the headless REST API + Web UI server (no TUI)")
	serveAddr    = flag.String("addr", "127.0.0.1:8765", "listen address for -serve (env: FIRE_STARTER_ADDR or PORT)")
	serverURL    = flag.String("server", "", "drive a remote fire_starter API server from the TUI, e.g. http://127.0.0.1:8765")
	apiToken     = flag.String("api-token", "", "API bearer token required for non-loopback binds (env: FIRE_STARTER_API_TOKEN or FIRE_STARTER_API_TOKEN_FILE)")
	allowUnauth  = flag.Bool("allow-unauthenticated", false, "allow non-loopback -serve without an API token (use only behind an authenticating proxy/VPN; env: FIRE_STARTER_ALLOW_UNAUTHENTICATED)")
	corsOrigin   = flag.String("cors-origin", "", "Allow cross-origin API requests from this origin (env: FIRE_STARTER_CORS_ORIGIN)")
	maxScansFlag = flag.Int("max-scans", 2, "maximum concurrent API-driven scans (env: FIRE_STARTER_MAX_SCANS)")
	reportsDir   = flag.String("reports-dir", "", "optional directory to mirror scan reports on disk in -serve mode (env: FIRE_STARTER_REPORTS_DIR; empty keeps container stateless)")
	logFormat    = flag.String("log-format", "", "log format: text or json (env: FIRE_STARTER_LOG_FORMAT)")
	healthcheck  = flag.Bool("healthcheck", false, "probe the local -serve /healthz endpoint and exit 0 if healthy, 1 otherwise")
	scanWorker   = flag.Bool("scan-worker", false, "internal: run one scan as a worker subprocess (used by the API server)")
)

func main() {
	flag.Parse()

	configureLogging()

	if *healthcheck {
		os.Exit(runHealthcheck())
	}

	if *dbBackend != "" {
		_ = os.Setenv("FIRE_STARTER_DB_BACKEND", *dbBackend)
	}

	// Load the engagement config up front: the replay and MCP branches both
	// need it before the run-mode block, and without -config it yields the
	// defaults (db_uri stays empty; the DSN chain resolves at use time).
	cfg, err := agent.LoadConfig(*configPath)
	if err != nil {
		log.Fatalf("Failed loading config: %v", err)
	}
	if *dbURI != "" {
		cfg.DBURI = *dbURI
	}

	if *replayPath != "" {
		if *target != "" {
			fmt.Fprintln(os.Stderr, "Error: -replay and -target are mutually exclusive.")
			os.Exit(2)
		}

		defer matrix.CloseDB()

		replayInsecure := resolveTLSSkipVerify(cfg.TLSSkipVerify)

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

		if _, err := matrix.InitDB(cfg.DBURI); err != nil {
			log.Warnf("Failed to init findings database: %v", err)
		}

		decisions, err := executor.LoadDecisions()
		if err != nil {
			log.Fatalf("Failed to load decisions: %v", err)
		}
		exec, err := executor.New(decisions)
		if err != nil {
			log.Fatalf("Failed to initialize executor: %v", err)
		}
		exec.SetOOBPublicHost(cfg.OOBPublicHost)

		guard := agent.LoopbackScopeGuard()
		if *configPath != "" {
			guard = agent.ConfigScopeGuard(cfg)
		}
		mcpSrv := mcp.NewMCPServer(kg, exec, guard)

		mcpTLS := resolveTLSSkipVerify(cfg.TLSSkipVerify)
		if err := core.ConfigureTransport(core.TransportConfig{
			InsecureSkipVerify: mcpTLS,
			GuardDial:          guard.DialGuard(),
		}); err != nil {
			log.Fatalf("Failed to configure transport: %v", err)
		}

		if err := mcpSrv.ServeSTDIO(os.Stdin, os.Stdout); err != nil {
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
		token = readEnvOrFile("FIRE_STARTER_API_TOKEN")
	}
	allowUnauthEffective := *allowUnauth
	if !flagSet("allow-unauthenticated") {
		allowUnauthEffective = parseEnvBool("FIRE_STARTER_ALLOW_UNAUTHENTICATED")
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

	// Embedded (native Go binary default -> TUI + local SQLite) or headless
	// (-serve -> REST API + Web UI, Postgres in containers).
	addr := "127.0.0.1:0"
	bindHost := "127.0.0.1"
	if *serveMode {
		addr = resolveServeAddr()
		bindHost = bindHostFromAddr(addr)
	}

	effectiveDSN := strings.TrimSpace(cfg.DBURI)
	if effectiveDSN == "" {
		effectiveDSN = matrix.ResolveDBURI()
	}
	store, err := openStoreWithWait(effectiveDSN)
	if err != nil {
		backend := matrix.DetectBackend(effectiveDSN)
		log.Errorf("database (%s) unreachable: %v (dsn: %s)", backend, err, matrix.RedactDSN(effectiveDSN))
		if backend == "postgres" {
			log.Errorf("set FIRE_STARTER_DB_URI (or DATABASE_URL) to a reachable PostgreSQL instance, or run: docker compose up")
		}
		os.Exit(1)
	}

	maxScans := resolveMaxScans()
	cors := resolveCORSOrigin()
	effReportsDir := resolveReportsDir(*serveMode)
	effOOBHost := resolveOOBHost(cfg.OOBPublicHost)
	effOOBAddr := resolveOOBAddr()

	opts := []server.Option{
		server.WithHost(bindHost),
		server.WithToken(token),
		server.WithAllowUnauthenticated(allowUnauthEffective),
		server.WithStore(store),
		server.WithMaxScans(maxScans),
		server.WithCORSOrigin(cors),
		server.WithReportsDir(effReportsDir),
		server.WithDefaultOOBHost(effOOBHost),
	}

	if *serveMode {
		// Prevent API clients from redirecting scan workers to arbitrary DBs,
		// and keep the DB URI in the worker environment instead of writing
		// credentials to the temporary scan config JSON file.
		opts = append(opts, server.WithEnforceDBURI(""))
		extraEnv := []string{"FIRE_STARTER_DB_URI=" + effectiveDSN}

		// Base URL policy: allow custom base_url on loopback dev binds by
		// default; require explicit opt-in or allowlist on non-loopback binds.
		allowCustomBase, allowedBaseURLs := resolveBaseURLPolicy(bindHost)
		opts = append(opts, server.WithBaseURLPolicy(allowCustomBase, allowedBaseURLs))

		// Cloud metadata egress protection on non-loopback binds (or whenever
		// FIRE_STARTER_DENY_CIDRS is explicitly configured).
		if denyEnv := resolveDenyCIDRsEnv(bindHost); denyEnv != "" {
			extraEnv = append(extraEnv, "FIRE_STARTER_DENY_CIDRS="+denyEnv)
		}
		opts = append(opts, server.WithExtraWorkerEnv(extraEnv))

		// Multiplexed OOB callback broker so concurrent scans never fight over
		// ephemeral ports behind a reverse proxy or firewall.
		broker, berr := server.NewOOBBroker(effOOBAddr)
		if berr != nil {
			log.Fatalf("OOB broker: %v", berr)
		}
		opts = append(opts, server.WithOOBBroker(broker))
	}

	srv, err := server.New(opts...)
	if err != nil {
		log.Fatalf("API server: %v", err)
	}

	// Back-compat: -target X or a config-file target auto-starts one scan
	// through the same API path the TUI uses.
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
		log.Infof("fire_starter API listening on %s (db=%s)", apiBaseURL, store.Backend())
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
	_ = srv.Shutdown(shutdownCtx) // stops all worker subprocesses and OOB broker
	_ = httpSrv.Shutdown(shutdownCtx)
}

func configureLogging() {
	format := strings.ToLower(strings.TrimSpace(*logFormat))
	if format == "" {
		format = strings.ToLower(strings.TrimSpace(os.Getenv("FIRE_STARTER_LOG_FORMAT")))
	}
	if format == "json" {
		log.SetFormatter(log.JSONFormatter)
	}
}

func runHealthcheck() int {
	addr := resolveServeAddr()
	_, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		port = "8765"
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://127.0.0.1:" + port + "/healthz")
	if err != nil {
		fmt.Fprintf(os.Stderr, "healthcheck failed: %v\n", err)
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(os.Stderr, "healthcheck returned %s\n", resp.Status)
		return 1
	}
	return 0
}

func openStoreWithWait(dsn string) (matrix.Store, error) {
	backend := matrix.DetectBackend(dsn)
	waitSec := 0
	if raw := strings.TrimSpace(os.Getenv("FIRE_STARTER_DB_WAIT_SECONDS")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v >= 0 {
			waitSec = v
		}
	} else if backend != "sqlite" && backend != "memory" {
		waitSec = 15
	}

	deadline := time.Now().Add(time.Duration(waitSec) * time.Second)
	backoff := 500 * time.Millisecond
	var lastErr error
	for {
		store, err := matrix.InitStore(dsn)
		if err == nil {
			return store, nil
		}
		lastErr = err
		// Missing URI or unsupported backend won't heal by waiting.
		if errors.Is(err, matrix.ErrDBNotInitialized) || time.Now().After(deadline) {
			return nil, lastErr
		}
		log.Warnf("waiting for %s database (%s): %v", backend, matrix.RedactDSN(dsn), err)
		time.Sleep(backoff)
		if backoff < 2*time.Second {
			backoff *= 2
		}
	}
}

func resolveServeAddr() string {
	if flagSet("addr") {
		return *serveAddr
	}
	if v := strings.TrimSpace(os.Getenv("FIRE_STARTER_ADDR")); v != "" {
		return v
	}
	if port := strings.TrimSpace(os.Getenv("PORT")); port != "" {
		return "0.0.0.0:" + port
	}
	return *serveAddr
}

func resolveMaxScans() int {
	if flagSet("max-scans") {
		return *maxScansFlag
	}
	if raw := strings.TrimSpace(os.Getenv("FIRE_STARTER_MAX_SCANS")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			return v
		}
	}
	return *maxScansFlag
}

func resolveCORSOrigin() string {
	if flagSet("cors-origin") {
		return *corsOrigin
	}
	return strings.TrimSpace(os.Getenv("FIRE_STARTER_CORS_ORIGIN"))
}

func resolveReportsDir(isServe bool) string {
	if flagSet("reports-dir") {
		return strings.TrimSpace(*reportsDir)
	}
	if v := strings.TrimSpace(os.Getenv("FIRE_STARTER_REPORTS_DIR")); v != "" {
		if strings.EqualFold(v, "none") {
			return ""
		}
		return v
	}
	// Native local TUI mode mirrors reports into ./reports; headless -serve
	// runs statelessly by default (artifacts live in the database Store).
	if isServe {
		return ""
	}
	return "reports"
}

func resolveOOBHost(cfgHost string) string {
	if strings.TrimSpace(cfgHost) != "" {
		return strings.TrimSpace(cfgHost)
	}
	return strings.TrimSpace(os.Getenv("FIRE_STARTER_OOB_HOST"))
}

func resolveOOBAddr() string {
	if flagSet("oob-addr") {
		return strings.TrimSpace(*oobAddr)
	}
	return strings.TrimSpace(os.Getenv("FIRE_STARTER_OOB_ADDR"))
}

func resolveBaseURLPolicy(bindHost string) (bool, []string) {
	var allowed []string
	if raw := strings.TrimSpace(os.Getenv("FIRE_STARTER_ALLOWED_BASE_URLS")); raw != "" {
		for _, part := range strings.Split(raw, ",") {
			if p := strings.TrimSpace(part); p != "" {
				allowed = append(allowed, p)
			}
		}
	}
	if strings.TrimSpace(os.Getenv("FIRE_STARTER_ALLOW_CUSTOM_BASE_URL")) != "" {
		return parseEnvBool("FIRE_STARTER_ALLOW_CUSTOM_BASE_URL"), allowed
	}
	return server.IsLoopbackHost(bindHost), allowed
}

func resolveDenyCIDRsEnv(bindHost string) string {
	if v := strings.TrimSpace(os.Getenv("FIRE_STARTER_DENY_CIDRS")); v != "" {
		if strings.EqualFold(v, "none") {
			return ""
		}
		return v
	}
	if !server.IsLoopbackHost(bindHost) {
		return strings.Join(scope.DefaultCloudMetadataDenyCIDRs, ",")
	}
	return ""
}

// applyFlagOverrides applies the explicitly passed CLI flags onto the loaded
// config.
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

	if flagSet("efficiency") {
		cfg.EfficiencyMode = *efficiency
	}

	cfg.TLSSkipVerify = resolveTLSSkipVerify(cfg.TLSSkipVerify)

	if flagSet("oob-host") {
		cfg.OOBPublicHost = *oobHost
	} else {
		cfg.OOBPublicHost = resolveOOBHost(cfg.OOBPublicHost)
	}

	if flagSet("fresh") {
		cfg.FreshRun = *fresh
	}

	return cfg
}

func resolveTLSSkipVerify(cfgValue bool) bool {
	if flagSet("insecure-tls") {
		return *insecureTLS
	}
	return cfgValue
}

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
// loopback guard. An empty host (":8765") binds all interfaces and must be
// treated as non-loopback.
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

// readEnvOrFile reads envKey, or if unset reads the file path specified by
// envKey+"_FILE" (standard Docker/container secret convention).
func readEnvOrFile(envKey string) string {
	if v := strings.TrimSpace(os.Getenv(envKey)); v != "" {
		return v
	}
	if p := strings.TrimSpace(os.Getenv(envKey + "_FILE")); p != "" {
		if b, err := os.ReadFile(p); err == nil {
			return strings.TrimSpace(string(b))
		}
	}
	return ""
}

func parseEnvBool(envKey string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(envKey))) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}
