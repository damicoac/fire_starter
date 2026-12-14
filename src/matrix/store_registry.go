package matrix

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
)

// StoreOpener opens and migrates a Store for the given DSN.
type StoreOpener func(dsn string) (Store, error)

// StorePinger probes reachability of a backend without mutating global state.
type StorePinger func(ctx context.Context, dsn string) error

type registeredStore struct {
	open StoreOpener
	ping StorePinger
}

var (
	storeRegMu    sync.RWMutex
	storeRegistry = make(map[string]registeredStore)
)

// RegisterStore registers a named persistence backend (e.g. "postgres",
// "sqlite", "memory", "mysql"). Backends call this from init().
func RegisterStore(name string, opener StoreOpener, pinger StorePinger) {
	canonical := normalizeBackendName(name)
	if canonical == "" || opener == nil {
		return
	}
	storeRegMu.Lock()
	storeRegistry[canonical] = registeredStore{open: opener, ping: pinger}
	storeRegMu.Unlock()
}

// registeredStoreBackends returns the sorted canonical names of all registered
// persistence backends.
func registeredStoreBackends() []string {
	storeRegMu.RLock()
	defer storeRegMu.RUnlock()
	names := make([]string, 0, len(storeRegistry))
	for k := range storeRegistry {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

func normalizeBackendName(name string) string {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "postgres", "postgresql", "pg":
		return "postgres"
	case "sqlite", "sqlite3":
		return "sqlite"
	case "memory", "mem", "inmemory":
		return "memory"
	case "mysql", "mariadb":
		return "mysql"
	default:
		return strings.ToLower(strings.TrimSpace(name))
	}
}

// ConfiguredBackend returns the normalized value of FIRE_STARTER_DB_BACKEND
// (empty when unset).
func ConfiguredBackend() string {
	return normalizeBackendName(os.Getenv("FIRE_STARTER_DB_BACKEND"))
}

// DetectBackend determines which Store backend should handle dsn.
//
// Precedence:
//  1. Explicit URI scheme on dsn (postgres://, sqlite://, file:, memory://, mysql://).
//  2. Configured FIRE_STARTER_DB_BACKEND env var.
//  3. Structural inference: keyword=value pairs -> postgres; local path / :memory: -> sqlite.
func DetectBackend(dsn string) string {
	trimmed := strings.TrimSpace(dsn)
	lower := strings.ToLower(trimmed)

	switch {
	case strings.HasPrefix(lower, "postgres://"), strings.HasPrefix(lower, "postgresql://"):
		return "postgres"
	case strings.HasPrefix(lower, "sqlite://"), strings.HasPrefix(lower, "sqlite3://"), strings.HasPrefix(lower, "file:"):
		return "sqlite"
	case strings.HasPrefix(lower, "memory://"):
		return "memory"
	case strings.HasPrefix(lower, "mysql://"):
		return "mysql"
	case lower == ":memory:":
		return "sqlite"
	}

	// Unambiguous local SQLite database file paths (e.g. -replay fire_starter.db
	// or /data/fire_starter.db) resolve to sqlite even if a container sets
	// FIRE_STARTER_DB_BACKEND=postgres.
	if !strings.Contains(trimmed, "=") && !strings.Contains(trimmed, "://") {
		if strings.HasSuffix(lower, ".db") || strings.HasSuffix(lower, ".sqlite") || strings.HasSuffix(lower, ".sqlite3") {
			return "sqlite"
		}
	}

	if envBackend := ConfiguredBackend(); envBackend != "" {
		return envBackend
	}

	if trimmed == "" {
		return "sqlite"
	}

	// Keyword/value Postgres DSNs (e.g. "host=localhost dbname=fire_starter")
	// contain at least one valid key=value pair.
	if fields, ok := parseKeywordDSNFields(trimmed); ok && len(fields) > 0 {
		for _, f := range fields {
			switch f.key {
			case "host", "hostaddr", "port", "dbname", "user", "password", "sslmode", "connect_timeout":
				return "postgres"
			}
		}
	}

	// Bare filesystem path (e.g. "fire_starter.db", "/data/fire_starter.db").
	return "sqlite"
}

// OpenStore opens a Store using dsn (resolving via ResolveDBURI when empty)
// and auto-detecting the backend.
func OpenStore(dsn string) (Store, error) {
	resolved := strings.TrimSpace(dsn)
	if resolved == "" {
		resolved = ResolveDBURI()
	}
	backend := DetectBackend(resolved)
	return OpenStoreWithBackend(backend, resolved)
}

func resolveStoreDriver(backend, dsn string) (registeredStore, string, error) {
	canonical := normalizeBackendName(backend)
	if canonical == "" {
		canonical = DetectBackend(dsn)
	}
	dsn = strings.TrimSpace(dsn)
	if dsn == "" {
		switch canonical {
		case "sqlite":
			dsn = DefaultLocalSQLiteURI
		case "memory":
			dsn = "memory://"
		default:
			return registeredStore{}, "", fmt.Errorf("%w: backend %q requires a connection URI (set FIRE_STARTER_DB_URI or DATABASE_URL)", ErrDBNotInitialized, canonical)
		}
	}

	storeRegMu.RLock()
	entry, ok := storeRegistry[canonical]
	storeRegMu.RUnlock()
	if !ok {
		return registeredStore{}, "", fmt.Errorf("unsupported database backend %q (registered backends: %s)", canonical, strings.Join(registeredStoreBackends(), ", "))
	}
	return entry, dsn, nil
}

// OpenStoreWithBackend opens a Store for an explicit backend name and DSN.
func OpenStoreWithBackend(backend, dsn string) (Store, error) {
	entry, resolved, err := resolveStoreDriver(backend, dsn)
	if err != nil {
		return nil, err
	}
	return entry.open(resolved)
}

// PingStore checks reachability of dsn without mutating the package singleton.
func PingStore(ctx context.Context, dsn string) error {
	resolved := strings.TrimSpace(dsn)
	if resolved == "" {
		resolved = ResolveDBURI()
	}
	entry, resolved, err := resolveStoreDriver("", resolved)
	if err != nil {
		return err
	}
	if entry.ping != nil {
		return entry.ping(ctx, resolved)
	}
	st, err := entry.open(resolved)
	if err != nil {
		return err
	}
	defer st.Close()
	return st.Ping(ctx)
}
