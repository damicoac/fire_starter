package matrix

import (
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
)

// DefaultLocalSQLiteURI is the zero-setup local database URI used when running
// the native Go binary without FIRE_STARTER_DB_URI, DATABASE_URL, or an
// explicit non-SQLite FIRE_STARTER_DB_BACKEND (containers bake in
// FIRE_STARTER_DB_BACKEND=postgres so they require a Postgres DSN instead).
const DefaultLocalSQLiteURI = "sqlite://fire_starter.db"

func readDSNEnvOrFile(envKey string) string {
	if v := strings.TrimSpace(os.Getenv(envKey)); v != "" {
		return v
	}
	if p := strings.TrimSpace(os.Getenv(envKey + "_FILE")); p != "" {
		if b, err := os.ReadFile(p); err == nil {
			if v := strings.TrimSpace(string(b)); v != "" {
				return v
			}
		}
	}
	return ""
}

// ResolveDBURI resolves the effective database connection URI:
// FIRE_STARTER_DB_URI (_FILE), then DATABASE_URL (_FILE), then the backend
// default (DefaultLocalSQLiteURI when FIRE_STARTER_DB_BACKEND is unset or
// sqlite; "memory://" for memory; empty for remote backends like postgres so
// container deployments fail fast when no DSN is configured).
func ResolveDBURI() string {
	for _, key := range []string{"FIRE_STARTER_DB_URI", "DATABASE_URL"} {
		if v := readDSNEnvOrFile(key); v != "" {
			return v
		}
	}
	switch ConfiguredBackend() {
	case "", "sqlite":
		return DefaultLocalSQLiteURI
	case "memory":
		return "memory://"
	default:
		return ""
	}
}

// testDSN returns the DSN of the disposable PostgreSQL instance used by the
// database-backed tests, and whether the variable is set. Tests skip when it
// is unset so a plain `go test` never requires a live database.
func testDSN() (string, bool) {
	v := strings.TrimSpace(os.Getenv("FIRE_STARTER_TEST_POSTGRES_DSN"))
	return v, v != ""
}

// testDBPrefix namespaces per-package test databases so parallel `go test`
// package binaries never TRUNCATE each other's tables (each package gets its
// own database; tests within one package run sequentially by default).
const testDBPrefix = "fire_starter_test_"

var (
	testDBOnce   sync.Map // sanitized package name -> (string, bool)
	testDBCreate sync.Map // sanitized package name -> *sync.Once
)

// TestDSNFor returns a test DSN whose database is private to packageName:
// FIRE_STARTER_TEST_POSTGRES_DSN with the path component replaced by
// fire_starter_test_<sanitized packageName>. The database is created on
// first use against the base DSN's server (connecting to the postgres admin
// database), so a plain `go test ./...` with the env var set works without
// manual setup. Reports ok=false — and skips nothing here; callers skip —
// when the env var is unset. Non-alphanumeric characters in packageName are
// replaced with underscores; empty names fall back to "x".
func TestDSNFor(packageName string) (string, bool) {
	sanitized := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
			return r
		}
		return '_'
	}, packageName)
	if sanitized == "" {
		sanitized = "x"
	}
	if v, loaded := testDBOnce.Load(sanitized); loaded {
		return v.(string), true
	}
	base, ok := testDSN()
	if !ok {
		return "", false
	}
	testDBName := testDBPrefix + sanitized
	dsn, err := ensureTestDatabase(base, testDBName)
	if err != nil {
		// Surface the failure once per test binary; every gated test fails
		// with the same cause instead of a confusing truncate error.
		panic("matrix.TestDSNFor: ensure test database " + testDBName + ": " + err.Error())
	}
	testDBOnce.Store(sanitized, dsn)
	return dsn, true
}

// ensureTestDatabase derives dsn's database path as dbName, creating that
// database on the server if it does not exist (probed via the postgres admin
// database). Uses a singleflight-style Once per name so concurrent package
// binaries starting simultaneously cannot race CREATE DATABASE through the
// IF NOT EXISTS-style existence check.
func ensureTestDatabase(dsn, dbName string) (string, error) {
	onceAny, _ := testDBCreate.LoadOrStore(dbName, &sync.Once{})
	once := onceAny.(*sync.Once)
	var ensureErr error
	once.Do(func() { ensureErr = createTestDatabase(dsn, dbName) })
	if ensureErr != nil {
		return "", ensureErr
	}
	return replaceDSNDatabase(dsn, dbName), nil
}

// createTestDatabase connects to the admin database of dsn's server and
// creates dbName when absent. Identifier-derived from a fixed prefix plus a
// sanitized package name, dbName needs no quoting beyond double quotes.
func createTestDatabase(dsn, dbName string) error {
	admin := replaceDSNDatabase(dsn, "postgres")
	db, err := sql.Open("postgres", EnsureConnectTimeout(admin))
	if err != nil {
		return err
	}
	defer db.Close()
	var exists bool
	if err := db.QueryRow(`SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)`, dbName).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return nil
	}
	_, err = db.Exec(fmt.Sprintf(`CREATE DATABASE %q`, dbName))
	return err
}

// replaceDSNDatabase rewrites the path component of a URL-form DSN (the only
// form the test DSNs use). Non-URL DSNs are returned unchanged.
func replaceDSNDatabase(dsn, dbName string) string {
	if !isURLDSN(dsn) {
		return dsn
	}
	u, err := url.Parse(dsn)
	if err != nil {
		return dsn
	}
	u.Path = "/" + dbName
	return u.String()
}

// isURLDSN reports whether dsn uses the URI form (postgres:// / postgresql://)
// as opposed to the keyword/value form (host=... port=...).
func isURLDSN(dsn string) bool {
	return strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://")
}

// EnsureConnectTimeout appends connect_timeout=5 to dsn when absent, so
// lib/pq bounds dial + SSL + auth to five seconds instead of the OS TCP
// timeout: its dialer ignores context deadlines and connect_timeout is the
// only bound it honors. URL-form DSNs (postgres://) are edited via url.Parse
// and the query set; keyword-form DSNs (host=...) get the field appended
// verbatim after a lib/pq-accurate parse (parseKeywordDSNFields), so forms
// like `connect_timeout = 5` are recognized. DSNs that already carry
// connect_timeout are unchanged; keyword DSNs pq would reject get the field
// appended leniently.
func EnsureConnectTimeout(dsn string) string {
	if strings.TrimSpace(dsn) == "" {
		return dsn
	}
	if isURLDSN(dsn) {
		u, err := url.Parse(dsn)
		if err != nil {
			return dsn
		}
		if u.Query().Has("connect_timeout") {
			return dsn
		}
		q := u.Query()
		q.Set("connect_timeout", "5")
		u.RawQuery = q.Encode()
		return u.String()
	}
	fields, ok := parseKeywordDSNFields(dsn)
	if ok {
		for _, field := range fields {
			if field.key == "connect_timeout" {
				return dsn
			}
		}
	}
	return dsn + " connect_timeout=5"
}

// redactedDSNSentinel replaces any DSN whose structure cannot be interpreted,
// so no secret can leak through a logging path.
const redactedDSNSentinel = "[redacted: malformed dsn]"

func isDSNSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}

// dsnField is one keyword/value pair of a keyword-form DSN, located in the
// original string so callers can copy the surrounding bytes verbatim.
type dsnField struct {
	key      string
	keyStart int // index of the key token's first byte
	eqEnd    int // index one past the '=' byte
	valStart int // index of the value's first byte (== valEnd for an empty value)
	valEnd   int // index one past the value's last byte (closing quote included)
}

// parseKeywordDSNFields splits a keyword-form DSN into fields exactly the way
// lib/pq's fromDSN parses them (connector.go): whitespace between tokens,
// spaces allowed around '=', bare values end at whitespace (a backslash
// escapes the next byte), and values may be single-quoted with backslash
// escapes. It reports ok=false when dsn is not a well-formed keyword list
// (pq would reject it); the fields parsed so far are still returned so
// lenient callers can fall back.
func parseKeywordDSNFields(dsn string) (fields []dsnField, ok bool) {
	i := 0
	for i < len(dsn) {
		// Whitespace between fields.
		for i < len(dsn) && isDSNSpace(dsn[i]) {
			i++
		}
		if i >= len(dsn) {
			return fields, true
		}

		// Key: read until space or '=' (pq does not allow quoting keys).
		keyStart := i
		for i < len(dsn) && !isDSNSpace(dsn[i]) && dsn[i] != '=' {
			i++
		}
		key := dsn[keyStart:i]

		// Optional spaces before '='.
		for i < len(dsn) && isDSNSpace(dsn[i]) {
			i++
		}
		if i >= len(dsn) || dsn[i] != '=' {
			return fields, false // pq would reject a pair without '='
		}
		i++ // consume '='
		eqEnd := i

		// Optional spaces after '=' (pq then reads the value there).
		for i < len(dsn) && isDSNSpace(dsn[i]) {
			i++
		}
		if i >= len(dsn) {
			// Trailing empty value, per libpq.
			return append(fields, dsnField{key: key, keyStart: keyStart, eqEnd: eqEnd, valStart: i, valEnd: i}), true
		}

		if dsn[i] == '\'' {
			// Quoted value: the span includes the quotes.
			open := i
			i++ // opening quote
			closed := false
			for i < len(dsn) {
				if dsn[i] == '\\' && i+1 < len(dsn) {
					i += 2
					continue
				}
				if dsn[i] == '\'' {
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return fields, false // pq: unterminated quoted string
			}
			fields = append(fields, dsnField{key: key, keyStart: keyStart, eqEnd: eqEnd, valStart: open, valEnd: i})
			continue
		}

		// Bare value: runs until whitespace; a backslash escapes the next byte.
		valStart := i
		for i < len(dsn) && !isDSNSpace(dsn[i]) {
			if dsn[i] == '\\' && i+1 < len(dsn) {
				i += 2
				continue
			}
			i++
		}
		fields = append(fields, dsnField{key: key, keyStart: keyStart, eqEnd: eqEnd, valStart: valStart, valEnd: i})
	}
	return fields, true
}

// RedactDSN masks credentials in dsn for safe logging across all supported
// backends (URL DSNs like postgres:// / mysql://, local sqlite:// / file: /
// memory:// paths, and libpq keyword=value DSNs). Unparseable keyword DSNs
// return the sentinel.
func RedactDSN(dsn string) string {
	trimmed := strings.TrimSpace(dsn)
	if trimmed == "" {
		return ""
	}
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "sqlite://") || strings.HasPrefix(lower, "sqlite3://") ||
		strings.HasPrefix(lower, "file:") || strings.HasPrefix(lower, "memory://") ||
		lower == ":memory:" {
		return trimmed
	}
	if strings.Contains(trimmed, "://") {
		u, err := url.Parse(trimmed)
		if err != nil {
			return redactedDSNSentinel
		}
		if u.User != nil {
			username := u.User.Username()
			if _, hasPassword := u.User.Password(); hasPassword {
				u.User = url.User(username)
			}
		}
		return u.String()
	}
	// Bare filesystem path (e.g., "fire_starter.db" or "/data/fire_starter.db")
	// without '=' keyword pairs contains no credentials.
	if !strings.Contains(trimmed, "=") {
		return trimmed
	}
	return redactKeywordDSN(dsn)
}

// redactKeywordDSN rewrites every password value in a keyword-form DSN to ****
// while copying the surrounding text verbatim. A DSN that is not a
// well-formed keyword list returns the sentinel instead of the input.
func redactKeywordDSN(dsn string) string {
	fields, ok := parseKeywordDSNFields(dsn)
	if !ok {
		// Not a well-formed keyword list (pq would reject this DSN); refuse
		// to echo anything — the remainder may hold an unscannable password.
		return redactedDSNSentinel
	}
	var b strings.Builder
	b.Grow(len(dsn))
	last := 0
	for _, f := range fields {
		// Whitespace before the key, the key, spaces around '=' — verbatim.
		b.WriteString(dsn[last:f.keyStart])
		b.WriteString(dsn[f.keyStart:f.eqEnd])
		// Spaces after '=' — verbatim.
		b.WriteString(dsn[f.eqEnd:f.valStart])
		switch {
		case f.valStart == f.valEnd:
			// Trailing empty value, per libpq — nothing to copy.
		case f.key == "password" && dsn[f.valStart] == '\'':
			b.WriteString("'****'")
		case f.key == "password":
			b.WriteString("****")
		default:
			b.WriteString(dsn[f.valStart:f.valEnd])
		}
		last = f.valEnd
	}
	b.WriteString(dsn[last:])
	return b.String()
}
