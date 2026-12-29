package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// TestSentinelIDsAround pins the ±1/±2 sentinel enumeration: only positive
// IDs are kept, the observed value itself is never included, and
// unparseable/out-of-range observations yield no IDs.
func TestSentinelIDsAround(t *testing.T) {
	cases := []struct {
		observed string
		want     []string
	}{
		{"0", []string{"1", "2"}},      // -2/-1 are non-positive, dropped
		{"1", []string{"2", "3"}},      // -1 and 0 dropped
		{"2", []string{"1", "3", "4"}}, // observed id (2) never included
		{"5", []string{"3", "4", "6", "7"}},
		{"-3", []string{}}, // parses (Atoi ok) but no positive neighbors → empty, non-nil
	}
	for _, tc := range cases {
		got := sentinelIDsAround(tc.observed)
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("sentinelIDsAround(%q) = %#v, want %#v", tc.observed, got, tc.want)
		}
	}

	for _, bad := range []string{"abc", "", "12x", "99999999999999999999"} {
		if got := sentinelIDsAround(bad); got != nil {
			t.Errorf("sentinelIDsAround(%q) = %#v, want nil (unparseable/overflow)", bad, got)
		}
	}
}

// TestAuthzQuotedValueForKey pins the quoted-key extraction: whitespace
// tolerance after the colon, skipping to the next occurrence when the first
// match is not followed by a string value, and the unanchored substring
// semantics (a key contained inside another key still matches).
func TestAuthzQuotedValueForKey(t *testing.T) {
	cases := []struct {
		name      string
		bodyLower string
		key       string
		wantVal   string
		wantOK    bool
	}{
		{"quoted key match", `{"error":"unauthorized"}`, `"error"`, "unauthorized", true},
		{"whitespace after colon", `{"error" : ` + "\n\t" + `"denied"}`, `"error"`, "denied", true},
		{"first match unquoted, second quoted wins", `{"code": 200, "code": "denied"}`, `"code"`, "denied", true},
		{"unterminated quote", `{"error": "oops`, `"error"`, "", false},
		{"escaped quote truncates value at first quote", `{"error": "a\"b"}`, `"error"`, `a\`, true},
		{"key absent", `{"status":"ok"}`, `"error"`, "", false},
		{"empty body", ``, `"error"`, "", false},
		// Pin actual semantics: the key search is unanchored, so the key can
		// match spanning quotes of surrounding tokens in a malformed body.
		{"unanchored key match across tokens", `{"x"error": "oops"}`, `"error"`, "oops", true},
	}
	for _, tc := range cases {
		val, ok := authzQuotedValueForKey(tc.bodyLower, tc.key)
		if val != tc.wantVal || ok != tc.wantOK {
			t.Errorf("%s: authzQuotedValueForKey(%q, %q) = (%q, %v), want (%q, %v)",
				tc.name, tc.bodyLower, tc.key, val, ok, tc.wantVal, tc.wantOK)
		}
	}
}

// TestPrivescVectorFromName covers every vector-name mapping including case
// and whitespace normalization and the path[0] fallback.
func TestPrivescVectorFromName(t *testing.T) {
	cases := []struct {
		name     string
		vector   string
		param    string
		wantType InputVectorType
		wantKey  string
	}{
		{"empty defaults to query", "", "q", VectorQueryParam, "q"},
		{"query", "query", "q", VectorQueryParam, "q"},
		{"query_param", "query_param", "q", VectorQueryParam, "q"},
		{"queryparam", "queryparam", "q", VectorQueryParam, "q"},
		{"case+trim normalization", "  QUERY_PARAM  ", "q", VectorQueryParam, "q"},
		{"form", "form", "q", VectorFormBody, "q"},
		{"form_body", "form_body", "q", VectorFormBody, "q"},
		{"formbody", "formbody", "q", VectorFormBody, "q"},
		{"body", "body", "q", VectorFormBody, "q"},
		{"json", "json", "q", VectorJSONBody, "q"},
		{"json_body", "json_body", "q", VectorJSONBody, "q"},
		{"jsonbody", "jsonbody", "q", VectorJSONBody, "q"},
		{"header", "header", "q", VectorHeader, "q"},
		{"path with formatted key kept", "path", "path[2]", VectorPathSegment, "path[2]"},
		{"path_segment with formatted key kept", "path_segment", "path[9]", VectorPathSegment, "path[9]"},
		{"path with malformed key falls back", "path", "path0", VectorPathSegment, "path[0]"},
		{"path with non-numeric index falls back", "path", "path[abc]", VectorPathSegment, "path[0]"},
		{"path with unterminated bracket falls back", "path", "path[", VectorPathSegment, "path[0]"},
		{"unknown name defaults to query", "websocket", "q", VectorQueryParam, "q"},
	}
	for _, tc := range cases {
		got := privescVectorFromName(tc.vector, tc.param)
		if got.Type != tc.wantType || got.Key != tc.wantKey {
			t.Errorf("privescVectorFromName(%q, %q) = {%s %s}, want {%s %s}",
				tc.vector, tc.param, got.Type, got.Key, tc.wantType, tc.wantKey)
		}
	}
}

// TestPrivescPathKeyFormatOK pins the "path[i]" key format check, including
// the negative-index rejection and fmt.Sscanf's trailing-input tolerance.
func TestPrivescPathKeyFormatOK(t *testing.T) {
	for _, ok := range []string{"path[0]", "path[1]", "path[12]", "path[+3]", "path[1]extra"} {
		// "path[1]extra" pins Sscanf semantics: unconsumed trailing input is
		// not an error for Sscanf (unlike Sscanln).
		if !privescPathKeyFormatOK(ok) {
			t.Errorf("privescPathKeyFormatOK(%q) = false, want true", ok)
		}
	}
	for _, bad := range []string{"", "path0", "path[abc]", "path[", "path[-1]", "path[]", "path[9999999999999999999999]"} {
		if privescPathKeyFormatOK(bad) {
			t.Errorf("privescPathKeyFormatOK(%q) = true, want false", bad)
		}
	}
}

// TestPrivescDefaultMethod pins the method mapping: body vectors ride POST,
// everything else is GET.
func TestPrivescDefaultMethod(t *testing.T) {
	for _, vt := range []InputVectorType{VectorFormBody, VectorJSONBody} {
		if got := privescDefaultMethod(InputVector{Type: vt, Key: "q"}); got != http.MethodPost {
			t.Errorf("privescDefaultMethod(%s) = %s, want POST", vt, got)
		}
	}
	for _, vt := range []InputVectorType{VectorQueryParam, VectorHeader, VectorPathSegment, InputVectorType("other")} {
		if got := privescDefaultMethod(InputVector{Type: vt, Key: "q"}); got != http.MethodGet {
			t.Errorf("privescDefaultMethod(%s) = %s, want GET", vt, got)
		}
	}
}

// TestAddErrorRow pins the error-row append on a zero-value module: a
// transport outage must land as a visible status=error row.
func TestAddErrorRow(t *testing.T) {
	m := &commandInjectionPrivesc{}
	m.addErrorRow("id;true", "boom: dial refused")
	m.addErrorRow("uname -a", "request failed")
	if len(m.results) != 2 {
		t.Fatalf("expected 2 error rows, got %d", len(m.results))
	}
	if m.results[0].Command != "id;true" || m.results[0].Status != privescStatusError ||
		m.results[0].Detail != "boom: dial refused" {
		t.Errorf("first row = %#v, want command/status/detail recorded", m.results[0])
	}
	if m.results[1].Command != "uname -a" || m.results[1].Status != privescStatusError {
		t.Errorf("second row = %#v", m.results[1])
	}
}

// TestCrlfLocationIsPayloadDerived pins the redirect-target classifier: a
// Location carrying the injected marker while NOT echoing the raw payload is
// header injection; an echoed payload is mere reflection.
func TestCrlfLocationIsPayloadDerived(t *testing.T) {
	const payload = "zzz-crlf-probe"
	cases := []struct {
		name string
		loc  string
		want bool
	}{
		{"marker present, payload not echoed", "/next?crlf=injected", true},
		{"marker absent", "/next?other=1", false},
		{"empty location", "", false},
	}
	for _, tc := range cases {
		if got := crlfLocationIsPayloadDerived(tc.loc, payload); got != tc.want {
			t.Errorf("%s: crlfLocationIsPayloadDerived(%q, payload) = %v, want %v", tc.name, tc.loc, got, tc.want)
		}
	}

	// When the payload itself IS the marker, any marker-bearing Location
	// echoes it → false (reflection, not injection).
	if got := crlfLocationIsPayloadDerived("/next?crlf=injected", "crlf=injected"); got {
		t.Errorf("payload identical to marker echoed in Location = %v, want false", got)
	}

	// Percent-encoded payload echo: PathEscape/QueryEscape of a
	// marker-carrying payload must suppress the verdict.
	p := "a=b;crlf=injected"
	encodedLoc := "/next?p=" + url.QueryEscape(p)
	if got := crlfLocationIsPayloadDerived(encodedLoc, p); got {
		t.Errorf("query-escaped payload echo in Location = %v, want false (loc=%q)", got, encodedLoc)
	}
	pathEncodedLoc := "/next/" + url.PathEscape(p)
	if got := crlfLocationIsPayloadDerived(pathEncodedLoc, p); got {
		t.Errorf("path-escaped payload echo in Location = %v, want false (loc=%q)", got, pathEncodedLoc)
	}

	// Marker present in some encoding, payload only in a different encoding
	// that the echo list does not cover → true.
	upperLoc := "/NEXT?CRLF=INJECTED"
	if got := crlfLocationIsPayloadDerived(upperLoc, "not-present-anywhere"); !got {
		t.Errorf("uppercase marker location = %v, want true", got)
	}
}

// TestCsrfClassifyResponse pins the status→verdict mapping: 2xx accepted,
// 4xx rejected, 5xx and non-HTTP uncertain, 3xx accepted only when the
// redirect stays on the application (relative or same host, not an
// auth/error path).
func TestCsrfClassifyResponse(t *testing.T) {
	const appHost = "app.local"
	cases := []struct {
		name              string
		status            int
		body              string
		location          string
		accepted          bool
		rejected          bool
		uncertain         bool
		effectiveContains string
	}{
		{"200 accepted", 200, "<html>ok</html>", "", true, false, false, "<html>ok</html>"},
		{"201 accepted", 201, `{"ok":true}`, "", true, false, false, `{"ok":true}`},
		{"299 accepted", 299, "edge", "", true, false, false, "edge"},
		{"302 relative app page accepted", 302, "", "/dashboard", true, false, false, "redirect to /dashboard"},
		{"302 same-host absolute accepted", 302, "", "http://app.local/settings", true, false, false, "redirect to http://app.local/settings"},
		{"302 relative login uncertain", 302, "", "/login", false, false, true, ""},
		{"302 foreign host uncertain", 302, "", "http://evil.example.com/steal", false, false, true, ""},
		{"302 empty location uncertain", 302, "", "", false, false, true, ""},
		{"400 rejected", 400, "bad", "", false, true, false, "bad"},
		{"499 rejected", 499, "no", "", false, true, false, "no"},
		{"500 uncertain", 500, "oops", "", false, false, true, "oops"},
		{"status 0 uncertain", 0, "", "", false, false, true, ""},
	}
	for _, tc := range cases {
		accepted, rejected, uncertain, effective := csrfClassifyResponse(tc.status, tc.body, tc.location, appHost)
		if accepted != tc.accepted || rejected != tc.rejected || uncertain != tc.uncertain {
			t.Errorf("%s: csrfClassifyResponse(%d,%q,%q) = (%v,%v,%v), want (%v,%v,%v)",
				tc.name, tc.status, tc.body, tc.location, accepted, rejected, uncertain, tc.accepted, tc.rejected, tc.uncertain)
		}
		if tc.effectiveContains != "" && effective != tc.effectiveContains {
			t.Errorf("%s: effective = %q, want %q", tc.name, effective, tc.effectiveContains)
		}
	}
}

// TestCsrfMissingSameSite pins the session-cookie SameSite inspection.
func TestCsrfMissingSameSite(t *testing.T) {
	cases := []struct {
		name        string
		setCookies  []string
		wantMissing bool
		wantName    string
	}{
		{"session cookie without SameSite", []string{"sessionid=abc123; Path=/"}, true, "sessionid"},
		{"session cookie with SameSite", []string{"sessionid=abc123; Path=/; SameSite=Lax"}, false, ""},
		{"samesite match is case-insensitive on the value", []string{"sid=x; SAMESITE=NONE"}, false, ""},
		{"auth cookie missing SameSite", []string{"auth_t=k9"}, true, "auth_t"},
		{"jwt cookie missing SameSite", []string{"jwt=aaa.bbb.ccc"}, true, "jwt"},
		{"non-session cookie ignored", []string{"theme=dark"}, false, ""},
		{"first benign, second flagged", []string{"pref=dark", "sessid=77"}, true, "sessid"},
		{"empty list", nil, false, ""},
	}
	for _, tc := range cases {
		missing, name := csrfMissingSameSite(tc.setCookies)
		if missing != tc.wantMissing || name != tc.wantName {
			t.Errorf("%s: csrfMissingSameSite(%v) = (%v,%q), want (%v,%q)",
				tc.name, tc.setCookies, missing, name, tc.wantMissing, tc.wantName)
		}
	}
}

// TestStripJSCommentsAndStrings verifies the offset-preserving blanking:
// output length always equals input length, comment/string content becomes
// spaces, and delimiters/newlines outside those regions survive.
//
// Newline invariant (plan-mandated, enforced after a production fix found
// by this test's original pin): newline byte positions are ALWAYS identical
// to the input — including inside block comments and string literals — so
// analyzeJS's line numbering (baseLine+i+1 over the split output) never
// drifts after multi-line comments or template literals. Total length is
// always preserved too.
func TestStripJSCommentsAndStrings(t *testing.T) {
	newlinePositions := func(s string) []int {
		var pos []int
		for i := range s {
			if s[i] == '\n' {
				pos = append(pos, i)
			}
		}
		return pos
	}

	cases := []struct {
		name             string
		in               string
		want             string   // exact expectation; empty means predicate-only
		notContains      []string // identifiers that must be blanked out
		contains         []string // code that must survive
		wantNewlineCount int      // newlines expected in output (-1 = same as input)
	}{
		{
			name:             "empty input",
			in:               "",
			want:             "",
			wantNewlineCount: 0,
		},
		{
			name:             "plain code unchanged",
			in:               "var a = 1;\nfoo(a);",
			want:             "var a = 1;\nfoo(a);",
			wantNewlineCount: -1,
		},
		{
			name:             "line comment blanked, newline kept",
			in:               "code(); // SECRET_SINK\nmore();",
			notContains:      []string{"SECRET_SINK"},
			contains:         []string{"code();", "more();"},
			wantNewlineCount: -1,
		},
		{
			name:             "line comment through end of input",
			in:               "a//b",
			want:             "a   ", // 'a' + 2 spaces for '//' + 1 for 'b' inside the line comment
			wantNewlineCount: 0,
		},
		{
			name:             "single-line block comment blanked",
			in:               "a/*hidden*/c",
			want:             "a" + strings.Repeat(" ", 10) + "c", // '/*'+'hidden'+'*/' → 10 spaces
			notContains:      []string{"hidden"},
			wantNewlineCount: 0,
		},
		{
			name:             "multi-line block comment: interior newline kept",
			in:               "a/*x\ny*/b",
			want:             "a   \n   b", // '/*x' and 'y*/' blank to spaces, '\n' kept
			notContains:      []string{"y"},
			wantNewlineCount: -1,
		},
		{
			name:             "single-quoted string blanked, quotes kept",
			in:               "x='SECRET_A'; y=2;",
			want:             "x='        '; y=2;",
			notContains:      []string{"SECRET_A"},
			contains:         []string{"y=2;"},
			wantNewlineCount: 0,
		},
		{
			name:             "double-quoted string blanked, quotes kept",
			in:               `x="SECRET_B"; z=3;`,
			want:             `x="        "; z=3;`,
			notContains:      []string{"SECRET_B"},
			contains:         []string{"z=3;"},
			wantNewlineCount: 0,
		},
		{
			name:             "escaped quote stays inside string",
			in:               `'a\'b'`,
			want:             `'    '`,
			wantNewlineCount: 0,
		},
		{
			name:             "apostrophe inside comment does not open a string",
			in:               "// don't LEAK_ME\ncode;",
			notContains:      []string{"LEAK_ME", "don't"},
			contains:         []string{"code;"},
			wantNewlineCount: -1,
		},
		{
			name:             "unterminated string blanked to end",
			in:               `x="oops`,
			want:             `x="    `,
			wantNewlineCount: 0,
		},
		{
			name:             "template literal blanked, backticks kept",
			in:               "`a${b}c`",
			want:             "`      `",
			wantNewlineCount: 0,
		},
		{
			name:             "newline inside template literal kept",
			in:               "`a\nb`",
			want:             "` \n `",
			wantNewlineCount: -1,
		},
		{
			name:             "escaped newline (line continuation) inside string kept",
			in:               "'a\\\nb'",
			want:             "'  \n '",
			wantNewlineCount: -1,
		},
	}

	for _, tc := range cases {
		out := stripJSCommentsAndStrings(tc.in)
		if len(out) != len(tc.in) {
			t.Errorf("%s: length not preserved: in=%d out=%d", tc.name, len(tc.in), len(out))
		}
		if tc.want != "" && out != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, out, tc.want)
		}
		for _, s := range tc.notContains {
			if strings.Contains(out, s) {
				t.Errorf("%s: output still contains %q: %q", tc.name, s, out)
			}
		}
		for _, s := range tc.contains {
			if !strings.Contains(out, s) {
				t.Errorf("%s: output lost %q: %q", tc.name, s, out)
			}
		}
		wantCount := tc.wantNewlineCount
		if wantCount == -1 {
			wantCount = strings.Count(tc.in, "\n")
		}
		if gotCount := strings.Count(out, "\n"); gotCount != wantCount {
			t.Errorf("%s: newline count = %d, want %d", tc.name, gotCount, wantCount)
		}
		if !reflect.DeepEqual(newlinePositions(out), newlinePositions(tc.in)) {
			t.Errorf("%s: newline positions moved", tc.name)
		}
	}
}

// TestCandidatePathsFromSitemap pins the same-host <loc> extraction,
// including the pinned scheme-relative and fragment-stripping behaviors.
func TestCandidatePathsFromSitemap(t *testing.T) {
	const host = "app.local"
	cases := []struct {
		name string
		body string
		host string
		want []string
	}{
		{
			name: "same-host absolute locs in order",
			body: "<urlset><url><loc>http://app.local/admin</loc></url><url><loc>http://app.local/.git/config</loc></url></urlset>",
			host: host,
			want: []string{"/admin", "/.git/config"},
		},
		{
			// Pinned per implementation: scheme-relative locs carry a Host and match.
			name: "scheme-relative loc included",
			body: "<loc>//app.local/panel</loc>",
			host: host,
			want: []string{"/panel"},
		},
		{
			name: "foreign host skipped",
			body: "<loc>http://other.example.com/x</loc>",
			host: host,
			want: nil,
		},
		{
			name: "empty and whitespace-only locs skipped",
			body: "<loc></loc><loc>   </loc>",
			host: host,
			want: nil,
		},
		{
			// The regex trims surrounding whitespace before url.Parse.
			name: "padded loc trimmed",
			body: "<loc>  http://app.local/padded  </loc>",
			host: host,
			want: []string{"/padded"},
		},
		{
			// RequestURI() keeps the query but drops the fragment.
			name: "query kept, fragment dropped",
			body: "<loc>http://app.local/p?x=1#frag</loc>",
			host: host,
			want: []string{"/p?x=1"},
		},
		{
			// Pinned per implementation: RequestURI() of a bare origin is "/"
			// (it always yields a rooted path), so a bare-origin loc IS included.
			name: "bare origin yields root path",
			body: "<loc>http://app.local</loc>",
			host: host,
			want: []string{"/"},
		},
		{
			name: "case-insensitive tag",
			body: "<LOC>http://app.local/upper</LOC>",
			host: host,
			want: []string{"/upper"},
		},
		{
			name: "no loc elements",
			body: "<html><body>404</body></html>",
			host: host,
			want: nil,
		},
		{
			name: "malformed unclosed loc",
			body: "<loc>unclosed",
			host: host,
			want: nil,
		},
	}
	for _, tc := range cases {
		got := candidatePathsFromSitemap(tc.body, tc.host)
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: candidatePathsFromSitemap = %#v, want %#v", tc.name, got, tc.want)
		}
	}
}

type smugCustomTimeoutErr struct{}

func (smugCustomTimeoutErr) Error() string   { return "smuggle custom timeout" }
func (smugCustomTimeoutErr) Timeout() bool   { return true }
func (smugCustomTimeoutErr) Temporary() bool { return true }

// TestSmuggleIsTimeoutErr pins the timeout classifier used by the raw
// smuggling exchange: deadline errors and net.Error timeouts are timeouts,
// cancellations and generic failures are not.
func TestSmuggleIsTimeoutErr(t *testing.T) {
	if smuggleIsTimeoutErr(nil) {
		t.Error("nil error classified as timeout")
	}
	for _, want := range []error{
		os.ErrDeadlineExceeded,
		fmt.Errorf("read: %w", os.ErrDeadlineExceeded),
		smugCustomTimeoutErr{},
		fmt.Errorf("conn: %w", smugCustomTimeoutErr{}),
		context.DeadlineExceeded, // pin: implements net.Error with Timeout()==true
	} {
		if !smuggleIsTimeoutErr(want) {
			t.Errorf("smuggleIsTimeoutErr(%v) = false, want true", want)
		}
	}
	for _, not := range []error{
		errors.New("boom"),
		context.Canceled, // pin: cancellation is not a timeout
		syscall.ECONNRESET,
	} {
		if smuggleIsTimeoutErr(not) {
			t.Errorf("smuggleIsTimeoutErr(%v) = true, want false", not)
		}
	}
}

// TestBaselineUsesJWTSession pins the JWT-session detection: a lowercase
// "bearer" WWW-Authenticate header or any 2-dot cookie value qualifies.
// Pinned: the helper is case-sensitive on the auth header because
// captureBaseline stores it pre-lowered; "Bearer" (capital B) does not match.
func TestBaselineUsesJWTSession(t *testing.T) {
	jwtValue := "eyJhbGciOiJIUzI1NiJ9.eyJ1IjoxfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJVadQssw5c"
	cases := []struct {
		name     string
		snapshot jwtBaselineSnapshot
		want     bool
	}{
		{"empty snapshot", jwtBaselineSnapshot{}, false},
		{"lowercase bearer header", jwtBaselineSnapshot{authHeader: `bearer realm="api"`}, true},
		{"capitalized bearer header does not match", jwtBaselineSnapshot{authHeader: `Bearer realm="api"`}, false},
		{"two-dot cookie", jwtBaselineSnapshot{setCookies: []string{"session=" + jwtValue + "; Path=/; HttpOnly"}}, true},
		{"jwt-named cookie with 2-dot value", jwtBaselineSnapshot{setCookies: []string{"jwt=aaa.bbb.ccc"}}, true},
		{"padded 2-dot value", jwtBaselineSnapshot{setCookies: []string{"session= " + jwtValue + " "}}, true},
		{"plain session cookie", jwtBaselineSnapshot{setCookies: []string{"session=abc123"}}, false},
		{"non-session cookie", jwtBaselineSnapshot{setCookies: []string{"flavor=choc"}}, false},
		{"empty cookie value", jwtBaselineSnapshot{setCookies: []string{"sid="}}, false},
		{"cookie without equals", jwtBaselineSnapshot{setCookies: []string{"sessionvalue"}}, false},
	}
	for _, tc := range cases {
		if got := baselineUsesJWTSession(tc.snapshot); got != tc.want {
			t.Errorf("%s: baselineUsesJWTSession = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestSignificantlyDiffersFromBaseline pins the differential thresholds:
// absolute diff > 100 bytes OR ≥10% relative difference. Both boundaries are
// exact (strict >, meetsThreshold's >=).
func TestSignificantlyDiffersFromBaseline(t *testing.T) {
	big := strings.Repeat("x", 100000)
	cases := []struct {
		name     string
		baseline string
		response string
		want     bool
	}{
		{"identical", "abc", "abc", false},
		{"both empty", "", "", false},
		{"empty baseline, short body", "", "a", true}, // ratio 1/1
		{"empty baseline, long body", "", strings.Repeat("y", 200), true},
		{"exactly 100-byte shrink below ratio", big, big[:len(big)-100], false},              // 100 > 100 false; 100/100001 < 0.1
		{"101-byte shrink", big, big[:len(big)-101], true},                                   // pins strict `>` on 100
		{"10% ratio boundary met", strings.Repeat("x", 999), strings.Repeat("x", 899), true}, // 100/1000 == 0.1, >= met
		{"just under 10% ratio", strings.Repeat("x", 1000), strings.Repeat("x", 900), false}, // 100/1001 < 0.1
		{"response longer than baseline", "abc", strings.Repeat("z", 104), true},             // diff 101
		{"small growth hits ratio threshold", "abcde", "abcdefg", true},                      // diff 2, ratio 2/6 >= 0.1 (baselineLen+1 denominator)
	}
	for _, tc := range cases {
		if got := significantlyDiffersFromBaseline(tc.baseline, tc.response); got != tc.want {
			t.Errorf("%s: significantlyDiffersFromBaseline(%d, %d bytes) = %v, want %v",
				tc.name, len(tc.baseline), len(tc.response), got, tc.want)
		}
	}
}

// TestVerifyPersistedState exercises the marker-verification read with a
// real httptest server: transport failures are retried within the retry
// budget (2 attempts, 150ms backoff), the request budget short-circuits,
// and cancellation aborts without hanging.
func TestVerifyPersistedState(t *testing.T) {
	newModule := func(client *http.Client, target string) *massAssignmentInjection {
		return &massAssignmentInjection{BaseModule: BaseModule{Client: client, Target: target}}
	}

	t.Run("retry then succeeds", func(t *testing.T) {
		var requests atomic.Int32
		var hijacked atomic.Bool
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			if r.URL.Query().Get("firestarter_probe_marker") != "M123" {
				t.Errorf("verification read missing marker query, got %q", r.URL.RawQuery)
			}
			if hijacked.CompareAndSwap(false, true) {
				// First attempt: drop the connection without a response so
				// the client sees a transport error.
				hj, ok := w.(http.Hijacker)
				if !ok {
					t.Fatal("server does not support hijacking")
				}
				conn, _, err := hj.Hijack()
				if err != nil {
					t.Fatalf("hijack: %v", err)
				}
				_ = conn.Close()
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, `{"persisted":true}`)
		})
		srv := httptest.NewServer(handler)
		defer srv.Close()

		m := newModule(srv.Client(), srv.URL+"/api/users")
		used := 0
		start := time.Now()
		status, body, ok := m.verifyPersistedState(context.Background(), "M123", &used)
		elapsed := time.Since(start)

		if !ok || status != http.StatusOK || !strings.Contains(body, "persisted") {
			t.Errorf("verifyPersistedState = (%d, %q, %v), want (200, body with persisted, true)", status, body, ok)
		}
		if used != 2 {
			t.Errorf("requestsUsed = %d, want 2 (one failed + one successful attempt)", used)
		}
		if got := requests.Load(); got != 2 {
			t.Errorf("handler saw %d requests, want 2", got)
		}
		if elapsed >= time.Second {
			t.Errorf("verifyPersistedState took %v, want < 1s", elapsed)
		}
	})

	t.Run("never verifies gives up within budget", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		target := srv.URL + "/api/users"
		srv.Close() // dead endpoint: connection refused on every attempt

		m := newModule(srv.Client(), target)
		used := 0
		start := time.Now()
		status, body, ok := m.verifyPersistedState(context.Background(), "M123", &used)
		elapsed := time.Since(start)

		if ok || status != 0 || body != "" {
			t.Errorf("verifyPersistedState = (%d, %q, %v), want (0, \"\", false)", status, body, ok)
		}
		if used != massAssignmentVerifyRetries {
			t.Errorf("requestsUsed = %d, want %d", used, massAssignmentVerifyRetries)
		}
		if elapsed < 140*time.Millisecond {
			t.Errorf("returned in %v, want >= ~150ms backoff honored", elapsed)
		}
		if elapsed >= time.Second {
			t.Errorf("verifyPersistedState took %v, want < 1s", elapsed)
		}
	})

	t.Run("request budget exhausted short-circuits", func(t *testing.T) {
		m := newModule(nil, "") // no request may be issued
		used := massAssignmentRequestBudget
		status, body, ok := m.verifyPersistedState(context.Background(), "M123", &used)
		if ok || status != 0 || body != "" {
			t.Errorf("verifyPersistedState = (%d, %q, %v), want zero-value failure", status, body, ok)
		}
		if used != massAssignmentRequestBudget {
			t.Errorf("requestsUsed mutated to %d, want unchanged %d", used, massAssignmentRequestBudget)
		}
	})

	t.Run("cancelled context aborts", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		defer srv.Close()

		m := newModule(srv.Client(), srv.URL+"/api/users")
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		used := 0
		start := time.Now()
		_, _, ok := m.verifyPersistedState(ctx, "M123", &used)
		if ok {
			t.Error("cancelled context reported verification success")
		}
		if used != 1 {
			t.Errorf("requestsUsed = %d, want 1 (failed attempt before ctx check)", used)
		}
		if time.Since(start) >= time.Second {
			t.Error("cancelled path did not return promptly")
		}
	})
}

// TestOauthLoginPageBody pins the login-page detection used to distinguish
// authentication pages from consent screens. Pinned: the match is
// case-insensitive (containsAnyToken lowercases both sides) despite the
// bodyLower parameter name; the 2xx status gate lives in the caller, not
// this function (it has no status parameter).
func TestOauthLoginPageBody(t *testing.T) {
	cases := []struct {
		name string
		body string
		want bool
	}{
		{"type password quoted", `<form><input type="password"></form>`, true},
		{"type password single-quoted", `<input type='password'>`, true},
		{"type password unquoted", `<input type=password>`, true},
		{"name password", `<input name="password">`, true},
		{"create account phrase", "Create account below", true},
		{"sign up phrase", "Sign up in seconds", true},
		{"forgot password phrase", "Forgot your password?", true},
		{"case-insensitive marker", `<INPUT TYPE="PASSWORD">`, true},
		{"consent page not a login page", `<html>Allow access to your data</html>`, false},
		{"authorize phrase not a login page", "authorize the application", false},
		{"empty body", "", false},
	}
	for _, tc := range cases {
		if got := oauthLoginPageBody(tc.body); got != tc.want {
			t.Errorf("%s: oauthLoginPageBody(%q) = %v, want %v", tc.name, tc.body, got, tc.want)
		}
	}
}

// TestRecordProbeFailureNoSQL proves the nosql failure counter is
// goroutine-safe: concurrent increments never lose a count.
func TestRecordProbeFailureNoSQL(t *testing.T) {
	m := &nosqlInjectionTesting{}
	const goroutines = 4
	const perGoroutine = 250
	var wg sync.WaitGroup
	for range goroutines {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range perGoroutine {
				m.recordProbeFailure()
			}
		}()
	}
	wg.Wait()
	if got := m.probeFailures; got != goroutines*perGoroutine {
		t.Errorf("probeFailures = %d, want %d (lost increments)", got, goroutines*perGoroutine)
	}
}

// TestRecordProbeFailureSQL proves the sql module's failure counter is
// goroutine-safe: concurrent increments never lose a count.
func TestRecordProbeFailureSQL(t *testing.T) {
	m := &sqlInjectionTesting{}
	const goroutines = 4
	const perGoroutine = 250
	var wg sync.WaitGroup
	for range goroutines {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range perGoroutine {
				m.recordProbeFailure()
			}
		}()
	}
	wg.Wait()
	if got := m.probeFailures; got != goroutines*perGoroutine {
		t.Errorf("probeFailures = %d, want %d (lost increments)", got, goroutines*perGoroutine)
	}
}

type robustnessTimeoutNetErr struct{}

func (robustnessTimeoutNetErr) Error() string   { return "read: i/o timeout" }
func (robustnessTimeoutNetErr) Timeout() bool   { return true }
func (robustnessTimeoutNetErr) Temporary() bool { return true }

type robustnessPlainNetErr struct{}

func (robustnessPlainNetErr) Error() string   { return "plain net error" }
func (robustnessPlainNetErr) Timeout() bool   { return false }
func (robustnessPlainNetErr) Temporary() bool { return false }

// TestRobustnessIsCrash pins the unified crash classifier: resets, broken
// pipes, EOF truncation and protocol errors are crashes; timeouts and
// deadline errors are deliberately NOT crashes.
func TestRobustnessIsCrash(t *testing.T) {
	if robustnessIsCrash(nil) {
		t.Error("nil error classified as crash")
	}
	for _, crash := range []error{
		errors.New("read: connection reset by peer"),
		errors.New("write: broken pipe"),
		errors.New("unexpected protocol error"),
		errors.New("transport connection broken"),
		io.ErrUnexpectedEOF,
		io.EOF, // message contains "eof"
		fmt.Errorf("read tcp: %w", syscall.ECONNRESET),
		fmt.Errorf("write tcp: %w", syscall.EPIPE),
	} {
		if !robustnessIsCrash(crash) {
			t.Errorf("robustnessIsCrash(%v) = false, want true", crash)
		}
	}
	for _, notCrash := range []error{
		errors.New("something else broke"),
		robustnessTimeoutNetErr{}, // timeout ≠ crash
		fmt.Errorf("wrap: %w", robustnessTimeoutNetErr{}),
		os.ErrDeadlineExceeded, // i/o timeout ≠ crash (pin)
		context.DeadlineExceeded,
		syscall.ECONNREFUSED, // refusal is not a crash
	} {
		if robustnessIsCrash(notCrash) {
			t.Errorf("robustnessIsCrash(%v) = true, want false", notCrash)
		}
	}
	// A net.Error whose Timeout() is false falls through to the message scan;
	// a generic message means not a crash.
	if robustnessIsCrash(robustnessPlainNetErr{}) {
		t.Error("plain net error classified as crash")
	}
}

// TestThreatMonitorContainsWAFMarker pins the WAF block-page detection.
func TestThreatMonitorContainsWAFMarker(t *testing.T) {
	for _, body := range []string{
		"Welcome to Cloudflare",
		"ERROR: The request could not be satisfied (CloudFront)",
		"Request Blocked by administrator",
		"Access Denied",
		"please complete the captcha",
		"protected by a web application firewall",
		"Incapsula incident id",
		"SUCURI cloudproxy",
	} {
		if !threatMonitorContainsWAFMarker(body) {
			t.Errorf("threatMonitorContainsWAFMarker(%q) = false, want true", body)
		}
	}
	for _, body := range []string{"", "normal page content", "login form", "errors and quirks"} {
		if threatMonitorContainsWAFMarker(body) {
			t.Errorf("threatMonitorContainsWAFMarker(%q) = true, want false", body)
		}
	}
}

// TestThreatMonitorIsRefusalErr pins the IP-ban-style refusal classifier.
//
// Fixed during this work: threatMonitorIsRefusalErr used to dereference
// err.Error() without a nil guard (unlike its siblings robustnessIsCrash/
// threatMonitorIsTimeoutErr/smuggleIsTimeoutErr) and panicked on nil; it now
// returns false for nil like the rest of the family.
func TestThreatMonitorIsRefusalErr(t *testing.T) {
	if threatMonitorIsRefusalErr(nil) {
		t.Error("threatMonitorIsRefusalErr(nil) = true, want false")
	}
	for _, refusal := range []error{
		syscall.ECONNREFUSED,
		syscall.ECONNRESET,
		io.ErrUnexpectedEOF,
		fmt.Errorf("dial tcp: %w", syscall.ECONNREFUSED),
		errors.New("connection refused by peer"),
		errors.New("write: broken pipe"),
	} {
		if !threatMonitorIsRefusalErr(refusal) {
			t.Errorf("threatMonitorIsRefusalErr(%v) = false, want true", refusal)
		}
	}
	for _, notRefusal := range []error{
		errors.New("boom"),
		io.EOF, // pin: plain EOF is not a refusal signal here
		smugCustomTimeoutErr{},
		context.DeadlineExceeded,
		nil,
	} {
		if threatMonitorIsRefusalErr(notRefusal) {
			t.Errorf("threatMonitorIsRefusalErr(%v) = true, want false", notRefusal)
		}
	}
}

// TestThreatMonitorIsTimeoutErr pins the overload/timeout classifier.
func TestThreatMonitorIsTimeoutErr(t *testing.T) {
	if threatMonitorIsTimeoutErr(nil) {
		t.Error("nil error classified as timeout")
	}
	for _, timeout := range []error{
		context.DeadlineExceeded,
		fmt.Errorf("do: %w", context.DeadlineExceeded),
		smugCustomTimeoutErr{},
	} {
		if !threatMonitorIsTimeoutErr(timeout) {
			t.Errorf("threatMonitorIsTimeoutErr(%v) = false, want true", timeout)
		}
	}
	for _, notTimeout := range []error{
		errors.New("boom"),
		robustnessPlainNetErr{},
		syscall.ECONNREFUSED, // pin: refusal is not a timeout
		context.Canceled,
	} {
		if threatMonitorIsTimeoutErr(notTimeout) {
			t.Errorf("threatMonitorIsTimeoutErr(%v) = true, want false", notTimeout)
		}
	}
}

// TestRegisteredModuleTechniques pins the registry listing contract:
// lowercase keys, sorted ascending, unique, and every entry resolvable via
// GetModuleFactory.
func TestRegisteredModuleTechniques(t *testing.T) {
	list := RegisteredModuleTechniques()
	if len(list) == 0 {
		t.Fatal("RegisteredModuleTechniques returned an empty list")
	}
	if !sort.StringsAreSorted(list) {
		t.Error("RegisteredModuleTechniques not sorted ascending")
	}
	for i := 1; i < len(list); i++ { // keep explicit: compares i against i-1
		if list[i] == list[i-1] {
			t.Errorf("duplicate technique key %q", list[i])
		}
	}
	for _, entry := range list {
		if entry == "" || entry != strings.ToLower(strings.TrimSpace(entry)) {
			t.Errorf("technique key %q not lowercase/trimmed", entry)
		}
		if _, ok := GetModuleFactory(entry); !ok {
			t.Errorf("GetModuleFactory(%q) not resolvable from listing", entry)
		}
	}
	t.Logf("registry holds %d techniques", len(list))
}

// TestDefaultLookupCNAME exercises the real resolver seam.
//
// Pinned to the Go resolver CONTRACT rather than resolution success: this
// environment's configured resolver (100.100.100.100:53) does not resolve
// "localhost", so asserting a non-empty CNAME would be environment-flaky.
// The contract is: success ⇔ non-empty canonical name; error ⇔ empty name.
func TestDefaultLookupCNAME(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	for _, host := range []string{"localhost", "."} {
		got, err := defaultLookupCNAME(ctx, host)
		if err == nil {
			if got == "" {
				t.Errorf("defaultLookupCNAME(%q): success with empty canonical name", host)
			}
			t.Logf("defaultLookupCNAME(%q) = %q", host, got)
		} else {
			if got != "" {
				t.Errorf("defaultLookupCNAME(%q): error %v with non-empty name %q", host, err, got)
			}
			t.Logf("defaultLookupCNAME(%q): resolver error (%v); contract pin holds", host, err)
		}
	}
}

// TestTestPayload drives the robustness fuzzer's single-parameter probe
// through the mock transport: one request per mutated parameter, payload in
// place of exactly that parameter, and nothing recorded on a happy 2xx flow.
func TestTestPayload(t *testing.T) {
	var mu sync.Mutex
	var got []string
	mock := &MockTransport{
		RoundTripFunc: func(req *http.Request) *http.Response {
			mu.Lock()
			got = append(got, req.URL.RawQuery)
			mu.Unlock()
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewBufferString("ok")),
				Header:     make(http.Header),
			}
		},
	}
	cleanup := SetMockTransport(mock)
	defer cleanup()

	m := newRobustnessFuzzing("http://example.com")

	t.Run("one request per mutated param", func(t *testing.T) {
		u, err := url.Parse("http://example.com/page?a=1&b=2")
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		mu.Lock()
		got = nil
		mu.Unlock()

		m.testPayload(context.Background(), u, "PAYLOAD", true)

		mu.Lock()
		defer mu.Unlock()
		want := map[string]bool{
			"a=PAYLOAD&b=2": true,
			"a=1&b=PAYLOAD": true,
		}
		if len(got) != len(want) {
			t.Fatalf("mock saw %d requests (%v), want %d", len(got), got, len(want))
		}
		for _, q := range got {
			if !want[q] {
				t.Errorf("unexpected mutated query %q", q)
			}
			delete(want, q)
		}
		if len(m.results) != 0 {
			t.Errorf("happy 2xx flow recorded %d results, want 0", len(m.results))
		}
	})

	t.Run("no params synthesizes input param", func(t *testing.T) {
		u, err := url.Parse("http://example.com/only")
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		mu.Lock()
		got = nil
		mu.Unlock()

		m.testPayload(context.Background(), u, "PAYLOAD", true)

		mu.Lock()
		defer mu.Unlock()
		if len(got) != 1 || got[0] != "input=PAYLOAD" {
			t.Fatalf("mock saw %v, want [input=PAYLOAD]", got)
		}
		if len(m.results) != 0 {
			t.Errorf("happy 2xx flow recorded %d results, want 0", len(m.results))
		}
	})
}
