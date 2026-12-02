package tui

import (
	"fmt"
	"strings"
	"testing"

	"fire_starter/src/matrix"
)

func siteTargets() []KGTarget {
	sm := matrix.NewSiteMap("example.com")
	_ = sm.AddURL("http://example.com/api/v1/users", "GET", 200, "application/json", nil)
	_ = sm.AddURL("http://example.com/api/v1/posts", "POST", 404, "text/html", nil)
	_ = sm.AddURL("http://example.com/auth/login?redirect=dash", "", 301, "", nil)
	return []KGTarget{{
		Value:        "example.com",
		Score:        10,
		CurrentPhase: "reconnaissance",
		SiteMap:      sm,
	}}
}

func flattenPaths(st *siteTree) []string {
	rows := st.flatten()
	paths := make([]string, len(rows))
	for i, r := range rows {
		paths[i] = r.fullPath
	}
	return paths
}

func TestSiteTreeFlattenOrdering(t *testing.T) {
	st := newSiteTree(siteTargets(), 80)
	got := flattenPaths(&st)
	want := []string{"/", "/api", "/api/v1", "/api/v1/posts", "/api/v1/users", "/auth", "/auth/login"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("flatten = %v, want %v", got, want)
	}

	rows := st.flatten()
	if rows[0].depth != 0 || rows[1].depth != 1 || rows[2].depth != 2 || rows[3].depth != 3 {
		t.Fatalf("depths wrong: %+v", rows)
	}
	if !rows[1].expandable || !rows[1].expanded {
		t.Fatalf("/api should be expanded expandable: %+v", rows[1])
	}
	if rows[4].expandable {
		t.Fatalf("leaf reported expandable: %+v", rows[4])
	}
}

func TestSiteTreeCollapseHidesSubtree(t *testing.T) {
	st := newSiteTree(siteTargets(), 80)

	// Cursor on "/api" (row 1), collapse it.
	st.cursor = 1
	st.toggleExpand()

	got := flattenPaths(&st)
	want := []string{"/", "/api", "/auth", "/auth/login"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("after collapse flatten = %v, want %v", got, want)
	}
	if row, _ := st.flatten()[1], false; !row.expandable || row.expanded {
		t.Fatalf("collapsed row state wrong: %+v", row)
	}

	// Toggling again restores the subtree.
	st.cursor = 1
	st.toggleExpand()
	if got := flattenPaths(&st); len(got) != 7 {
		t.Fatalf("after re-expand flatten = %v, want 7 rows", got)
	}

	// Toggling a leaf is a no-op.
	st.cursor = 4 // /api/v1/users leaf
	st.toggleExpand()
	if got := flattenPaths(&st); len(got) != 7 {
		t.Fatalf("leaf toggle changed rows: %v", got)
	}
}

func TestSiteTreeFilters(t *testing.T) {
	// Give /auth/login a child so subtree-inclusion is observable.
	targets := siteTargets()
	_ = targets[0].SiteMap.AddURL("http://example.com/auth/login/callback?nonce=1", "", 200, "", nil)

	st := newSiteTree(targets, 80)
	st.cycleFilter() // All -> No 3xx
	if st.filter != siteFilterHide3xx || st.filter.label() != "No 3xx" {
		t.Fatalf("cycleFilter #1 = %v (%q)", st.filter, st.filter.label())
	}
	for _, p := range flattenPaths(&st) {
		if p == "/auth/login" || p == "/auth/login/callback" {
			t.Fatalf("hide3xx kept %q: %v", p, flattenPaths(&st))
		}
	}

	st.cycleFilter() // No 3xx -> No 4xx+
	if st.filter != siteFilterHide4xx || st.filter.label() != "No 4xx+" {
		t.Fatalf("cycleFilter #2 = %v (%q)", st.filter, st.filter.label())
	}
	for _, p := range flattenPaths(&st) {
		if p == "/api/v1/posts" {
			t.Fatalf("hide4xx kept %q: %v", p, flattenPaths(&st))
		}
	}

	st.cycleFilter() // No 4xx+ -> All
	if st.filter != siteFilterAll || st.filter.label() != "All" {
		t.Fatalf("cycleFilter #3 = %v (%q)", st.filter, st.filter.label())
	}
	if got := flattenPaths(&st); len(got) != 8 {
		t.Fatalf("All filter rows = %v, want 8", got)
	}
}

func TestSiteTreeRenderShowsFullPathAndStatusColors(t *testing.T) {
	st := newSiteTree(siteTargets(), 80)
	view := st.render(20)

	for _, expected := range []string{
		"Sitemap — target 1/1: example.com (score 10)",
		"filter: All",
		"/api/v1/users",
		"/api/v1/posts",
		"/auth/login",
		"?redirect",
		"[GET]",
		"[POST]",
		"38;5;46",  // 200
		"38;5;220", // 301
		"38;5;196", // 404
		"▾",
	} {
		if !strings.Contains(view, expected) {
			t.Errorf("render missing %q in:\n%s", expected, view)
		}
	}

	// No emoji folder/file icons.
	for _, icon := range []string{"📁", "📄", "🌐 🌐"} {
		if strings.Count(view, "🌐") > 1 || strings.Contains(view, icon) && icon != "🌐 🌐" {
			t.Errorf("render contains emoji icon %q", icon)
		}
	}
}

func TestSiteTreeRenderCursorFollow(t *testing.T) {
	st := newSiteTree(siteTargets(), 80)
	st.move(100) // clamps to last row
	if st.cursor != 6 {
		t.Fatalf("cursor after move(100) = %d, want 6", st.cursor)
	}

	view := st.render(3) // window of 2 rows around cursor
	if !strings.Contains(view, "/auth/login") {
		t.Fatalf("cursor row not visible in window:\n%s", view)
	}
	if strings.Contains(view, "/api/v1/users") {
		t.Fatalf("off-window rows leaked into view:\n%s", view)
	}

	st.move(-100)
	if st.cursor != 0 {
		t.Fatalf("cursor after move(-100) = %d, want 0", st.cursor)
	}
}

func TestSiteTreeEmptyStates(t *testing.T) {
	st := newSiteTree(nil, 80)
	if view := st.render(10); !strings.Contains(view, noSitemapEmptyState) {
		t.Fatalf("no-targets render missing empty state: %q", view)
	}

	// Target without a harvested sitemap renders root-only.
	st = newSiteTree([]KGTarget{{Value: "bare.example.com", Score: 3}}, 80)
	got := flattenPaths(&st)
	if len(got) != 1 || got[0] != "/" {
		t.Fatalf("bare target flatten = %v, want [/]", got)
	}
	if view := st.render(10); !strings.Contains(view, "bare.example.com") {
		t.Fatalf("bare render missing host: %q", view)
	}
}

func TestRenderNodeDetailFields(t *testing.T) {
	st := newSiteTree(siteTargets(), 80)

	// /auth/login: 301, no method, param redirect.
	st.cursor = 6
	row, ok := st.selectedRow()
	if !ok || row.fullPath != "/auth/login" {
		t.Fatalf("selectedRow = %+v ok=%v", row, ok)
	}
	detail := renderNodeDetail(row, 60)
	for _, expected := range []string{
		"/auth/login",
		"Method:",
		"—",
		"Status:",
		"301",
		"redirect",
		"Discovered:",
	} {
		if !strings.Contains(detail, expected) {
			t.Errorf("node detail missing %q in:\n%s", expected, detail)
		}
	}

	// /api/v1/users: method, status, content type.
	st.cursor = 4
	row, _ = st.selectedRow()
	detail = renderNodeDetail(row, 60)
	for _, expected := range []string{"Method:", "GET", "200", "application/json"} {
		if !strings.Contains(detail, expected) {
			t.Errorf("node detail missing %q in:\n%s", expected, detail)
		}
	}
}
