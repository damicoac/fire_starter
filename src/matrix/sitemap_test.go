package matrix_test

import (
	"testing"

	"fire_starter/src/matrix"
)

func TestSiteMap_AddURLAndCount(t *testing.T) {
	sm := matrix.NewSiteMap("example.com")

	err := sm.AddURL("http://example.com/api/v1/users", "GET", 200, "application/json", []string{"page", "limit"})
	if err != nil {
		t.Fatalf("unexpected error adding URL: %v", err)
	}

	err = sm.AddURL("http://example.com/api/v1/auth/login", "POST", 200, "application/json", []string{"username", "password"})
	if err != nil {
		t.Fatalf("unexpected error adding URL: %v", err)
	}

	// Root "/" + "api" + "v1" + "users" + "auth" + "login" = 6 nodes
	if count := sm.NodeCount(); count != 6 {
		t.Errorf("expected 6 nodes in site map, got %d", count)
	}
}

func TestSiteMap_Merge(t *testing.T) {
	recv := matrix.NewSiteMap("example.com")
	if err := recv.AddURL("http://example.com/api", "GET", 200, "application/json", []string{"page"}); err != nil {
		t.Fatalf("AddURL(/api): %v", err)
	}
	if err := recv.AddURL("http://example.com/api/v1", "GET", 200, "application/json", nil); err != nil {
		t.Fatalf("AddURL(/api/v1): %v", err)
	}

	other := matrix.NewSiteMap("example.com")
	// Conflicting node: other carries no data — receiver must keep its own.
	if err := other.AddURL("http://example.com/api", "POST", 0, "", nil); err != nil {
		t.Fatalf("AddURL(other /api): %v", err)
	}
	// Absent subtrees are inserted whole with their data.
	if err := other.AddURL("http://example.com/api/v2/users", "POST", 201, "application/json", []string{"id"}); err != nil {
		t.Fatalf("AddURL(other /api/v2/users): %v", err)
	}
	if err := other.AddURL("http://example.com/admin", "GET", 403, "text/html", nil); err != nil {
		t.Fatalf("AddURL(other /admin): %v", err)
	}

	recv.Merge(other)

	api := recv.Root.Children["api"]
	if api == nil {
		t.Fatalf("Merge dropped existing /api node")
	}
	// Existing node keeps ITS data despite the other's conflicting AddURL.
	if api.Method != "GET" || api.StatusCode != 200 || api.ContentType != "application/json" {
		t.Fatalf("conflicting /api node = GET/%d/%s, want its original GET/200/application/json", api.StatusCode, api.ContentType)
	}
	if len(api.Parameters) != 1 || api.Parameters[0] != "page" {
		t.Fatalf("/api parameters = %#v, want [page]", api.Parameters)
	}
	if api.Children["v1"] == nil {
		t.Fatalf("Merge dropped existing /api/v1 subtree")
	}
	v2users := api.Children["v2"]
	if v2users == nil || v2users.Children["users"] == nil {
		t.Fatalf("absent /api/v2/users subtree not inserted whole")
	}
	users := v2users.Children["users"]
	if users.Method != "POST" || users.StatusCode != 201 || len(users.Parameters) != 1 || users.Parameters[0] != "id" {
		t.Fatalf("inserted /api/v2/users node = %s/%d params %#v, want POST/201 [id]", users.Method, users.StatusCode, users.Parameters)
	}
	admin := recv.Root.Children["admin"]
	if admin == nil || admin.StatusCode != 403 || admin.ContentType != "text/html" {
		t.Fatalf("absent /admin subtree not inserted with its data: %+v", admin)
	}
	if count := recv.NodeCount(); count != 6 { // / + api + v1 + v2 + users + admin
		t.Fatalf("NodeCount() = %d, want 6", count)
	}

	// Inserted subtrees are deep copies: later mutation of other must not
	// leak into the receiver.
	if err := other.AddURL("http://example.com/admin/extra", "GET", 200, "", nil); err != nil {
		t.Fatalf("AddURL(other /admin/extra): %v", err)
	}
	if recv.Root.Children["admin"].Children["extra"] != nil {
		t.Fatalf("receiver aliases other's nodes; /admin/extra leaked into receiver")
	}

	// No-ops must not panic or alter state.
	before := recv.NodeCount()
	recv.Merge(nil)
	recv.Merge(&matrix.SiteMap{})
	if recv.NodeCount() != before {
		t.Fatalf("nil/empty Merge changed NodeCount: %d -> %d", before, recv.NodeCount())
	}
}

// A nil-root receiver (e.g. restored from a site_map JSON blob whose root was
// null) must not panic when another legacy row folds into it, and a nil-root
// other side stays a no-op.
func TestSiteMap_MergeNilRootReceiver(t *testing.T) {
	recv := &matrix.SiteMap{Host: "example.com"}
	other := matrix.NewSiteMap("example.com")
	if err := other.AddURL("http://example.com/admin", "GET", 200, "", nil); err != nil {
		t.Fatalf("AddURL: %v", err)
	}
	recv.Merge(other) // must not panic
	if recv.Root != nil {
		t.Errorf("nil-root receiver must stay untouched, got root %#v", recv.Root)
	}

	have := matrix.NewSiteMap("example.com")
	have.Merge(&matrix.SiteMap{Host: "example.com"})
	if count := have.NodeCount(); count != 1 {
		t.Errorf("node count = %d, want 1 (root only)", count)
	}
}
