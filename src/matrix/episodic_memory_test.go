package matrix_test

import (
	"testing"
	"time"

	"fire_starter/src/matrix"
)

func TestEpisodicMemory_StoreAndQuery(t *testing.T) {
	mem := matrix.NewEpisodicMemory()

	mem.Store(matrix.MemoryEntry{
		ID:        "mem-1",
		Content:   "Discovered endpoint /api/v1/users returning HTTP 200 with SQL database headers",
		Source:    "recon",
		Timestamp: time.Now(),
	})

	mem.Store(matrix.MemoryEntry{
		ID:        "mem-2",
		Content:   "Found port 80 open on host 192.168.1.1 running NGINX web server",
		Source:    "recon",
		Timestamp: time.Now(),
	})

	mem.Store(matrix.MemoryEntry{
		ID:        "mem-3",
		Content:   "Vulnerability confirmed: SQL Injection on parameter id in /api/v1/users",
		Source:    "verifier",
		Timestamp: time.Now(),
	})

	// The property Count() pinned, checked via Query: all three stored
	// entries are retrievable by a distinctive content token.
	for _, want := range []struct{ token, id string }{
		{"database", "mem-1"},
		{"nginx", "mem-2"},
		{"vulnerability", "mem-3"},
	} {
		hits := mem.Query(want.token, 10)
		found := false
		for _, hit := range hits {
			if hit.Entry.ID == want.id {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("expected entry %s retrievable via Query(%q)", want.id, want.token)
		}
	}

	results := mem.Query("SQL injection database", 2)
	if len(results) == 0 {
		t.Fatalf("expected memory query results for 'SQL injection database'")
	}

	if results[0].Entry.ID != "mem-3" && results[0].Entry.ID != "mem-1" {
		t.Errorf("expected top result to be relevant SQL entry, got %s", results[0].Entry.ID)
	}
}

func TestEpisodicMemory_CapBound(t *testing.T) {
	mem := matrix.NewEpisodicMemory()

	for i := 0; i < 600; i++ {
		mem.Store(matrix.MemoryEntry{
			ID:      "mem",
			Content: "event log",
		})
	}

	// The property Count() pinned: the store caps at 500 entries. All
	// entries share the token "event", so one large-topK query returns
	// exactly the surviving entries.
	if kept := len(mem.Query("event", 1000)); kept != 500 {
		t.Fatalf("expected memory capped at 500 entries, got %d", kept)
	}
}

func TestEpisodicMemory_QueryReturnsMetadataCopy(t *testing.T) {
	mem := matrix.NewEpisodicMemory()

	mem.Store(matrix.MemoryEntry{
		ID:       "mem-meta",
		Content:  "confirmed SQL injection on /api/users",
		Source:   "verifier",
		Metadata: map[string]string{"tool": "sql_injection"},
	})

	results := mem.Query("SQL injection", 5)
	if len(results) == 0 {
		t.Fatalf("expected query results")
	}

	// Mutating the returned Metadata map must not affect the stored entry.
	results[0].Entry.Metadata["tool"] = "tampered"
	results[0].Entry.Metadata["injected"] = "value"

	again := mem.Query("SQL injection", 5)
	if len(again) == 0 {
		t.Fatalf("expected query results on second read")
	}
	if got := again[0].Entry.Metadata["tool"]; got != "sql_injection" {
		t.Fatalf("stored Metadata was mutated via Query result: tool=%q", got)
	}
	if _, exists := again[0].Entry.Metadata["injected"]; exists {
		t.Fatalf("stored Metadata gained a key via Query result mutation")
	}
}
