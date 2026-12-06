package core

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

// TestGenerateOOBPayload_UnpredictableIDs: interaction ids must be 32 hex
// chars (16 bytes from crypto/rand) and unique across calls, replacing the
// predictable UnixNano ids.
func TestGenerateOOBPayload_UnpredictableIDs(t *testing.T) {
	m := &OOBManager{PublicHost: "127.0.0.1"}
	if err := m.StartOOBReceiver("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer m.StopOOBReceiver()

	seen := make(map[string]bool)
	for i := range 100 {
		_, id := m.GenerateOOBPayload()
		if id == "" {
			t.Fatalf("call %d: expected non-empty interaction id", i)
		}
		if len(id) != 32 {
			t.Fatalf("call %d: expected 32-char id, got %d chars (%q)", i, len(id), id)
		}
		for _, c := range id {
			if !strings.ContainsRune("0123456789abcdef", c) {
				t.Fatalf("call %d: expected hex id, got %q", i, id)
			}
		}
		if seen[id] {
			t.Fatalf("call %d: duplicate interaction id %q", i, id)
		}
		seen[id] = true
	}
}

// TestOOBListener_KnownIDAcceptedUnknownRejected: a callback carrying a
// registered interaction id records a hit and answers 200, while a forged
// callback with an unknown id answers 404, mints no evidence, is excluded
// from Hits("") and stays at the weak/candidate evidence tier.
func TestOOBListener_KnownIDAcceptedUnknownRejected(t *testing.T) {
	var logs []string
	m := &OOBManager{
		PublicHost: "127.0.0.1",
		OnLog:      func(msg string) { logs = append(logs, msg) },
	}
	if err := m.StartOOBReceiver("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer m.StopOOBReceiver()

	payload, id := m.GenerateOOBPayload()
	if payload == "" || id == "" {
		t.Fatalf("expected registered OOB payload, got %q/%q", payload, id)
	}

	// Legit callback against the real listener: 200 OK and a recorded hit.
	resp, err := oobCallbackClient.Get("http://" + payload)
	if err != nil {
		t.Fatalf("registered callback fetch failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200 for registered id, got %d", resp.StatusCode)
	}
	if strings.TrimSpace(string(body)) != "OK" {
		t.Errorf("expected OK body for registered id, got %q", string(body))
	}
	hits := m.Hits(id)
	if len(hits) != 1 {
		t.Fatalf("expected 1 hit for registered id %s, got %d", id, len(hits))
	}
	if hits[0].Path != "/"+id {
		t.Errorf("expected hit path /%s, got %q", id, hits[0].Path)
	}

	// Forged callback: unknown id under the same listener.
	forged := "http://" + m.Listener.Addr().String() + "/deadbeefdeadbeefdeadbeefdeadbeef"
	forgedResp, err := oobCallbackClient.Get(forged)
	if err != nil {
		t.Fatalf("forged callback fetch failed: %v", err)
	}
	_, _ = io.Copy(io.Discard, forgedResp.Body)
	_ = forgedResp.Body.Close()
	if forgedResp.StatusCode != http.StatusNotFound {
		t.Errorf("expected 404 for forged unknown id, got %d", forgedResp.StatusCode)
	}
	if got := m.Hits("deadbeefdeadbeefdeadbeefdeadbeef"); len(got) != 0 {
		t.Errorf("expected no hits minted for forged id, got %d", len(got))
	}
	if all := m.Hits(""); len(all) != 1 {
		t.Errorf("expected Hits(\"\") to hold only the legit hit, got %d", len(all))
	}
	if tier := oobEvidenceTier("deadbeefdeadbeefdeadbeefdeadbeef", nil); tier != EvidenceWeak {
		t.Errorf("expected weak/candidate tier without evidence, got %s", tier)
	}
	if len(logs) == 0 {
		t.Error("expected OnLog to fire for the rejected forged callback")
	}
	for _, msg := range logs {
		if !strings.Contains(msg, "deadbeefdeadbeefdeadbeefdeadbeef") {
			t.Errorf("expected rejection log to include the id, got %q", msg)
		}
	}
}

// TestOOBListener_EmptyPathRejected: a callback with no interaction id in
// the path must answer 404 and mint no evidence.
func TestOOBListener_EmptyPathRejected(t *testing.T) {
	m := &OOBManager{PublicHost: "127.0.0.1"}
	if err := m.StartOOBReceiver("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer m.StopOOBReceiver()

	resp, err := oobCallbackClient.Get("http://" + m.Listener.Addr().String() + "/")
	if err != nil {
		t.Fatalf("empty-path fetch failed: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("expected 404 for empty path, got %d", resp.StatusCode)
	}
	if got := m.Hits(""); len(got) != 0 {
		t.Errorf("expected no hits for empty path, got %d", len(got))
	}
}

// TestGenerateOOBPayload_CapDropsRegistration: once the interactions map
// holds oobMaxInteractions distinct ids, further GenerateOOBPayload calls
// return the degenerate ("", "") pair and report the drop via OnLog instead
// of growing the map without bound.
func TestGenerateOOBPayload_CapDropsRegistration(t *testing.T) {
	oldCap := oobMaxInteractions
	oobMaxInteractions = 3
	t.Cleanup(func() { oobMaxInteractions = oldCap })

	var logs []string
	m := &OOBManager{
		PublicHost: "cap.example.com:9000",
		OnLog:      func(msg string) { logs = append(logs, msg) },
	}

	ids := make([]string, 0, 3)
	for i := range 3 {
		_, id := m.GenerateOOBPayload()
		if id == "" {
			t.Fatalf("call %d: expected registration below cap to succeed", i)
		}
		ids = append(ids, id)
	}
	if got := len(m.Interactions); got != 3 {
		t.Fatalf("expected 3 registered interactions, got %d", got)
	}

	payload, id := m.GenerateOOBPayload()
	if payload != "" || id != "" {
		t.Errorf("expected (\"\",\") at cap, got %q/%q", payload, id)
	}
	if got := len(m.Interactions); got != 3 {
		t.Errorf("expected map size to stay at cap, got %d", got)
	}
	if len(logs) != 1 {
		t.Fatalf("expected exactly one cap-drop log, got %d: %v", len(logs), logs)
	}
	// The dropped id is the over-cap one (not any accepted id above); it is
	// logged as a 32-char hex id alongside the cap that triggered the drop.
	if !strings.Contains(logs[0], "cap 3") {
		t.Errorf("expected cap-drop log to mention the cap, got %q", logs[0])
	}
	_, idPart, ok := strings.Cut(logs[0], "id ")
	if !ok || len(strings.TrimSpace(idPart)) != 32 {
		t.Errorf("expected cap-drop log to reference a 32-char id, got %q", logs[0])
	}
}
