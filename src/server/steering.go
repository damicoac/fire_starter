// steering.go — operator steering (mid-scan guidance). POST appends a row to
// the scan's DB-backed steering queue; the worker polls it each iteration
// and injects the rows into the target agent's transcript (cursor-based, no
// consumption write-back). GET always lists the full history — an audit
// trail that stays readable after termination.
package server

import (
	"encoding/json"
	"net/http"
	"strings"

	"fire_starter/src/api"
	"fire_starter/src/matrix"
)

const (
	// steerMaxBytes caps the POST body; steerMaxRunes caps the message.
	steerMaxBytes = 16 << 10
	steerMaxRunes = 4096
)

// resolveSteerScan shares the guard chain of both steer endpoints:
// unknown scan → 404; store nil → 503; not running → 409 (store-only rows
// are never running — no live worker polls for them).
func (s *Server) resolveSteerScan(w http.ResponseWriter, id string) (sc *scan, store matrix.Store, ok bool) {
	sc, _, storeHit, err := s.resolveScan(id)
	if err != nil {
		scanStoreErr(w, err)
		return nil, nil, false
	}
	if sc == nil && !storeHit {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown scan"})
		return nil, nil, false
	}
	store = s.store
	if store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "store not configured"})
		return nil, nil, false
	}
	// status writes happen under s.mu (markLocked); read it under the lock
	// too. Store-only rows (sc == nil) are never running — no live worker
	// polls for them.
	running := false
	if sc != nil {
		s.mu.Lock()
		running = sc.status == api.StatusRunning
		s.mu.Unlock()
	}
	if !running {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "scan is not running"})
		return nil, nil, false
	}
	return sc, store, true
}

func (s *Server) handleScanSteerPost(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	_, store, ok := s.resolveSteerScan(w, id)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, steerMaxBytes)
	var req struct {
		Message string `json:"message"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body: " + err.Error()})
		return
	}
	msg := strings.TrimSpace(req.Message)
	if msg == "" || len([]rune(msg)) > steerMaxRunes {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "message must be 1-4096 characters after trimming"})
		return
	}
	m, err := store.AddSteeringMessage(id, msg)
	if err != nil {
		scanStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, api.SteeringMessage{ID: m.ID, ScanID: m.ScanID, Message: m.Message, CreatedAt: m.CreatedAt})
}

// handleScanSteerList serves the scan's full steering history (also after
// termination — audit trail).
func (s *Server) handleScanSteerList(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sc, _, storeHit, err := s.resolveScan(id)
	if err != nil {
		scanStoreErr(w, err)
		return
	}
	if sc == nil && !storeHit {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown scan"})
		return
	}
	store := s.store
	if store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "store not configured"})
		return
	}
	rows, err := store.ListSteeringMessages(id, 0)
	if err != nil {
		scanStoreErr(w, err)
		return
	}
	out := make([]api.SteeringMessage, 0, len(rows))
	for _, m := range rows {
		out = append(out, api.SteeringMessage{ID: m.ID, ScanID: m.ScanID, Message: m.Message, CreatedAt: m.CreatedAt})
	}
	writeJSON(w, http.StatusOK, map[string]any{"messages": out})
}
