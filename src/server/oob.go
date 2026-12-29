package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	core "fire_starter/src/modules/core"
)

const oobBrokerMaxInteractions = 10000

// OOBBroker multiplexes out-of-band (OOB) callback traffic from all concurrent
// scan workers onto a single HTTP route (/oob/{id} on the main server, or
// /{id} on a dedicated FIRE_STARTER_OOB_ADDR listener). Workers talk to the
// broker over a private loopback-only control listener authenticated with a
// per-process random token.
type OOBBroker struct {
	mu           sync.Mutex
	interactions map[string][]core.OOBHit
	token        string
	pathPrefix   string
	controlLn    net.Listener
	controlSrv   *http.Server
	publicSrv    *http.Server
}

// NewOOBBroker starts the private loopback control listener. If dedicatedAddr
// is non-empty, it also starts a dedicated public OOB HTTP listener on that
// address (pathPrefix=""); otherwise callbacks are served on the main Server
// under /oob/{id} (pathPrefix="/oob").
func NewOOBBroker(dedicatedAddr string) (*OOBBroker, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return nil, fmt.Errorf("oob broker token: %w", err)
	}
	b := &OOBBroker{
		interactions: make(map[string][]core.OOBHit),
		token:        hex.EncodeToString(buf),
		pathPrefix:   "/oob",
	}

	ctrlLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("oob broker control listen: %w", err)
	}
	b.controlLn = ctrlLn
	b.controlSrv = &http.Server{
		Handler:           b.controlHandler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		_ = b.controlSrv.Serve(ctrlLn)
	}()

	dedicatedAddr = strings.TrimSpace(dedicatedAddr)
	if dedicatedAddr != "" {
		pubLn, err := net.Listen("tcp", dedicatedAddr)
		if err != nil {
			_ = b.Close(context.Background())
			return nil, fmt.Errorf("oob dedicated listen %s: %w", dedicatedAddr, err)
		}
		b.pathPrefix = ""
		b.publicSrv = &http.Server{
			Handler:           http.HandlerFunc(b.ServePublic),
			ReadHeaderTimeout: 5 * time.Second,
		}
		go func() {
			_ = b.publicSrv.Serve(pubLn)
		}()
	}

	return b, nil
}

// Coordinates returns the broker control URL, bearer token, and public
// path prefix; WorkerEnv is derived from these values so the env vars
// handed to workers and the coordinates installed for in-process module
// execution can never diverge. Empty url means no running broker.
func (b *OOBBroker) Coordinates() (url, token, prefix string) {
	if b == nil || b.controlLn == nil {
		return "", "", ""
	}
	return "http://" + b.controlLn.Addr().String(), b.token, b.pathPrefix
}

// WorkerEnv returns the environment variables passed to scan worker
// subprocesses so OOBManager routes callbacks through this broker.
func (b *OOBBroker) WorkerEnv() []string {
	url, token, prefix := b.Coordinates()
	if url == "" {
		return nil
	}
	return []string{
		"FIRE_STARTER_OOB_BROKER_URL=" + url,
		"FIRE_STARTER_OOB_BROKER_TOKEN=" + token,
		"FIRE_STARTER_OOB_BROKER_PREFIX=" + prefix,
	}
}

// Close shuts down the control listener and any dedicated public listener.
func (b *OOBBroker) Close(ctx context.Context) error {
	if b == nil {
		return nil
	}
	var firstErr error
	if b.publicSrv != nil {
		if err := b.publicSrv.Shutdown(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) && firstErr == nil {
			firstErr = err
		}
	}
	if b.controlSrv != nil {
		if err := b.controlSrv.Shutdown(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// ServePublic receives external target callbacks on /oob/{id} or /{id}.
// Unregistered/unknown IDs are rejected with 404 to prevent forged evidence.
func (b *OOBBroker) ServePublic(w http.ResponseWriter, r *http.Request) {
	if b == nil {
		http.NotFound(w, r)
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/oob/")
	id = strings.Trim(id, "/")
	if idx := strings.IndexByte(id, '/'); idx >= 0 {
		id = id[:idx]
	}
	if id == "" {
		w.WriteHeader(http.StatusNotFound)
		return
	}

	b.mu.Lock()
	_, known := b.interactions[id]
	if !known {
		b.mu.Unlock()
		w.WriteHeader(http.StatusNotFound)
		return
	}
	sourceIP := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		sourceIP = host
	}
	b.interactions[id] = append(b.interactions[id], core.OOBHit{
		SourceIP:  sourceIP,
		Path:      r.URL.Path,
		UserAgent: r.UserAgent(),
		Timestamp: time.Now().UTC(),
	})
	b.mu.Unlock()

	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprint(w, "OK")
}

func (b *OOBBroker) controlHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /register", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID string `json:"id"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil || strings.TrimSpace(req.ID) == "" {
			http.Error(w, "invalid id", http.StatusBadRequest)
			return
		}
		b.mu.Lock()
		if _, exists := b.interactions[req.ID]; !exists && len(b.interactions) >= oobBrokerMaxInteractions {
			b.mu.Unlock()
			http.Error(w, "interaction cap reached", http.StatusTooManyRequests)
			return
		}
		if _, exists := b.interactions[req.ID]; !exists {
			b.interactions[req.ID] = []core.OOBHit{}
		}
		b.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
	})
	mux.HandleFunc("DELETE /register", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			IDs []string `json:"ids"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
			http.Error(w, "invalid payload", http.StatusBadRequest)
			return
		}
		b.mu.Lock()
		for _, id := range req.IDs {
			delete(b.interactions, id)
		}
		b.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /hits", func(w http.ResponseWriter, r *http.Request) {
		idsParam := strings.TrimSpace(r.URL.Query().Get("ids"))
		var ids []string
		if idsParam != "" {
			for _, part := range strings.Split(idsParam, ",") {
				if p := strings.TrimSpace(part); p != "" {
					ids = append(ids, p)
				}
			}
		}
		b.mu.Lock()
		hits := make([]core.OOBHit, 0)
		for _, id := range ids {
			hits = append(hits, b.interactions[id]...)
		}
		b.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(hits)
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !validBearerToken(r, b.token) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mux.ServeHTTP(w, r)
	})
}
