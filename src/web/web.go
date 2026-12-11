// Package web embeds the zero-dependency web client (HTML/CSS/JS) served by
// the fire_starter server at `/`. It imports only stdlib so src/server can
// depend on it without cycles.
package web

import (
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

//go:embed all:assets
var assetsFS embed.FS

// Assets returns the embedded assets rooted at assets/ (so paths are
// "index.html", "styles.css", "js/app.js", ...).
func Assets() fs.FS {
	sub, err := fs.Sub(assetsFS, "assets")
	if err != nil {
		// Impossible: assetsFS is embedded with all:assets, so the subtree
		// always exists. Panic only guards a future embed-path typo.
		panic("web: embedded assets missing: " + err.Error())
	}
	return sub
}

// Handler serves the static web client. Every response is marked
// Cache-Control: no-cache so a rebuilt binary's new JS/CSS is always picked
// up. Unknown paths and directories return 404 (no SPA fallback, no listing):
// mistyped /api/... URLs must fail loudly instead of silently returning the
// HTML shell. Basic hardening headers ride along on every response.
func Handler() http.Handler {
	assets := Assets()
	fileServer := http.FileServer(http.FS(assets))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Content-Security-Policy",
			"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src *")
		// http.FileServer redirects .../index to .../ and serves index.html
		// for directory roots; only the two canonical forms matter here.
		if r.URL.Path != "/" && r.URL.Path != "/index.html" {
			clean := path.Clean(r.URL.Path)
			if strings.HasPrefix(clean, "/") {
				clean = strings.TrimPrefix(clean, "/")
			}
			if clean == "" || clean == "." {
				clean = "index.html"
			}
			info, err := fs.Stat(assets, clean)
			if err != nil || info.IsDir() {
				// Also 404 directories: http.FileServer would render a
				// listing of the embedded assets.
				http.NotFound(w, r)
				return
			}
		}
		fileServer.ServeHTTP(w, r)
	})
}
