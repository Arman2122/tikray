// Package ui embeds and serves tikray's single-page Web UI from compiled
// assets in internal/ui/dist. It makes no external network requests and sets
// strict browser security headers on every response.
package ui

import (
	"bytes"
	"compress/gzip"
	"embed"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
)

//go:embed all:dist
var distFS embed.FS

// ContentSecurityPolicy forbids all third-party origins, inline scripts,
// plugins, and framing while permitting same-origin assets and inline styles
// used for dynamic layout and latency bars.
const ContentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'"

// Handler returns an http.Handler that serves the embedded Web UI and falls
// back to index.html for client-side SPA routes.
func Handler() http.Handler {
	sub, err := fs.Sub(distFS, "dist")
	if err != nil {
		panic("ui: embedded dist directory missing: " + err.Error())
	}
	indexHTML, err := fs.ReadFile(sub, "index.html")
	if err != nil {
		panic("ui: embedded index.html missing: " + err.Error())
	}

	// Only immutable assets are compressed. Cache each representation once
	// so serving subsequent clients doesn't compete with forwarding traffic.
	assets, err := fs.ReadDir(sub, "assets")
	if err != nil {
		panic("ui: embedded assets missing: " + err.Error())
	}
	compressed := make(map[string]func() []byte)
	for _, asset := range assets {
		if asset.IsDir() {
			continue
		}
		name := "assets/" + asset.Name()
		compressed[name] = sync.OnceValue(func() []byte {
			data, err := fs.ReadFile(sub, name)
			if err != nil {
				panic("ui: embedded asset missing: " + err.Error())
			}
			var buf bytes.Buffer
			zw := gzip.NewWriter(&buf)
			_, _ = zw.Write(data)
			_ = zw.Close()
			return buf.Bytes()
		})
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setUIHeaders(w.Header())
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		cleaned := path.Clean("/" + r.URL.Path)
		name := strings.TrimPrefix(cleaned, "/")
		if name != "" && name != "index.html" {
			var data []byte
			var err error
			if zipped := compressed[name]; zipped != nil {
				w.Header().Add("Vary", "Accept-Encoding")
				if acceptsGzip(r.Header.Values("Accept-Encoding")) {
					w.Header().Set("Content-Encoding", "gzip")
					data = zipped()
				}
			}
			if data == nil {
				data, err = fs.ReadFile(sub, name)
			}
			if err == nil {
				w.Header().Set("Content-Length", strconv.Itoa(len(data)))
				if ct := mime.TypeByExtension(path.Ext(name)); ct != "" {
					w.Header().Set("Content-Type", ct)
				}
				if strings.HasPrefix(cleaned, "/assets/") {
					w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				} else {
					w.Header().Set("Cache-Control", "no-store")
				}
				w.WriteHeader(http.StatusOK)
				if r.Method == http.MethodGet {
					_, _ = w.Write(data)
				}
				return
			}
			// Missing assets or explicit file paths return 404 instead of SPA HTML.
			if strings.HasPrefix(cleaned, "/assets/") || strings.Contains(path.Base(cleaned), ".") {
				w.Header().Set("Cache-Control", "no-store")
				http.NotFound(w, r)
				return
			}
		}

		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = bytes.NewReader(indexHTML).WriteTo(w)
		}
	})
}

func setUIHeaders(h http.Header) {
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", ContentSecurityPolicy)
}

// An explicit gzip preference takes precedence over a wildcard, including q=0.
func acceptsGzip(values []string) bool {
	wildcard := false
	for _, line := range values {
		for _, offer := range strings.Split(line, ",") {
			coding, param, weighted := strings.Cut(offer, ";")
			ok := true
			if weighted {
				key, value, _ := strings.Cut(param, "=")
				q, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
				ok = strings.EqualFold(strings.TrimSpace(key), "q") && err == nil && q > 0 && q <= 1
			}
			switch strings.ToLower(strings.TrimSpace(coding)) {
			case "gzip":
				return ok
			case "*":
				wildcard = ok
			}
		}
	}
	return wildcard
}
