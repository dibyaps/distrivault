package server

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/dibyaps/distrivault/internal/storage"
)

//go:embed ui/index.html
var uiHTML []byte

type UIDeps struct {
	KMSURL   string
	CoordURL string
	Nodes    []string
	HTTP     *http.Client
}

type serviceStatus struct {
	Name    string `json:"name"`
	Healthy bool   `json:"healthy"`
	Detail  string `json:"detail"`
}

type auditEntry struct {
	Time      string `json:"time"`
	Action    string `json:"action"`
	Target    string `json:"target"`
	Status    int    `json:"status"`
	LatencyMs int64  `json:"latency_ms"`
}

// NewUIHandler serves the embedded web dashboard and proxies mTLS API calls to the cluster.
func NewUIHandler(d UIDeps) http.Handler {
	mux := http.NewServeMux()
	kmsBase := strings.TrimRight(d.KMSURL, "/")
	coordBase := strings.TrimRight(d.CoordURL, "/")

	var auditMu sync.Mutex
	var auditLog []auditEntry
	recordAudit := func(action, target string, status int, start time.Time) {
		auditMu.Lock()
		defer auditMu.Unlock()
		entry := auditEntry{
			Time:      time.Now().Format("15:04:05"),
			Action:    action,
			Target:    target,
			Status:    status,
			LatencyMs: time.Since(start).Milliseconds(),
		}
		auditLog = append([]auditEntry{entry}, auditLog...)
		if len(auditLog) > 50 {
			auditLog = auditLog[:50]
		}
	}

	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'")
		_, _ = w.Write(uiHTML)
	})

	mux.HandleFunc("GET /api/cluster", func(w http.ResponseWriter, r *http.Request) {
		services := []serviceStatus{
			probeHealth(r.Context(), d.HTTP, "kms", kmsBase),
			probeHealth(r.Context(), d.HTTP, "coordinator", coordBase),
		}
		for i, n := range d.Nodes {
			services = append(services, probeNode(r.Context(), d.HTTP, fmt.Sprintf("node%d", i+1), strings.TrimRight(n, "/")))
		}

		var kmsStatus map[string]any
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if req, err := http.NewRequestWithContext(ctx, http.MethodGet, kmsBase+"/kms/status", nil); err == nil {
			if resp, err := d.HTTP.Do(req); err == nil {
				_ = json.NewDecoder(resp.Body).Decode(&kmsStatus)
				_ = resp.Body.Close()
			}
		}

		writeJSON(w, http.StatusOK, map[string]any{
			"services": services,
			"kms":      kmsStatus,
		})
	})

	mux.HandleFunc("GET /api/audit", func(w http.ResponseWriter, r *http.Request) {
		auditMu.Lock()
		cp := append([]auditEntry(nil), auditLog...)
		auditMu.Unlock()
		writeJSON(w, http.StatusOK, cp)
	})

	mux.HandleFunc("GET /api/audit/download", func(w http.ResponseWriter, r *http.Request) {
		auditMu.Lock()
		cp := append([]auditEntry(nil), auditLog...)
		auditMu.Unlock()
		w.Header().Set("Content-Disposition", `attachment; filename="distrivault-audit.json"`)
		writeJSON(w, http.StatusOK, cp)
	})

	validatePathID := func(w http.ResponseWriter, r *http.Request) (string, bool) {
		id := r.PathValue("id")
		if err := storage.ValidateID(id); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return "", false
		}
		return id, true
	}

	mux.HandleFunc("GET /api/objects", func(w http.ResponseWriter, r *http.Request) {
		prefix := url.QueryEscape(r.URL.Query().Get("prefix"))
		proxyRequest(w, r, d.HTTP, http.MethodGet, coordBase+"/objects?prefix="+prefix, false)
	})

	mux.HandleFunc("PUT /api/objects/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, ok := validatePathID(w, r)
		if !ok {
			return
		}
		start := time.Now()
		code := proxyRequest(w, r, d.HTTP, http.MethodPut, coordBase+"/objects/"+id, false)
		recordAudit("UPLOAD_ENCRYPT", id, code, start)
	})

	mux.HandleFunc("GET /api/objects/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, ok := validatePathID(w, r)
		if !ok {
			return
		}
		start := time.Now()
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, id))
		code := proxyRequest(w, r, d.HTTP, http.MethodGet, coordBase+"/objects/"+id, true)
		recordAudit("DOWNLOAD_DECRYPT", id, code, start)
	})

	mux.HandleFunc("POST /api/objects/{id}/rekey", func(w http.ResponseWriter, r *http.Request) {
		id, ok := validatePathID(w, r)
		if !ok {
			return
		}
		start := time.Now()
		code := proxyRequest(w, r, d.HTTP, http.MethodPost, coordBase+"/objects/"+id+"/rekey", false)
		recordAudit("REKEY_O1", id, code, start)
	})

	mux.HandleFunc("DELETE /api/objects/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, ok := validatePathID(w, r)
		if !ok {
			return
		}
		start := time.Now()
		code := proxyRequest(w, r, d.HTTP, http.MethodDelete, coordBase+"/objects/"+id, false)
		recordAudit("DELETE", id, code, start)
	})

	mux.HandleFunc("POST /api/kms/rotate", func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		code := proxyRequest(w, r, d.HTTP, http.MethodPost, kmsBase+"/kms/rotate-kek", false)
		recordAudit("ROTATE_KEK", "kms.vault.enc", code, start)
	})

	return mux
}

func probeHealth(ctx context.Context, c *http.Client, name, baseURL string) serviceStatus {
	pCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(pCtx, http.MethodGet, baseURL+"/health", nil)
	if err != nil {
		return serviceStatus{Name: name, Detail: "unreachable"}
	}
	resp, err := c.Do(req)
	if err != nil {
		return serviceStatus{Name: name, Detail: "unreachable"}
	}
	_ = resp.Body.Close()
	return serviceStatus{Name: name, Healthy: resp.StatusCode == http.StatusOK, Detail: "mTLS 1.3 active"}
}

func probeNode(ctx context.Context, c *http.Client, name, baseURL string) serviceStatus {
	pCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(pCtx, http.MethodGet, baseURL+"/chunks", nil)
	if err != nil {
		return serviceStatus{Name: name, Detail: "unreachable"}
	}
	resp, err := c.Do(req)
	if err != nil {
		return serviceStatus{Name: name, Detail: "unreachable"}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return serviceStatus{Name: name, Detail: fmt.Sprintf("status %d", resp.StatusCode)}
	}
	var chunks []struct {
		Size int64 `json:"size"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&chunks)
	var total int64
	for _, ch := range chunks {
		total += ch.Size
	}
	return serviceStatus{
		Name:    name,
		Healthy: true,
		Detail:  fmt.Sprintf("%d chunks (%d bytes)", len(chunks), total),
	}
}

func proxyRequest(w http.ResponseWriter, r *http.Request, c *http.Client, method, target string, rawStream bool) int {
	req, err := http.NewRequestWithContext(r.Context(), method, target, r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return http.StatusBadRequest
	}
	resp, err := c.Do(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return http.StatusBadGateway
	}
	defer resp.Body.Close()

	if !rawStream {
		w.Header().Set("Content-Type", "application/json")
	} else if ct := resp.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
	return resp.StatusCode
}
