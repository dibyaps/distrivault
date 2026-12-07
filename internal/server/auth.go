package server

import (
	"net/http"
	"slices"
)

// RequireClientCN enforces mTLS CommonName authorization on every request except /health.
// The allowedFn callback returns the permitted client CNs for the incoming request.
func RequireClientCN(next http.Handler, allowedFn func(*http.Request) []string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			next.ServeHTTP(w, r)
			return
		}
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "client certificate required", http.StatusForbidden)
			return
		}
		cn := r.TLS.PeerCertificates[0].Subject.CommonName
		if !slices.Contains(allowedFn(r), cn) {
			http.Error(w, "forbidden for client identity", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}
