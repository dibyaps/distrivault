package server

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRequireClientCN(t *testing.T) {
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	h := RequireClientCN(okHandler, func(r *http.Request) []string {
		if r.URL.Path == "/kms/rotate-kek" {
			return []string{"distrivault-service", "distrivault-client"}
		}
		return []string{"distrivault-service"}
	})

	makeReq := func(path, cn string) *http.Request {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		if cn != "" {
			req.TLS = &tls.ConnectionState{
				PeerCertificates: []*x509.Certificate{
					{Subject: pkix.Name{CommonName: cn}},
				},
			}
		}
		return req
	}

	tests := []struct {
		name string
		path string
		cn   string
		want int
	}{
		{"health skips CN check", "/health", "", http.StatusOK},
		{"missing TLS rejected", "/kms/unwrap-dek", "", http.StatusForbidden},
		{"client cert blocked from unwrap-dek", "/kms/unwrap-dek", "distrivault-client", http.StatusForbidden},
		{"service cert allowed on unwrap-dek", "/kms/unwrap-dek", "distrivault-service", http.StatusOK},
		{"client cert allowed on rotate-kek", "/kms/rotate-kek", "distrivault-client", http.StatusOK},
		{"unknown cert rejected", "/kms/rotate-kek", "rogue-client", http.StatusForbidden},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, makeReq(tc.path, tc.cn))
			if rec.Code != tc.want {
				t.Errorf("got %d, want %d", rec.Code, tc.want)
			}
		})
	}
}
