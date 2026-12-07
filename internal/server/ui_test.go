package server_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dibyaps/distrivault/internal/server"
)

func TestUIObjectIDValidationAndAuditExclusion(t *testing.T) {
	coordCalled := false
	coord := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		coordCalled = true
		if r.URL.Path == "/objects" {
			// Verify prefix query param was properly escaped/decoded as a single value.
			if got := r.URL.Query().Get("prefix"); got != "a&extra=1" {
				t.Errorf("unexpected prefix: got %q, want %q", got, "a&extra=1")
			}
			if r.URL.Query().Has("extra") {
				t.Errorf("query parameter injection occurred: %v", r.URL.RawQuery)
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("[]"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer coord.Close()

	h := server.NewUIHandler(server.UIDeps{
		KMSURL:   coord.URL,
		CoordURL: coord.URL,
		HTTP:     coord.Client(),
	})

	badPaths := []struct {
		method string
		path   string
	}{
		{http.MethodPut, "/api/objects/%3Cimg%20src=x%20onerror=alert(1)%3E"},
		{http.MethodGet, "/api/objects/bad%22%3Bfilename=evil"},
		{http.MethodPost, "/api/objects/..%2Fsecret/rekey"},
		{http.MethodDelete, "/api/objects/foo%3Fbar%3D1"},
	}

	for _, tc := range badPaths {
		coordCalled = false
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader("data"))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s %s: status = %d, want %d", tc.method, tc.path, rec.Code, http.StatusBadRequest)
		}
		if coordCalled {
			t.Errorf("%s %s: invalid ID was proxied to coordinator", tc.method, tc.path)
		}
		if cd := rec.Header().Get("Content-Disposition"); cd != "" {
			t.Errorf("%s %s: Content-Disposition should not be set on invalid ID, got %q", tc.method, tc.path, cd)
		}
	}

	// Verify none of the rejected IDs were recorded in /api/audit.
	auditReq := httptest.NewRequest(http.MethodGet, "/api/audit", nil)
	auditRec := httptest.NewRecorder()
	h.ServeHTTP(auditRec, auditReq)
	if auditRec.Code != http.StatusOK {
		t.Fatalf("GET /api/audit: status = %d", auditRec.Code)
	}
	var entries []map[string]any
	if err := json.Unmarshal(auditRec.Body.Bytes(), &entries); err != nil {
		t.Fatalf("decode audit: %v", err)
	}
	if len(entries) != 0 {
		t.Errorf("expected 0 audit entries for rejected IDs, got %d: %v", len(entries), entries)
	}

	// Verify prefix query escaping on GET /api/objects.
	listReq := httptest.NewRequest(http.MethodGet, "/api/objects?prefix=a%26extra%3D1", nil)
	listRec := httptest.NewRecorder()
	h.ServeHTTP(listRec, listReq)
	if listRec.Code != http.StatusOK {
		t.Errorf("GET /api/objects: status = %d", listRec.Code)
	}

	// Verify valid ID succeeds and sets Content-Disposition.
	getReq := httptest.NewRequest(http.MethodGet, "/api/objects/valid-file_1.txt", nil)
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Errorf("GET /api/objects/valid-file_1.txt: status = %d", getRec.Code)
	}
	if got, want := getRec.Header().Get("Content-Disposition"), `attachment; filename="valid-file_1.txt"`; got != want {
		t.Errorf("Content-Disposition = %q, want %q", got, want)
	}
}
