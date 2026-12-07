package server

import (
	"encoding/json"
	"net/http"

	"github.com/dibyaps/distrivault/internal/kms"
)

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20) // 1 MB cap
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		http.Error(w, "invalid json: "+err.Error(), http.StatusBadRequest)
		return false
	}
	return true
}

// NewKMSHandler wires all KMS endpoints onto a Go 1.22 ServeMux.
func NewKMSHandler(v *kms.Vault) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	mux.HandleFunc("GET /kms/status", func(w http.ResponseWriter, r *http.Request) {
		active, versions := v.Status()
		writeJSON(w, http.StatusOK, map[string]any{
			"active_key_id": active,
			"versions":      versions,
			"total_keys":    len(versions),
		})
	})

	mux.HandleFunc("POST /kms/generate-dek", func(w http.ResponseWriter, r *http.Request) {
		ver, wrapped, dek, err := v.GenerateAndWrapDEK()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		defer kms.ZeroBytes(dek)
		writeJSON(w, http.StatusOK, kms.GenerateDEKResponse{
			KeyVersion: ver,
			WrappedDEK: wrapped,
			DEK:        dek,
		})
	})

	mux.HandleFunc("POST /kms/unwrap-dek", func(w http.ResponseWriter, r *http.Request) {
		var req kms.UnwrapDEKRequest
		if !decodeJSON(w, r, &req) {
			return
		}
		dek, err := v.UnwrapDEK(req.KeyVersion, req.WrappedDEK)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		defer kms.ZeroBytes(dek)
		writeJSON(w, http.StatusOK, kms.UnwrapDEKResponse{DEK: dek})
	})

	mux.HandleFunc("POST /kms/rewrap-dek", func(w http.ResponseWriter, r *http.Request) {
		var req kms.RewrapDEKRequest
		if !decodeJSON(w, r, &req) {
			return
		}
		newVer, newWrapped, err := v.RewrapDEK(req.OldVersion, req.WrappedDEK)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusOK, kms.RewrapDEKResponse{
			NewVersion: newVer,
			WrappedDEK: newWrapped,
		})
	})

	mux.HandleFunc("POST /kms/rotate-kek", func(w http.ResponseWriter, r *http.Request) {
		ver, err := v.RotateKEK()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, kms.RotateKEKResponse{ActiveKeyID: ver})
	})

	return mux
}
