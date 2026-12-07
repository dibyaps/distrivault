package server

import (
	"errors"
	"io"
	"net/http"

	"github.com/dibyaps/distrivault/internal/storage"
)

const maxChunkPayload = 5 * 1024 * 1024 // 4 MB + 60B overhead + headroom

// NewNodeHandler exposes atomic .blk chunk Put/Get over mTLS.
func NewNodeHandler(store *storage.ChunkStore) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	mux.HandleFunc("PUT /chunks/{name}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		r.Body = http.MaxBytesReader(w, r.Body, maxChunkPayload)
		data, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read body: "+err.Error(), http.StatusBadRequest)
			return
		}
		if err := store.Put(name, data); err != nil {
			if errors.Is(err, storage.ErrInvalidID) {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("GET /chunks/{name}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		data, err := store.Get(name)
		if err != nil {
			switch {
			case errors.Is(err, storage.ErrInvalidID):
				http.Error(w, err.Error(), http.StatusBadRequest)
			case errors.Is(err, storage.ErrNotFound):
				http.Error(w, err.Error(), http.StatusNotFound)
			default:
				http.Error(w, err.Error(), http.StatusInternalServerError)
			}
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(data)
	})

	mux.HandleFunc("GET /chunks", func(w http.ResponseWriter, r *http.Request) {
		chunks, err := store.List()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, chunks)
	})

	mux.HandleFunc("DELETE /chunks/{name}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		if err := store.Delete(name); err != nil {
			if errors.Is(err, storage.ErrInvalidID) {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	})

	return mux
}
