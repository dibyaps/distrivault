package server

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"

	"github.com/dibyaps/distrivault/internal/cluster"
	"github.com/dibyaps/distrivault/internal/crypto"
	"github.com/dibyaps/distrivault/internal/kms"
	"github.com/dibyaps/distrivault/internal/pool"
	"github.com/dibyaps/distrivault/internal/storage"
)

type CoordinatorDeps struct {
	Meta  *storage.BoltMetadataStore
	KMS   *kms.Client
	Nodes *cluster.Client
	Pool  *pool.ChunkPool
}

func newUploadID() (string, error) {
	b := make([]byte, 8)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", fmt.Errorf("upload id: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// NewCoordinatorHandler wires the client-facing streaming object API.
func NewCoordinatorHandler(d CoordinatorDeps) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	mux.HandleFunc("PUT /objects/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if err := storage.ValidateID(id); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		uploadID, err := newUploadID()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		dekRes, err := d.KMS.GenerateDEK(r.Context())
		if err != nil {
			http.Error(w, "kms generate dek: "+err.Error(), http.StatusBadGateway)
			return
		}
		defer kms.ZeroBytes(dekRes.DEK)

		bp := d.Pool.Get()
		defer d.Pool.Put(bp)

		var hashes []string
		var totalBytes int64
		chunkIdx := 0

		for {
			n, readErr := io.ReadFull(r.Body, *bp)
			if n > 0 {
				blob, err := crypto.EncryptChunk(dekRes.DEK, (*bp)[:n], id, uploadID, chunkIdx)
				if err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
					return
				}
				chunkName := fmt.Sprintf("%s_%s_%d.blk", id, uploadID, chunkIdx)
				if err := d.Nodes.PutChunkQuorum(r.Context(), chunkName, blob); err != nil {
					http.Error(w, err.Error(), http.StatusBadGateway)
					return
				}
				sum := sha256.Sum256(blob)
				hashes = append(hashes, hex.EncodeToString(sum[:]))
				totalBytes += int64(n)
				chunkIdx++
			}
			if errors.Is(readErr, io.EOF) || errors.Is(readErr, io.ErrUnexpectedEOF) {
				break
			}
			if readErr != nil {
				http.Error(w, "read body: "+readErr.Error(), http.StatusBadRequest)
				return
			}
		}

		prev, prevErr := d.Meta.GetManifest(id)

		manifest := storage.Manifest{
			ObjectID:    id,
			UploadID:    uploadID,
			KeyVersion:  dekRes.KeyVersion,
			WrappedDEK:  dekRes.WrappedDEK,
			ChunkSize:   pool.ChunkSize,
			TotalChunks: chunkIdx,
			TotalBytes:  totalBytes,
			ChunkHashes: hashes,
		}
		if err := d.Meta.PutManifest(manifest); err != nil {
			http.Error(w, "commit manifest: "+err.Error(), http.StatusInternalServerError)
			return
		}
		// Clean up superseded chunks after new manifest commits atomically.
		if prevErr == nil && prev.UploadID != uploadID {
			for i := range prev.TotalChunks {
				d.Nodes.DeleteChunk(r.Context(), fmt.Sprintf("%s_%s_%d.blk", id, prev.UploadID, i))
			}
		}
		writeJSON(w, http.StatusOK, manifest)
	})

	mux.HandleFunc("GET /objects/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		m, err := d.Meta.GetManifest(id)
		if err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, storage.ErrInvalidID) {
				status = http.StatusBadRequest
			} else if errors.Is(err, storage.ErrNotFound) {
				status = http.StatusNotFound
			}
			http.Error(w, err.Error(), status)
			return
		}

		dek, err := d.KMS.UnwrapDEK(r.Context(), m.KeyVersion, m.WrappedDEK)
		if err != nil {
			http.Error(w, "kms unwrap dek: "+err.Error(), http.StatusBadGateway)
			return
		}
		defer kms.ZeroBytes(dek)

		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.FormatInt(m.TotalBytes, 10))

		for i := range m.TotalChunks {
			chunkName := fmt.Sprintf("%s_%s_%d.blk", id, m.UploadID, i)
			pt, err := d.Nodes.GetChunkQuorum(r.Context(), dek, id, m.UploadID, i, chunkName)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			if _, err := w.Write(pt); err != nil {
				return
			}
		}
	})

	mux.HandleFunc("GET /objects", func(w http.ResponseWriter, r *http.Request) {
		prefix := r.URL.Query().Get("prefix")
		list, err := d.Meta.ListByPrefix(prefix)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, list)
	})

	mux.HandleFunc("POST /objects/{id}/rekey", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		m, err := d.Meta.GetManifest(id)
		if err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, storage.ErrInvalidID) {
				status = http.StatusBadRequest
			} else if errors.Is(err, storage.ErrNotFound) {
				status = http.StatusNotFound
			}
			http.Error(w, err.Error(), status)
			return
		}
		rewrapped, err := d.KMS.RewrapDEK(r.Context(), m.KeyVersion, m.WrappedDEK)
		if err != nil {
			http.Error(w, "kms rewrap: "+err.Error(), http.StatusBadGateway)
			return
		}
		m.KeyVersion = rewrapped.NewVersion
		m.WrappedDEK = rewrapped.WrappedDEK
		if err := d.Meta.PutManifest(m); err != nil {
			http.Error(w, "update manifest: "+err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{
			"object_id":   m.ObjectID,
			"key_version": m.KeyVersion,
		})
	})

	mux.HandleFunc("DELETE /objects/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		m, err := d.Meta.GetManifest(id)
		if err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, storage.ErrInvalidID) {
				status = http.StatusBadRequest
			} else if errors.Is(err, storage.ErrNotFound) {
				status = http.StatusNotFound
			}
			http.Error(w, err.Error(), status)
			return
		}
		for i := range m.TotalChunks {
			d.Nodes.DeleteChunk(r.Context(), fmt.Sprintf("%s_%s_%d.blk", id, m.UploadID, i))
		}
		if err := d.Meta.DeleteManifest(id); err != nil {
			http.Error(w, "delete manifest: "+err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"deleted": id})
	})

	return mux
}
