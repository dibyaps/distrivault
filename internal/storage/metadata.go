package storage

import (
	"bytes"
	"encoding/json"
	"fmt"
	"time"

	bolt "go.etcd.io/bbolt"
)

var objectsBucket = []byte("objects")

// Manifest is the per-object metadata stored atomically in bbolt.
type Manifest struct {
	ObjectID    string   `json:"object_id"`
	UploadID    string   `json:"upload_id"`
	KeyVersion  string   `json:"key_version"`
	WrappedDEK  []byte   `json:"wrapped_dek"`
	ChunkSize   int      `json:"chunk_size"`
	TotalChunks int      `json:"total_chunks"`
	TotalBytes  int64    `json:"total_bytes"`
	ChunkHashes []string `json:"chunk_hashes"`
}

// BoltMetadataStore stores object manifests in an embedded bbolt B+Tree.
type BoltMetadataStore struct {
	db *bolt.DB
}

func OpenMetadataStore(dbPath string) (*BoltMetadataStore, error) {
	db, err := bolt.Open(dbPath, 0600, &bolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("open bbolt: %w", err)
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists(objectsBucket)
		return err
	}); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init bucket: %w", err)
	}
	return &BoltMetadataStore{db: db}, nil
}

func (s *BoltMetadataStore) Close() error {
	return s.db.Close()
}

func (s *BoltMetadataStore) PutManifest(m Manifest) error {
	if err := ValidateID(m.ObjectID); err != nil {
		return err
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return fmt.Errorf("marshal manifest: %w", err)
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(objectsBucket).Put([]byte(m.ObjectID), raw)
	})
}

func (s *BoltMetadataStore) GetManifest(objectID string) (Manifest, error) {
	if err := ValidateID(objectID); err != nil {
		return Manifest{}, err
	}
	var m Manifest
	err := s.db.View(func(tx *bolt.Tx) error {
		raw := tx.Bucket(objectsBucket).Get([]byte(objectID))
		if raw == nil {
			return ErrNotFound
		}
		return json.Unmarshal(raw, &m)
	})
	return m, err
}

func (s *BoltMetadataStore) DeleteManifest(objectID string) error {
	if err := ValidateID(objectID); err != nil {
		return err
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(objectsBucket).Delete([]byte(objectID))
	})
}

// ListByPrefix returns all manifests whose ObjectID starts with prefix (B+Tree range scan).
func (s *BoltMetadataStore) ListByPrefix(prefix string) ([]Manifest, error) {
	var out []Manifest
	pfx := []byte(prefix)
	err := s.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket(objectsBucket).Cursor()
		for k, v := c.Seek(pfx); k != nil && bytes.HasPrefix(k, pfx); k, v = c.Next() {
			var m Manifest
			if err := json.Unmarshal(v, &m); err != nil {
				return err
			}
			out = append(out, m)
		}
		return nil
	})
	return out, err
}
