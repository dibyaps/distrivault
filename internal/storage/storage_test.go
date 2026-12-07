package storage

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateID(t *testing.T) {
	valid := []string{"a", "photo.jpg", "logs-2026_11.txt", strings.Repeat("x", 128)}
	for _, id := range valid {
		if err := ValidateID(id); err != nil {
			t.Fatalf("expected %q to be valid, got %v", id, err)
		}
	}

	invalid := []string{"", ".", "..", "../etc/passwd", "a/b", "bad id", strings.Repeat("x", 129)}
	for _, id := range invalid {
		if err := ValidateID(id); !errors.Is(err, ErrInvalidID) {
			t.Fatalf("expected ErrInvalidID for %q, got %v", id, err)
		}
	}
}

func TestChunkStorePutGet(t *testing.T) {
	cs, err := NewChunkStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewChunkStore: %v", err)
	}

	payload := []byte("encrypted-chunk-bytes")
	if err := cs.Put("obj1_up1_0.blk", payload); err != nil {
		t.Fatalf("Put: %v", err)
	}
	got, err := cs.Get("obj1_up1_0.blk")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !bytes.Equal(payload, got) {
		t.Fatal("chunk payload mismatch")
	}

	if _, err := cs.Get("missing.blk"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if err := cs.Put("../escape.blk", payload); !errors.Is(err, ErrInvalidID) {
		t.Fatalf("expected ErrInvalidID on traversal, got %v", err)
	}
}

func TestBoltMetadataStoreCRUDAndPrefix(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "metadata.db")
	ms, err := OpenMetadataStore(dbPath)
	if err != nil {
		t.Fatalf("OpenMetadataStore: %v", err)
	}
	defer ms.Close()

	items := []Manifest{
		{ObjectID: "logs-01.txt", UploadID: "u1", KeyVersion: "v1", WrappedDEK: []byte("w1"), TotalChunks: 1, TotalBytes: 100},
		{ObjectID: "logs-02.txt", UploadID: "u2", KeyVersion: "v1", WrappedDEK: []byte("w2"), TotalChunks: 2, TotalBytes: 200},
		{ObjectID: "pic-01.png", UploadID: "u3", KeyVersion: "v1", WrappedDEK: []byte("w3"), TotalChunks: 1, TotalBytes: 50},
	}
	for _, m := range items {
		if err := ms.PutManifest(m); err != nil {
			t.Fatalf("PutManifest(%s): %v", m.ObjectID, err)
		}
	}

	got, err := ms.GetManifest("logs-01.txt")
	if err != nil {
		t.Fatalf("GetManifest: %v", err)
	}
	if got.UploadID != "u1" || got.TotalBytes != 100 {
		t.Fatalf("unexpected manifest: %+v", got)
	}

	list, err := ms.ListByPrefix("logs-")
	if err != nil {
		t.Fatalf("ListByPrefix: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("expected 2 logs-* manifests, got %d", len(list))
	}
}
