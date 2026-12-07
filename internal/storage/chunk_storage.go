package storage

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
)

var (
	ErrNotFound  = errors.New("not found")
	ErrInvalidID = errors.New("invalid id")
	validIDRe    = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,128}$`)
	validChunkRe = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,180}$`)
)

// ValidateID allows only safe 1..128 char IDs and rejects "." / ".." traversal.
func ValidateID(id string) error {
	if id == "." || id == ".." || !validIDRe.MatchString(id) {
		return fmt.Errorf("%w: %q", ErrInvalidID, id)
	}
	return nil
}

// ValidateChunkName allows safe 1..180 char chunk filenames (<objectID>_<uploadID>_<idx>.blk).
func ValidateChunkName(name string) error {
	if name == "." || name == ".." || !validChunkRe.MatchString(name) {
		return fmt.Errorf("%w: %q", ErrInvalidID, name)
	}
	return nil
}

// WriteFileAtomic writes data via temp -> Sync -> Close -> Rename.
func WriteFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}

	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("write temp: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync temp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("close temp: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("rename temp: %w", err)
	}
	return nil
}

// ChunkStore persists opaque .blk chunk files on a storage node's disk.
type ChunkStore struct {
	dir string
}

func NewChunkStore(dir string) (*ChunkStore, error) {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, fmt.Errorf("mkdir %s: %w", dir, err)
	}
	return &ChunkStore{dir: dir}, nil
}

func (s *ChunkStore) Put(chunkName string, data []byte) error {
	if err := ValidateChunkName(chunkName); err != nil {
		return err
	}
	return WriteFileAtomic(filepath.Join(s.dir, chunkName), data)
}

func (s *ChunkStore) Get(chunkName string) ([]byte, error) {
	if err := ValidateChunkName(chunkName); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(filepath.Join(s.dir, chunkName))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	return data, err
}

// Delete removes a chunk file if it exists (idempotent).
func (s *ChunkStore) Delete(chunkName string) error {
	if err := ValidateChunkName(chunkName); err != nil {
		return err
	}
	err := os.Remove(filepath.Join(s.dir, chunkName))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// ChunkInfo summarizes a stored .blk file on a storage node.
type ChunkInfo struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
}

// List returns metadata for all chunk files currently stored on disk.
func (s *ChunkStore) List() ([]ChunkInfo, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, fmt.Errorf("read chunk dir: %w", err)
	}
	var out []ChunkInfo
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, ChunkInfo{Name: e.Name(), Size: info.Size()})
	}
	return out, nil
}
