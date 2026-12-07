package kms

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
)

const (
	keySize  = 32 // AES-256
	vaultAAD = "kms-vault-v1"
)

type vaultPayload struct {
	ActiveKeyID string            `json:"active_key_id"`
	Keys        map[string][]byte `json:"keys"`
}

type Vault struct {
	mu          sync.RWMutex
	path        string
	sealKey     []byte
	activeKeyID string
	keys        map[string][]byte
}

// ZeroBytes wipes sensitive key material from memory
func ZeroBytes(b []byte) {
	clear(b)
}

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return nil, fmt.Errorf("rand read: %w", err)
	}
	return b, nil
}

func sealGCM(key, plaintext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("gcm: %w", err)
	}
	nonce, err := randomBytes(gcm.NonceSize())
	if err != nil {
		return nil, err
	}
	// Prepend nonce to ciphertest+tag: [128 nonce][ciphertext + 16B tag].
	return gcm.Seal(nonce, nonce, plaintext, aad), nil
}

func openGCM(key, data, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("gcm: %w", err)
	}
	if len(data) < gcm.NonceSize() {
		return nil, errors.New("sealed data too short")
	}
	nonce, ciphertext := data[:gcm.NonceSize()], data[gcm.NonceSize():]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("gcm open: %w", err)

	}
	return plaintext, nil
}

func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".vault-*.tmp")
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

// OpenVault loads an existing selaed vault or initializes a new one with v1 KEK.
// Fails closed if sealKey is wrong or the vault file is tampered.

func OpenVault(path string, sealKey []byte) (*Vault, error) {
	if len(sealKey) != keySize {
		return nil, fmt.Errorf("seal key must be %d bytes, got %d", keySize, len(sealKey))
	}

	v := &Vault{
		path:    path,
		sealKey: append([]byte(nil), sealKey...), //defensive copy
		keys:    make(map[string][]byte),
	}

	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		kek, err := randomBytes(keySize)
		if err != nil {
			return nil, err
		}
		v.activeKeyID = "v1"
		v.keys["v1"] = kek
		if err := v.saveLocked(); err != nil {
			return nil, err
		}
		return v, nil
	}

	if err != nil {
		return nil, fmt.Errorf("read vault: %w", err)
	}

	plain, err := openGCM(v.sealKey, raw, []byte(vaultAAD))
	if err != nil {
		return nil, fmt.Errorf("unusal vault: %w", err)
	}
	defer ZeroBytes(plain)

	var payload vaultPayload
	if err := json.Unmarshal(plain, &payload); err != nil {
		return nil, fmt.Errorf("decode vault: %w", err)
	}
	if payload.ActiveKeyID == "" || len(payload.Keys[payload.ActiveKeyID]) != keySize {
		return nil, errors.New("corrupted vault: missing or invalid active key")
	}

	v.activeKeyID = payload.ActiveKeyID
	v.keys = payload.Keys
	return v, nil
}

func (v *Vault) saveLocked() error {
	plain, err := json.Marshal(vaultPayload{
		ActiveKeyID: v.activeKeyID,
		Keys:        v.keys,
	})
	if err != nil {
		return fmt.Errorf("emcode vault: %w", err)
	}
	defer ZeroBytes(plain)

	sealed, err := sealGCM(v.sealKey, plain, []byte(vaultAAD))
	if err != nil {
		return fmt.Errorf("seal vault: %w", err)
	}
	return writeFileAtomic(v.path, sealed)
}

// RotateKEK creates a new active KEK version (v1 -> v2 -> ...) and presists it
func (v *Vault) RotateKEK() (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	newKEK, err := randomBytes(keySize)
	if err != nil {
		return "", err
	}
	prevID := v.activeKeyID
	newID := fmt.Sprintf("v%d", len(v.keys)+1)

	v.keys[newID] = newKEK
	v.activeKeyID = newID
	if err := v.saveLocked(); err != nil {
		// Roll back in-memory state if disk write fails.
		delete(v.keys, newID)
		v.activeKeyID = prevID
		ZeroBytes(newKEK)
		return "", err
	}
	return newID, nil
}

// GenerateAndWrapDEK creates a fresh 32-bytes DEK and wraps it with the active KEK.
func (v *Vault) GenerateAndWrapDEK() (keyVersion string, wrappedDEK, dek []byte, err error) {
	v.mu.RLock()
	defer v.mu.RUnlock()

	dek, err = randomBytes(keySize)
	if err != nil {
		return "", nil, nil, err
	}
	keyVersion = v.activeKeyID
	wrappedDEK, err = sealGCM(v.keys[keyVersion], dek, []byte("dek:"+keyVersion))
	if err != nil {
		ZeroBytes(dek)
		return "", nil, nil, err
	}
	return keyVersion, wrappedDEK, dek, nil
}

// UnwrapDEK decrypts a wrapped DEK using the specified KEK version.
func (v *Vault) UnwrapDEK(keyVersion string, wrappedDEK []byte) ([]byte, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()

	kek, ok := v.keys[keyVersion]
	if !ok {
		return nil, fmt.Errorf("unknown key version %q", keyVersion)
	}
	return openGCM(kek, wrappedDEK, []byte("dek:"+keyVersion))
}

// RewrapDEK re-encrypts an existing DEK under the current active KEK (O(1) rekey).
func (v *Vault) RewrapDEK(oldVersion string, oldWrapped []byte) (newVersion string, newWrapped []byte, err error) {
	v.mu.RLock()
	defer v.mu.RUnlock()

	oldKEK, ok := v.keys[oldVersion]
	if !ok {
		return "", nil, fmt.Errorf("unknown key version %q", oldVersion)
	}
	dek, err := openGCM(oldKEK, oldWrapped, []byte("dek:"+oldVersion))
	if err != nil {
		return "", nil, err
	}
	defer ZeroBytes(dek)

	newVersion = v.activeKeyID
	newWrapped, err = sealGCM(v.keys[newVersion], dek, []byte("dek:"+newVersion))
	if err != nil {
		return "", nil, err
	}
	return newVersion, newWrapped, nil
}

// Status returns the active KEK version and all known KEK version IDs (no key material).
func (v *Vault) Status() (activeKeyID string, versions []string) {
	v.mu.RLock()
	defer v.mu.RUnlock()

	versions = make([]string, 0, len(v.keys))
	for k := range v.keys {
		versions = append(versions, k)
	}
	sort.Strings(versions)
	return v.activeKeyID, versions
}
