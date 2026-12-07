package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
)

const (
	KeySize   = 32 // AES-256
	NonceSize = 12 // GCM standard nonce
	TagSize   = 16 // GCM auth tag
	SHASize   = 32 // SHA-256 trailer
)

func validateParams(dek []byte, objectID, uploadID string, chunkIdx int) error {
	if len(dek) != KeySize {
		return fmt.Errorf("dek must be %d bytes, got %d", KeySize, len(dek))
	}
	if objectID == "" || uploadID == "" {
		return errors.New("objectID and uploadID must be non-empty")
	}
	if chunkIdx < 0 {
		return fmt.Errorf("chunkIdx must be >= 0, got %d", chunkIdx)
	}
	return nil
}

func newGCM(dek []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, fmt.Errorf("aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("gcm: %w", err)
	}
	return gcm, nil
}

func chunkAAD(objectID, uploadID string, chunkIdx int) []byte {
	return fmt.Appendf(nil, "chunk:%s:%s:%d", objectID, uploadID, chunkIdx)
}

// EncryptChunk encrypts plaintext with AES-256-GCM + AAD and appends a 32B SHA-256 trailer.
// Output layout: [12B nonce][ciphertext + 16B GCM tag][32B SHA-256(nonce||ciphertext||tag)].
func EncryptChunk(dek, plaintext []byte, objectID, uploadID string, chunkIdx int) ([]byte, error) {
	if err := validateParams(dek, objectID, uploadID, chunkIdx); err != nil {
		return nil, err
	}
	gcm, err := newGCM(dek)
	if err != nil {
		return nil, err
	}

	out := make([]byte, NonceSize+len(plaintext)+TagSize+SHASize)
	nonce := out[:NonceSize]
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("rand nonce: %w", err)
	}

	// Seal appends ciphertext+tag right after nonce inside out's preallocated backing array.
	sealed := gcm.Seal(nonce, nonce, plaintext, chunkAAD(objectID, uploadID, chunkIdx))
	sum := sha256.Sum256(sealed)
	copy(out[len(sealed):], sum[:])
	return out, nil
}

// DecryptChunk verifies the 32B SHA-256 trailer, then authenticates and decrypts the chunk.
func DecryptChunk(dek, blob []byte, objectID, uploadID string, chunkIdx int) ([]byte, error) {
	if err := validateParams(dek, objectID, uploadID, chunkIdx); err != nil {
		return nil, err
	}
	minLen := NonceSize + TagSize + SHASize
	if len(blob) < minLen {
		return nil, fmt.Errorf("chunk blob too short: %d < %d", len(blob), minLen)
	}

	payloadEnd := len(blob) - SHASize
	payload, gotSHA := blob[:payloadEnd], blob[payloadEnd:]
	wantSHA := sha256.Sum256(payload)
	if subtle.ConstantTimeCompare(gotSHA, wantSHA[:]) != 1 {
		return nil, errors.New("chunk sha256 mismatch (bitrot detected)")
	}

	gcm, err := newGCM(dek)
	if err != nil {
		return nil, err
	}
	nonce, ct := payload[:NonceSize], payload[NonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ct, chunkAAD(objectID, uploadID, chunkIdx))
	if err != nil {
		return nil, fmt.Errorf("chunk gcm open: %w", err)
	}
	return plaintext, nil
}
