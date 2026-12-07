package crypto

import (
	"bytes"
	"testing"
)

func testDEK() []byte {
	return bytes.Repeat([]byte{0x42}, KeySize)
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	dek := testDEK()
	cases := [][]byte{
		[]byte{},                           // empty chunk
		[]byte("hello distrivault"),        // small chunk
		bytes.Repeat([]byte("A"), 64*1024), // full 64 KB chunk
	}

	for i, pt := range cases {
		blob, err := EncryptChunk(dek, pt, "obj-1", "up-aaa", i)
		if err != nil {
			t.Fatalf("case %d EncryptChunk: %v", i, err)
		}
		got, err := DecryptChunk(dek, blob, "obj-1", "up-aaa", i)
		if err != nil {
			t.Fatalf("case %d DecryptChunk: %v", i, err)
		}
		if !bytes.Equal(pt, got) {
			t.Fatalf("case %d plaintext mismatch", i)
		}
	}
}

func TestDecryptRejectsBitrotAndTamper(t *testing.T) {
	dek := testDEK()
	blob, err := EncryptChunk(dek, []byte("sensitive payload"), "obj-1", "up-aaa", 0)
	if err != nil {
		t.Fatalf("EncryptChunk: %v", err)
	}

	// Flip 1 byte in ciphertext -> SHA-256 trailer catches bitrot.
	badCT := append([]byte(nil), blob...)
	badCT[NonceSize+1] ^= 0xff
	if _, err := DecryptChunk(dek, badCT, "obj-1", "up-aaa", 0); err == nil {
		t.Fatal("expected tampered ciphertext to fail")
	}

	// Flip 1 byte in SHA-256 trailer -> must fail.
	badSHA := append([]byte(nil), blob...)
	badSHA[len(badSHA)-1] ^= 0x01
	if _, err := DecryptChunk(dek, badSHA, "obj-1", "up-aaa", 0); err == nil {
		t.Fatal("expected tampered SHA trailer to fail")
	}
}

func TestDecryptRejectsCrossUploadAndReplay(t *testing.T) {
	dek := testDEK()
	blob, err := EncryptChunk(dek, []byte("chunk zero"), "obj-1", "up-aaa", 0)
	if err != nil {
		t.Fatalf("EncryptChunk: %v", err)
	}

	// Wrong objectID
	if _, err := DecryptChunk(dek, blob, "obj-2", "up-aaa", 0); err == nil {
		t.Fatal("expected wrong objectID to fail AAD check")
	}
	// Stale uploadID replay
	if _, err := DecryptChunk(dek, blob, "obj-1", "up-bbb", 0); err == nil {
		t.Fatal("expected stale uploadID to fail AAD check")
	}
	// Swapped chunk index
	if _, err := DecryptChunk(dek, blob, "obj-1", "up-aaa", 1); err == nil {
		t.Fatal("expected wrong chunkIdx to fail AAD check")
	}
}
