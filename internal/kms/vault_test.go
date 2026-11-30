package kms

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func testSealKey(b byte) []byte {
	return bytes.Repeat([]byte{b}, keySize)
}

func TestVaultSealAndReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kms.vault.enc")
	sealKey := testSealKey(0xAA)

	v1, err := OpenVault(path, sealKey)
	if err != nil {
		t.Fatalf("OpenVault create: %v", err)
	}
	ver, wrapped, dek, err := v1.GenerateAndWrapDEK()
	if err != nil {
		t.Fatalf("GenerateAndWrapDEK: %v", err)
	}
	defer ZeroBytes(dek)

	// Reopen with same key -> must unwrap the DEK.
	v2, err := OpenVault(path, sealKey)
	if err != nil {
		t.Fatalf("OpenVault reopen: %v", err)
	}
	got, err := v2.UnwrapDEK(ver, wrapped)
	if err != nil {
		t.Fatalf("UnwrapDEK after reopen: %v", err)
	}
	if !bytes.Equal(dek, got) {
		t.Fatal("unwrapped DEK mismatch after reopen")
	}

	// Wrong seal key -> must fail closed.
	if _, err := OpenVault(path, testSealKey(0xBB)); err == nil {
		t.Fatal("expected error with wrong seal key, got nil")
	}
}

func TestVaultTamperFailsClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kms.vault.enc")
	sealKey := testSealKey(0x11)

	if _, err := OpenVault(path, sealKey); err != nil {
		t.Fatalf("OpenVault: %v", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	raw[len(raw)-1] ^= 0xff // flip last byte
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	if _, err := OpenVault(path, sealKey); err == nil {
		t.Fatal("expected tampered vault to fail closed, got nil")
	}
}

func TestDEKWrapUnwrapAndAAD(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kms.vault.enc")
	v, err := OpenVault(path, testSealKey(0x22))
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}

	ver, wrapped, dek, err := v.GenerateAndWrapDEK()
	if err != nil {
		t.Fatalf("GenerateAndWrapDEK: %v", err)
	}
	defer ZeroBytes(dek)

	if ver != "v1" {
		t.Fatalf("expected v1, got %q", ver)
	}
	if _, err := v.UnwrapDEK("v999", wrapped); err == nil {
		t.Fatal("expected unknown key version to fail")
	}

	// Tamper wrapped DEK -> GCM auth must fail.
	tampered := append([]byte(nil), wrapped...)
	tampered[len(tampered)-1] ^= 0x01
	if _, err := v.UnwrapDEK(ver, tampered); err == nil {
		t.Fatal("expected tampered wrapped DEK to fail")
	}
}

func TestRotateKEKAndRewrap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kms.vault.enc")
	sealKey := testSealKey(0x33)

	v, err := OpenVault(path, sealKey)
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}

	v1Ver, v1Wrapped, dek, err := v.GenerateAndWrapDEK()
	if err != nil {
		t.Fatalf("GenerateAndWrapDEK: %v", err)
	}
	defer ZeroBytes(dek)

	newVer, err := v.RotateKEK()
	if err != nil {
		t.Fatalf("RotateKEK: %v", err)
	}
	if newVer != "v2" {
		t.Fatalf("expected v2, got %q", newVer)
	}

	rewrappedVer, rewrapped, err := v.RewrapDEK(v1Ver, v1Wrapped)
	if err != nil {
		t.Fatalf("RewrapDEK: %v", err)
	}
	if rewrappedVer != "v2" {
		t.Fatalf("expected rewrapped version v2, got %q", rewrappedVer)
	}

	// Reopen vault from disk to verify v2 KEK persisted.
	vReopened, err := OpenVault(path, sealKey)
	if err != nil {
		t.Fatalf("OpenVault reopen: %v", err)
	}
	got, err := vReopened.UnwrapDEK("v2", rewrapped)
	if err != nil {
		t.Fatalf("UnwrapDEK v2: %v", err)
	}
	if !bytes.Equal(dek, got) {
		t.Fatal("rewrapped DEK does not match original DEK")
	}
}
