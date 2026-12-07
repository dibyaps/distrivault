package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dibyaps/distrivault/internal/config"
	"github.com/dibyaps/distrivault/internal/kms"
)

func genMTLSCerts(t *testing.T, dir string) (caPath, srvCert, srvKey, cliCert, cliKey string) {
	t.Helper()
	now := time.Now()
	mk := func(name string, tmpl *x509.Certificate, parent *x509.Certificate, pKey *ecdsa.PrivateKey) (string, string, *x509.Certificate, *ecdsa.PrivateKey) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if parent == nil {
			parent, pKey = tmpl, k
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &k.PublicKey, pKey)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := x509.ParseCertificate(der)
		cp := filepath.Join(dir, name+".crt")
		kp := filepath.Join(dir, name+".key")
		_ = os.WriteFile(cp, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0644)
		kd, _ := x509.MarshalECPrivateKey(k)
		_ = os.WriteFile(kp, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), 0600)
		return cp, kp, c, k
	}

	caPath, _, caCert, caKey := mk("ca", &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}, nil, nil)
	srvCert, srvKey, _, _ = mk("srv", &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, caCert, caKey)
	cliCert, cliKey, _, _ = mk("cli", &x509.Certificate{
		SerialNumber: big.NewInt(3), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, caCert, caKey)
	return
}

func TestKMSServerLoopbackMTLS(t *testing.T) {
	dir := t.TempDir()
	ca, sc, sk, cc, ck := genMTLSCerts(t, dir)

	vault, err := kms.OpenVault(filepath.Join(dir, "kms.vault.enc"), bytes.Repeat([]byte{0x77}, 32))
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}

	srvTLS, err := config.ServerTLSConfig(ca, sc, sk)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(NewKMSHandler(vault))
	ts.TLS = srvTLS
	ts.StartTLS()
	defer ts.Close()

	httpClient, err := config.NewMTLSClient(ca, cc, ck, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	client := kms.NewClient(ts.URL, httpClient)
	ctx := context.Background()

	// 1. Generate DEK under v1
	gen, err := client.GenerateDEK(ctx)
	if err != nil {
		t.Fatalf("GenerateDEK: %v", err)
	}
	if gen.KeyVersion != "v1" {
		t.Fatalf("expected v1, got %q", gen.KeyVersion)
	}

	// 2. Unwrap DEK
	dek, err := client.UnwrapDEK(ctx, gen.KeyVersion, gen.WrappedDEK)
	if err != nil {
		t.Fatalf("UnwrapDEK: %v", err)
	}
	if !bytes.Equal(gen.DEK, dek) {
		t.Fatal("unwrapped DEK mismatch")
	}

	// 3. Rotate KEK v1 -> v2 and Rewrap DEK
	newKEK, err := client.RotateKEK(ctx)
	if err != nil {
		t.Fatalf("RotateKEK: %v", err)
	}
	if newKEK != "v2" {
		t.Fatalf("expected v2, got %q", newKEK)
	}
	rewrapped, err := client.RewrapDEK(ctx, gen.KeyVersion, gen.WrappedDEK)
	if err != nil {
		t.Fatalf("RewrapDEK: %v", err)
	}
	if rewrapped.NewVersion != "v2" {
		t.Fatalf("expected rewrapped v2, got %q", rewrapped.NewVersion)
	}

	gotV2, err := client.UnwrapDEK(ctx, rewrapped.NewVersion, rewrapped.WrappedDEK)
	if err != nil {
		t.Fatalf("UnwrapDEK v2: %v", err)
	}
	if !bytes.Equal(gen.DEK, gotV2) {
		t.Fatal("rewrapped v2 DEK mismatch")
	}
}
