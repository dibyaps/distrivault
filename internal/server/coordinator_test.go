package server

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/dibyaps/distrivault/internal/cluster"
	"github.com/dibyaps/distrivault/internal/config"
	"github.com/dibyaps/distrivault/internal/kms"
	"github.com/dibyaps/distrivault/internal/pool"
	"github.com/dibyaps/distrivault/internal/storage"
)

func startMTLSServer(t *testing.T, ca, cert, key string, h http.Handler) *httptest.Server {
	t.Helper()
	tlsCfg, err := config.ServerTLSConfig(ca, cert, key)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(h)
	ts.TLS = tlsCfg
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return ts
}

func TestCoordinatorFullFlowAndRekey(t *testing.T) {
	dir := t.TempDir()
	ca, sc, sk, cc, ck := genMTLSCerts(t, dir)

	// 1. Start KMS
	vault, err := kms.OpenVault(filepath.Join(dir, "kms.vault.enc"), bytes.Repeat([]byte{0x99}, 32))
	if err != nil {
		t.Fatal(err)
	}
	kmsSrv := startMTLSServer(t, ca, sc, sk, NewKMSHandler(vault))

	// 2. Start 3 Storage Nodes
	var nodeURLs []string
	var nodeSrvs []*httptest.Server
	for i := range 3 {
		cs, err := storage.NewChunkStore(filepath.Join(dir, "node", string(rune('1'+i))))
		if err != nil {
			t.Fatal(err)
		}
		ns := startMTLSServer(t, ca, sc, sk, NewNodeHandler(cs))
		nodeURLs = append(nodeURLs, ns.URL)
		nodeSrvs = append(nodeSrvs, ns)
	}

	// 3. Start Coordinator
	meta, err := storage.OpenMetadataStore(filepath.Join(dir, "metadata.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = meta.Close() })

	mtlsHTTP, err := config.NewMTLSClient(ca, cc, ck, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	kmsClient := kms.NewClient(kmsSrv.URL, mtlsHTTP)
	clusterClient := cluster.NewClient(nodeURLs, mtlsHTTP, 2)

	coordSrv := startMTLSServer(t, ca, sc, sk, NewCoordinatorHandler(CoordinatorDeps{
		Meta:  meta,
		KMS:   kmsClient,
		Nodes: clusterClient,
		Pool:  pool.NewChunkPool(),
	}))

	// Helper to send client mTLS requests
	doReq := func(method, url string, body []byte) *http.Response {
		req, err := http.NewRequest(method, url, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := mtlsHTTP.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, url, err)
		}
		return resp
	}

	// 4. Upload 200 KB object (4 chunks) -> overwrite with new 200 KB data
	v1Data := make([]byte, 200*1024)
	_, _ = rand.Read(v1Data)
	r := doReq(http.MethodPut, coordSrv.URL+"/objects/logs-01.bin", v1Data)
	r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("PUT v1 status %d", r.StatusCode)
	}

	v2Data := make([]byte, 200*1024)
	_, _ = rand.Read(v2Data)
	r = doReq(http.MethodPut, coordSrv.URL+"/objects/logs-01.bin", v2Data)
	r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("PUT overwrite status %d", r.StatusCode)
	}

	// 5. LIST ?prefix=logs-
	r = doReq(http.MethodGet, coordSrv.URL+"/objects?prefix=logs-", nil)
	var listed []storage.Manifest
	if err := json.NewDecoder(r.Body).Decode(&listed); err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if len(listed) != 1 || listed[0].ObjectID != "logs-01.bin" {
		t.Fatalf("unexpected list result: %+v", listed)
	}

	// 6. Rotate KEK (v1 -> v2) and O(1) Rekey
	r = doReq(http.MethodPost, kmsSrv.URL+"/kms/rotate-kek", nil)
	r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("rotate-kek status %d", r.StatusCode)
	}
	r = doReq(http.MethodPost, coordSrv.URL+"/objects/logs-01.bin/rekey", nil)
	var rekeyOut map[string]string
	_ = json.NewDecoder(r.Body).Decode(&rekeyOut)
	r.Body.Close()
	if rekeyOut["key_version"] != "v2" {
		t.Fatalf("expected rekey to v2, got %+v", rekeyOut)
	}

	// 7. Stop 1 storage node -> GET still streams exact SHA-256 match!
	nodeSrvs[1].Close()
	r = doReq(http.MethodGet, coordSrv.URL+"/objects/logs-01.bin", nil)
	got, err := io.ReadAll(r.Body)
	r.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if sha256.Sum256(got) != sha256.Sum256(v2Data) {
		t.Fatal("downloaded sha256 mismatch after overwrite + rekey + node stop")
	}

	// 8. Check KMS status & DELETE object
	r = doReq(http.MethodGet, kmsSrv.URL+"/kms/status", nil)
	var kmsStatus struct {
		ActiveKeyID string `json:"active_key_id"`
		TotalKeys   int    `json:"total_keys"`
	}
	_ = json.NewDecoder(r.Body).Decode(&kmsStatus)
	r.Body.Close()
	if kmsStatus.ActiveKeyID != "v2" || kmsStatus.TotalKeys != 2 {
		t.Fatalf("unexpected kms status: %+v", kmsStatus)
	}

	r = doReq(http.MethodDelete, coordSrv.URL+"/objects/logs-01.bin", nil)
	r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("DELETE status %d", r.StatusCode)
	}
	r = doReq(http.MethodGet, coordSrv.URL+"/objects/logs-01.bin", nil)
	r.Body.Close()
	if r.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", r.StatusCode)
	}
}
