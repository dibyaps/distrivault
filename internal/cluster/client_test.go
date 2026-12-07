package cluster

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/dibyaps/distrivault/internal/crypto"
)

type memNode struct {
	mu     sync.Mutex
	chunks map[string][]byte
	srv    *httptest.Server
}

func newMemNode() *memNode {
	m := &memNode{chunks: make(map[string][]byte)}
	m.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/chunks/")
		m.mu.Lock()
		defer m.mu.Unlock()

		switch r.Method {
		case http.MethodPut:
			b, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			m.chunks[name] = b
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			b, ok := m.chunks[name]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(b)
		}
	}))
	return m
}

func TestQuorumPutAndFailoverWithDeadAndCorruptNodes(t *testing.T) {
	n0, n1, n2 := newMemNode(), newMemNode(), newMemNode()
	defer n0.srv.Close()
	defer n1.srv.Close()
	defer n2.srv.Close()

	client := NewClient([]string{n0.srv.URL, n1.srv.URL, n2.srv.URL}, http.DefaultClient, 2)
	ctx := context.Background()

	dek := bytes.Repeat([]byte{0x55}, crypto.KeySize)
	want := []byte("hello quorum + bitrot failover")
	blob, err := crypto.EncryptChunk(dek, want, "obj-1", "up-1", 0)
	if err != nil {
		t.Fatal(err)
	}

	const chunkName = "obj-1_up-1_0.blk"
	if err := client.PutChunkQuorum(ctx, chunkName, blob); err != nil {
		t.Fatalf("PutChunkQuorum: %v", err)
	}

	// Kill node0 AND corrupt node1's stored chunk (bitrot).
	n0.srv.Close()
	n1.mu.Lock()
	n1.chunks[chunkName][crypto.NonceSize+1] ^= 0xff
	n1.mu.Unlock()

	// GetChunkQuorum starts at idx%3 == 0 (dead), fails over to 1 (bitrot), succeeds on 2!
	got, err := client.GetChunkQuorum(ctx, dek, "obj-1", "up-1", 0, chunkName)
	if err != nil {
		t.Fatalf("GetChunkQuorum failover failed: %v", err)
	}
	if !bytes.Equal(want, got) {
		t.Fatalf("payload mismatch: got %q, want %q", got, want)
	}

	// Write quorum with 1 dead node (2/3 acks) must still succeed.
	if err := client.PutChunkQuorum(ctx, "obj-1_up-1_1.blk", blob); err != nil {
		t.Fatalf("expected W=2 quorum to succeed with 1 dead node, got: %v", err)
	}

	// Kill a second node -> only 1/3 alive -> W=2 quorum must fail.
	n1.srv.Close()
	if err := client.PutChunkQuorum(ctx, "obj-1_up-1_2.blk", blob); err == nil {
		t.Fatal("expected W=2 quorum to fail with 2 dead nodes")
	}
}
