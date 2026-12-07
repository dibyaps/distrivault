package cluster

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dibyaps/distrivault/internal/crypto"
)

const nodeTimeout = 2 * time.Second

// Client fans out encrypted chunks across storage nodes with W=2 quorum and failover reads.
type Client struct {
	nodes  []string
	http   *http.Client
	quorum int
}

func NewClient(nodes []string, httpClient *http.Client, quorum int) *Client {
	clean := make([]string, len(nodes))
	for i, n := range nodes {
		clean[i] = strings.TrimRight(n, "/")
	}
	return &Client{nodes: clean, http: httpClient, quorum: quorum}
}

// PutChunkQuorum replicates blob to all nodes in parallel (2s bounded ctx per node).
// Always waits for all goroutines via wg.Wait() so callers can safely recycle buffers.
func (c *Client) PutChunkQuorum(ctx context.Context, chunkName string, blob []byte) error {
	var acks atomic.Int32
	var wg sync.WaitGroup

	for _, baseURL := range c.nodes {
		wg.Add(1)
		go func(url string) {
			defer wg.Done()
			reqCtx, cancel := context.WithTimeout(ctx, nodeTimeout)
			defer cancel()

			req, err := http.NewRequestWithContext(reqCtx, http.MethodPut, url+"/chunks/"+chunkName, bytes.NewReader(blob))
			if err != nil {
				return
			}
			resp, err := c.http.Do(req)
			if err != nil {
				return
			}
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				acks.Add(1)
			}
		}(baseURL)
	}

	wg.Wait()
	if int(acks.Load()) < c.quorum {
		return fmt.Errorf("quorum write failed for %s: got %d/%d acks (need %d)",
			chunkName, acks.Load(), len(c.nodes), c.quorum)
	}
	return nil
}

// GetChunkQuorum round-robins across nodes, verifies SHA-256 + AES-GCM, and fails over on dead/corrupt replicas.
func (c *Client) GetChunkQuorum(ctx context.Context, dek []byte, objectID, uploadID string, chunkIdx int, chunkName string) ([]byte, error) {
	n := len(c.nodes)
	if n == 0 {
		return nil, fmt.Errorf("no storage nodes configured")
	}

	start := chunkIdx % n
	var lastErr error
	for i := range n {
		baseURL := c.nodes[(start+i)%n]
		blob, err := c.fetchChunk(ctx, baseURL, chunkName)
		if err != nil {
			lastErr = err
			continue
		}
		pt, err := crypto.DecryptChunk(dek, blob, objectID, uploadID, chunkIdx)
		if err != nil {
			lastErr = fmt.Errorf("node %s verification failed: %w", baseURL, err)
			continue
		}
		return pt, nil
	}
	return nil, fmt.Errorf("all %d nodes failed for %s: %w", n, chunkName, lastErr)
}

func (c *Client) fetchChunk(ctx context.Context, baseURL, chunkName string) ([]byte, error) {
	reqCtx, cancel := context.WithTimeout(ctx, nodeTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, baseURL+"/chunks/"+chunkName, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("node %s returned %d", baseURL, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 5*1024*1024))
}

// DeleteChunk best-effort deletes a chunk across all storage nodes in parallel.
func (c *Client) DeleteChunk(ctx context.Context, chunkName string) {
	var wg sync.WaitGroup
	for _, baseURL := range c.nodes {
		wg.Add(1)
		go func(url string) {
			defer wg.Done()
			reqCtx, cancel := context.WithTimeout(ctx, nodeTimeout)
			defer cancel()
			req, err := http.NewRequestWithContext(reqCtx, http.MethodDelete, url+"/chunks/"+chunkName, nil)
			if err != nil {
				return
			}
			resp, err := c.http.Do(req)
			if err == nil {
				_ = resp.Body.Close()
			}
		}(baseURL)
	}
	wg.Wait()
}
