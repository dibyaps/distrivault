package kms

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

type GenerateDEKResponse struct {
	KeyVersion string `json:"key_version"`
	WrappedDEK []byte `json:"wrapped_dek"`
	DEK        []byte `json:"dek"`
}

type UnwrapDEKRequest struct {
	KeyVersion string `json:"key_version"`
	WrappedDEK []byte `json:"wrapped_dek"`
}

type UnwrapDEKResponse struct {
	DEK []byte `json:"dek"`
}

type RewrapDEKRequest struct {
	OldVersion string `json:"old_version"`
	WrappedDEK []byte `json:"wrapped_dek"`
}

type RewrapDEKResponse struct {
	NewVersion string `json:"new_version"`
	WrappedDEK []byte `json:"wrapped_dek"`
}

type RotateKEKResponse struct {
	ActiveKeyID string `json:"active_key_id"`
}

// Client calls the KMS service over a preconfigured mTLS *http.Client.
type Client struct {
	baseURL string
	http    *http.Client
}

func NewClient(baseURL string, httpClient *http.Client) *Client {
	return &Client{
		baseURL: strings.TrimRight(baseURL, "/"),
		http:    httpClient,
	}
}

func (c *Client) postJSON(ctx context.Context, path string, reqBody, respBody any) error {
	var body io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("marshal request: %w", err)
		}
		defer ZeroBytes(raw)
		body = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, body)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("kms %s: %w", path, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("kms %s returned %d: %s", path, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	if respBody != nil {
		if err := json.NewDecoder(resp.Body).Decode(respBody); err != nil {
			return fmt.Errorf("decode kms %s response: %w", path, err)
		}
	}
	return nil
}

func (c *Client) GenerateDEK(ctx context.Context) (GenerateDEKResponse, error) {
	var out GenerateDEKResponse
	err := c.postJSON(ctx, "/kms/generate-dek", nil, &out)
	return out, err
}

func (c *Client) UnwrapDEK(ctx context.Context, keyVersion string, wrappedDEK []byte) ([]byte, error) {
	var out UnwrapDEKResponse
	err := c.postJSON(ctx, "/kms/unwrap-dek", UnwrapDEKRequest{
		KeyVersion: keyVersion,
		WrappedDEK: wrappedDEK,
	}, &out)
	return out.DEK, err
}

func (c *Client) RewrapDEK(ctx context.Context, oldVersion string, wrappedDEK []byte) (RewrapDEKResponse, error) {
	var out RewrapDEKResponse
	err := c.postJSON(ctx, "/kms/rewrap-dek", RewrapDEKRequest{
		OldVersion: oldVersion,
		WrappedDEK: wrappedDEK,
	}, &out)
	return out, err
}

func (c *Client) RotateKEK(ctx context.Context) (string, error) {
	var out RotateKEKResponse
	err := c.postJSON(ctx, "/kms/rotate-kek", nil, &out)
	return out.ActiveKeyID, err
}
