package config

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"os"
	"time"
)

func loadCA(caCertPath string) (*x509.CertPool, error) {
	caPEM, err := os.ReadFile(caCertPath)
	if err != nil {
		return nil, fmt.Errorf("read ca cert: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("invalid ca cert pem: %s", caCertPath)
	}
	return pool, nil
}

// ServerTLSConfig builds a TLS 1.3 config requiring verified client certificates.
func ServerTLSConfig(caCertPath, certPath, keyPath string) (*tls.Config, error) {
	caPool, err := loadCA(caCertPath)
	if err != nil {
		return nil, err
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("load server keypair: %w", err)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}, nil
}

// ClientTLSConfig builds a TLS 1.3 config presenting a client cert and trusting caCertPath.
func ClientTLSConfig(caCertPath, certPath, keyPath string) (*tls.Config, error) {
	caPool, err := loadCA(caCertPath)
	if err != nil {
		return nil, err
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("load client keypair: %w", err)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		RootCAs:      caPool,
	}, nil
}

// NewMTLSClient returns an HTTP client with TLS 1.3 mTLS and pooled connections.
func NewMTLSClient(caCertPath, certPath, keyPath string, timeout time.Duration) (*http.Client, error) {
	tlsCfg, err := ClientTLSConfig(caCertPath, certPath, keyPath)
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{
		TLSClientConfig:     tlsCfg,
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        128,
		MaxIdleConnsPerHost: 32,
		IdleConnTimeout:     90 * time.Second,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
	}, nil
}

// NewMTLSServer configures an HTTPS server with Slowloris protection (ReadHeaderTimeout).
func NewMTLSServer(addr string, handler http.Handler, tlsCfg *tls.Config) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 5 * time.Second,
	}
}
