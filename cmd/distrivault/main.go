package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/dibyaps/distrivault/internal/cluster"
	"github.com/dibyaps/distrivault/internal/config"
	"github.com/dibyaps/distrivault/internal/kms"
	"github.com/dibyaps/distrivault/internal/pool"
	"github.com/dibyaps/distrivault/internal/server"
	"github.com/dibyaps/distrivault/internal/storage"
)

func main() {
	mode := flag.String("mode", "", "service mode: kms | node | coordinator")
	addr := flag.String("addr", ":8080", "listen address")
	caPath := flag.String("ca", "/certs/ca.crt", "CA certificate path")
	certPath := flag.String("cert", "/certs/service.crt", "service certificate path")
	keyPath := flag.String("key", "/certs/service.key", "service private key path")
	dataDir := flag.String("data", "/data", "data directory")
	kmsURL := flag.String("kms-url", "https://kms:8004", "KMS base URL (coordinator/ui mode)")
	coordURL := flag.String("coord-url", "https://coordinator:8080", "Coordinator base URL (ui mode)")
	nodesCSV := flag.String("nodes", "https://node1:8001,https://node2:8002,https://node3:8003", "comma-separated storage node URLs")
	quorum := flag.Int("quorum", 2, "write quorum ACKs required")
	healthcheck := flag.Bool("healthcheck", false, "run mTLS health probe against -addr and exit")
	flag.Parse()

	if *healthcheck {
		if err := runHealthcheck(*addr, *caPath, *certPath, *keyPath); err != nil {
			log.Fatalf("healthcheck failed: %v", err)
		}
		return
	}

	handler, cleanup, err := buildHandler(*mode, *dataDir, *caPath, *certPath, *keyPath, *kmsURL, *coordURL, *nodesCSV, *quorum)
	if err != nil {
		log.Fatalf("init %s: %v", *mode, err)
	}
	defer cleanup()

	var srv *http.Server
	logged := withAuditLog(*mode, handler)
	if *mode == "ui" {
		srv = &http.Server{Addr: *addr, Handler: logged, ReadHeaderTimeout: 5 * time.Second}
	} else {
		tlsCfg, err := config.ServerTLSConfig(*caPath, *certPath, *keyPath)
		if err != nil {
			log.Fatalf("tls config: %v", err)
		}
		srv = config.NewMTLSServer(*addr, logged, tlsCfg)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		if *mode == "ui" {
			log.Printf("distrivault (ui) listening on http://%s", *addr)
			if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Fatalf("listen: %v", err)
			}
			return
		}
		log.Printf("distrivault (%s) listening on %s (mTLS 1.3)", *mode, *addr)
		if err := srv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("listen: %v", err)
		}
	}()

	<-ctx.Done()
	log.Printf("shutting down %s...", *mode)
	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutCtx); err != nil {
		log.Printf("shutdown error: %v", err)
	}
}

func buildHandler(mode, dataDir, ca, cert, key, kmsURL, coordURL, nodesCSV string, quorum int) (http.Handler, func(), error) {
	noop := func() {}
	parseNodes := func(csv string) []string {
		var out []string
		for _, n := range strings.Split(csv, ",") {
			if t := strings.TrimSpace(n); t != "" {
				out = append(out, t)
			}
		}
		return out
	}
	switch mode {
	case "kms":
		sealHex := strings.TrimSpace(os.Getenv("KMS_SEAL_KEY"))
		sealKey, err := hex.DecodeString(sealHex)
		if err != nil || len(sealKey) != 32 {
			return nil, noop, errors.New("KMS_SEAL_KEY must be a 64-char hex string (32 bytes)")
		}
		if err := os.MkdirAll(dataDir, 0700); err != nil {
			return nil, noop, err
		}
		vault, err := kms.OpenVault(filepath.Join(dataDir, "kms.vault.enc"), sealKey)
		kms.ZeroBytes(sealKey)
		if err != nil {
			return nil, noop, err
		}
		h := server.RequireClientCN(server.NewKMSHandler(vault), func(r *http.Request) []string {
			switch r.URL.Path {
			case "/kms/status", "/kms/rotate-kek":
				return []string{"distrivault-service", "distrivault-client"}
			default:
				return []string{"distrivault-service"}
			}
		})
		return h, noop, nil

	case "node":
		store, err := storage.NewChunkStore(dataDir)
		if err != nil {
			return nil, noop, err
		}
		h := server.RequireClientCN(server.NewNodeHandler(store), func(r *http.Request) []string {
			if r.Method == http.MethodGet && r.URL.Path == "/chunks" {
				return []string{"distrivault-service", "distrivault-client"}
			}
			return []string{"distrivault-service"}
		})
		return h, noop, nil

	case "coordinator":
		if err := os.MkdirAll(dataDir, 0755); err != nil {
			return nil, noop, err
		}
		meta, err := storage.OpenMetadataStore(filepath.Join(dataDir, "metadata.db"))
		if err != nil {
			return nil, noop, err
		}
		mtlsHTTP, err := config.NewMTLSClient(ca, cert, key, 10*time.Second)
		if err != nil {
			_ = meta.Close()
			return nil, noop, err
		}
		h := server.NewCoordinatorHandler(server.CoordinatorDeps{
			Meta:  meta,
			KMS:   kms.NewClient(kmsURL, mtlsHTTP),
			Nodes: cluster.NewClient(parseNodes(nodesCSV), mtlsHTTP, quorum),
			Pool:  pool.NewChunkPool(),
		})
		return h, func() { _ = meta.Close() }, nil

	case "ui":
		mtlsHTTP, err := config.NewMTLSClient(ca, cert, key, 0) // 0 = no total timeout for large streaming PUT/GET
		if err != nil {
			return nil, noop, err
		}
		return server.NewUIHandler(server.UIDeps{
			KMSURL:   kmsURL,
			CoordURL: coordURL,
			Nodes:    parseNodes(nodesCSV),
			HTTP:     mtlsHTTP,
		}), noop, nil

	default:
		return nil, noop, fmt.Errorf("unknown -mode %q (expected kms, node, coordinator, or ui)", mode)
	}
}

func runHealthcheck(addr, ca, cert, key string) error {
	c, err := config.NewMTLSClient(ca, cert, key, 2*time.Second)
	if err != nil {
		return err
	}
	target := addr
	if strings.HasPrefix(target, ":") {
		target = "127.0.0.1" + target
	}
	resp, err := c.Get("https://" + target + "/health")
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

func withAuditLog(service string, next http.Handler) http.Handler {
	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			next.ServeHTTP(w, r)
			return
		}
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)

		clientCN := "-"
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			clientCN = r.TLS.PeerCertificates[0].Subject.CommonName
		}
		logger.Info("http_request",
			"service", service,
			"method", r.Method,
			"path", r.URL.Path,
			"status", rec.status,
			"latency_ms", time.Since(start).Milliseconds(),
			"client_cn", clientCN,
		)
	})
}
