.PHONY: build certs test race bench report up down

build:
	mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -o bin/distrivault ./cmd/distrivault

certs:
	./scripts/gen_certs.sh

test:
	go test -v ./...

race:
	go test -race ./...

bench:
	go test -bench=. -benchmem ./internal/pool/...

report:
	mkdir -p reports
	go test -v -race -json ./... > reports/test_events.json
	go test -bench=. -benchmem ./internal/pool/... > reports/bench_pool.txt
	python3 scripts/generate_report.py

up:
	docker compose up -d --build

down:
	docker compose down
