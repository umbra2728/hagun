.PHONY: fmt check build docker-build release

fmt:
	cargo fmt

check:
	cargo check --workspace

build:
	cargo build --release --workspace

docker-build:
	docker compose build server

release:
	./scripts/release.sh
