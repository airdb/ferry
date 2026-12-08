SHELL := /bin/bash
CARGO ?= cargo
COMPOSE ?= docker compose
CONFIG ?= examples/ferry.toml
DOCKER_CONFIG ?= deploy/ferry.docker.toml
FERRY_HTTP_PORT ?= 8080
FERRY_EGRESS_PORT ?= 3128
FERRY_ADMIN_PORT ?= 9090

IMAGE ?= ferry:local
PLATFORMS ?= linux/amd64,linux/arm64

.DEFAULT_GOAL := help

.PHONY: help tree build release test test-unit test-e2e check-config simulate run clean \
        docker-build docker-buildx up up-obs down restart reload logs ps smoke

help: ## Show available make targets
	@awk 'BEGIN {FS = ":.*##"; printf "\n\033[1mFerry Makefile Commands\033[0m\n\n"} \
	/^[a-zA-Z0-9_-]+:.*?##/ { printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2 } \
	/^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) }' $(MAKEFILE_LIST)

##@ Local Rust Development

tree: ## Show project directory structure (excluding target/)
	tree --ignore-case -I "target" -L2

build: ## Build debug binaries (ferry & ferry-ctl)
	$(CARGO) build --bins

release: ## Build optimized release binaries
	$(CARGO) build --release --bins

test: ## Run all unit and end-to-end tests
	$(CARGO) test

test-unit: ## Run unit tests only (no port binding required)
	$(CARGO) test --lib

test-e2e: ## Run end-to-end proxy integration test
	$(CARGO) test -p ferry-proxy --test e2e

check-config: ## Validate local TOML configuration
	$(CARGO) run --bin ferry -- -c $(CONFIG) --test

simulate: ## Simulate a canary route match via ferry-ctl
	$(CARGO) run --bin ferry-ctl -- simulate \
		-c $(CONFIG) \
		--host api.example.com \
		--path /v1/orders \
		--ip 203.0.113.10 \
		-H "X-Canary: true"

run: ## Run Ferry locally in standalone mode
	$(CARGO) run --bin ferry -- -c $(CONFIG)

clean: ## Remove local build artifacts and audit logs
	$(CARGO) clean
	rm -rf logs/*.jsonl

##@ Docker & Docker Compose

docker-build: ## Build Ferry Docker image via docker compose (native arch)
	$(COMPOSE) build ferry

docker-buildx: ## Build multi-arch (amd64 + arm64) static musl Docker image
	docker buildx build --platform $(PLATFORMS) -t $(IMAGE) .

up: ## Start Ferry (Ingress + Egress) + mock multi-IDC upstreams
	mkdir -p logs
	$(COMPOSE) build ferry
	$(COMPOSE) up -d
	@echo "Ingress:   http://127.0.0.1:$(FERRY_HTTP_PORT)"
	@echo "Egress:    http://127.0.0.1:$(FERRY_EGRESS_PORT)"
	@echo "Dashboard: http://127.0.0.1:$(FERRY_ADMIN_PORT)"
	@echo "Metrics:   http://127.0.0.1:$(FERRY_ADMIN_PORT)/metrics"

up-obs: ## Start Ferry stack with Prometheus (:9091)
	mkdir -p logs
	$(COMPOSE) build ferry
	$(COMPOSE) --profile obs up -d
	@echo "Ingress:    http://127.0.0.1:$(FERRY_HTTP_PORT)"
	@echo "Egress:     http://127.0.0.1:$(FERRY_EGRESS_PORT)"
	@echo "Dashboard:  http://127.0.0.1:$(FERRY_ADMIN_PORT)"
	@echo "Prometheus: http://127.0.0.1:9091"

down: ## Stop and remove containers
	$(COMPOSE) --profile obs down

restart: ## Restart Ferry container
	$(COMPOSE) restart ferry

reload: ## Validate docker config and send SIGHUP for atomic hot reload
	$(COMPOSE) exec -T ferry ferry -c /etc/ferry/ferry.toml --test
	$(COMPOSE) kill -s HUP ferry

logs: ## Follow Ferry container logs
	$(COMPOSE) logs -f ferry

ps: ## Show compose service status
	$(COMPOSE) --profile obs ps

smoke: ## Run curl smoke checks against running Docker Compose stack
	@echo "==> 1. Admin /ping check"
	@curl -fsS http://127.0.0.1:$(FERRY_ADMIN_PORT)/ping && echo ""
	@echo "==> 2. Proxy /ping direct response"
	@curl -fsS http://127.0.0.1:$(FERRY_HTTP_PORT)/ping && echo ""
	@echo "==> 3. Canary route + RateLimit headers + SubCluster routing"
	@curl -fsSi -H "Host: api.example.com" -H "X-Canary: true" http://127.0.0.1:$(FERRY_HTTP_PORT)/v1/orders && echo ""
	@echo "==> 4. Prometheus metrics snippet"
	@curl -fsS http://127.0.0.1:$(FERRY_ADMIN_PORT)/metrics | head -n 20
