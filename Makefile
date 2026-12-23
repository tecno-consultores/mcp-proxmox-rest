# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# Thin Makefile wrapper delegating strictly to ./scripts/qa.sh (single source of truth).

.PHONY: help lint unit bats dast e2e mutation security pack chaos clean all \
	qa-install qa-lock qa-build qa-lint qa-format qa-typecheck qa-unit \
	qa-bats qa-dast qa-e2e qa-mutation qa-security qa-pack qa-chaos qa-all

help:
	@echo "QA-11X Enterprise Targets (Rule Zero Non-Root Ephemeral Docker via ./scripts/qa.sh):"
	@echo "  make qa-lock         Generate/update pnpm-lock.yaml and install dependencies in Docker"
	@echo "  make qa-install      Install dependencies via pnpm install --frozen-lockfile --ignore-scripts"
	@echo "  make qa-build        Compile TypeScript dist/ bundle"
	@echo "  make qa-typecheck    Run strict TypeScript check"
	@echo "  make qa-lint         Run TypeScript typecheck, ESLint (--max-warnings 0), and offline secret scan"
	@echo "  make qa-format       Run Prettier format check"
	@echo "  make qa-unit         Run Vitest suite with >=95% per-file coverage thresholds"
	@echo "  make qa-bats         Run ShellCheck + functional BATS suite for scripts/*.sh"
	@echo "  make qa-dast         Run active HTTP transport security / DAST suite"
	@echo "  make qa-chaos        Run L12 real TCP proxy Chaos fault-injection & Prometheus RED suite"
	@echo "  make qa-e2e          Run real Docker Compose + TLS 1.3 replay + MCP SDK + BDD E2E suite"
	@echo "  make qa-mutation     Run Stryker mutation testing (MSI >= 80%)"
	@echo "  make qa-security     Run pnpm audit --prod, offline secret scan & Trivy IaC/CVE audit"
	@echo "  make qa-pack         Verify npm pack --dry-run and isolated --prod symlink CLI stdio smoke test"
	@echo "  make qa-all          Run full QA-11X Enterprise gate (lint, format, unit, bats, dast, chaos, e2e, pack)"
	@echo "  make clean           Clean L1 ephemeral caches (preserving reports/ and dist/)"

qa-lock:
	bash ./scripts/qa.sh lock

qa-install:
	bash ./scripts/qa.sh install

qa-build:
	bash ./scripts/qa.sh build

qa-typecheck:
	bash ./scripts/qa.sh typecheck

qa-lint:
	bash ./scripts/qa.sh lint

qa-format:
	bash ./scripts/qa.sh format

qa-unit:
	bash ./scripts/qa.sh unit

qa-bats:
	bash ./scripts/qa.sh bats

qa-dast:
	bash ./scripts/qa.sh dast

qa-e2e:
	bash ./scripts/qa.sh e2e

qa-mutation:
	bash ./scripts/qa.sh mutation

qa-security:
	bash ./scripts/qa.sh security

qa-chaos:
	bash ./scripts/qa.sh chaos

qa-pack:
	bash ./scripts/qa.sh pack

qa-all:
	bash ./scripts/qa.sh all

lint: qa-lint
unit: qa-unit
bats: qa-bats
dast: qa-dast
e2e: qa-e2e
mutation: qa-mutation
security: qa-security
chaos: qa-chaos
pack: qa-pack
all: qa-all

clean:
	bash ./scripts/qa.sh clean
