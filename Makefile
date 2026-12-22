# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores

.PHONY: help lint unit bats dast mutation security pack chaos clean all \
	qa-install qa-lock qa-build qa-lint qa-format qa-typecheck qa-unit \
	qa-bats qa-dast qa-mutation qa-security qa-pack qa-chaos qa-all

NODE_IMAGE := sinfallas/base-node-ionic:26@sha256:6f47c02a88b79e8123ee461b2098fedc553ab253df81e13f9bb9a21e5a6b2a77
QA_UID := $(shell id -u)
QA_GID := $(shell id -g)

COMPOSE_QA = QA_UID="$(QA_UID)" QA_GID="$(QA_GID)" docker compose -f docker-compose.qa.yml
COMPOSE_RUN = $(COMPOSE_QA) run --rm -T

DOCKER_NODE_NET = docker run --rm --restart=no \
	--security-opt=no-new-privileges:true --cap-drop=ALL \
	-u "$(QA_UID):$(QA_GID)" \
	-e HOME=/tmp -e NPM_CONFIG_CACHE=/tmp/.npm -e PNPM_HOME=/tmp/.pnpm \
	-e pnpm_config_store_dir=/tmp/.pnpm-store -e pnpm_config_manage_package_manager_versions=false \
	-e NODE_OPTIONS="--max-old-space-size=4096" \
	-v "$(CURDIR):/app" -w /app \
	$(NODE_IMAGE)

help:
	@echo "QA-11X Enterprise Targets (Rule Zero Non-Root Ephemeral Docker):"
	@echo "  make qa-lock         Generate/update pnpm-lock.yaml and install dependencies in Docker"
	@echo "  make qa-install      Install dependencies via pnpm install --frozen-lockfile --ignore-scripts"
	@echo "  make qa-build        Compile TypeScript dist/ bundle"
	@echo "  make qa-typecheck    Run strict TypeScript check"
	@echo "  make qa-lint         Run TypeScript typecheck, ESLint (--max-warnings 0), and offline secret scan"
	@echo "  make qa-format       Run Prettier format check"
	@echo "  make qa-unit         Run Vitest suite with >=95% per-file coverage thresholds"
	@echo "  make qa-mutation     Run Stryker mutation testing (MSI >= 80%)"
	@echo "  make qa-security     Run pnpm audit --prod, offline secret scan & Trivy IaC/CVE audit"
	@echo "  make qa-chaos        Run L12 Chaos fault-injection & Prometheus RED telemetry suite"
	@echo "  make qa-pack         Verify npm pack --dry-run and isolated --prod (--no-dev) .tgz CLI smoke test"
	@echo "  make qa-all          Run full QA-11X Wave gate (lint, format, unit, pack)"
	@echo "  make clean           Clean L1 ephemeral caches (preserving reports/ and dist/)"

qa-lock:
	$(DOCKER_NODE_NET) pnpm install --ignore-scripts

qa-install:
	$(DOCKER_NODE_NET) pnpm install --frozen-lockfile --ignore-scripts

qa-build:
	$(COMPOSE_RUN) qa-runner pnpm run build

qa-typecheck:
	$(COMPOSE_RUN) qa-runner pnpm run typecheck

qa-lint:
	$(COMPOSE_RUN) qa-runner sh -c "pnpm run typecheck && pnpm run lint"
	bash ./scripts/verificar-secretos.sh

qa-format:
	$(COMPOSE_RUN) qa-runner pnpm run format:check

qa-unit:
	$(COMPOSE_RUN) qa-runner pnpm run test:unit

qa-bats:
	bash ./scripts/qa.sh bats

qa-dast:
	bash ./scripts/qa.sh dast

qa-mutation:
	$(COMPOSE_RUN) qa-runner sh -c 'if ! command -v ps >/dev/null 2>&1; then mkdir -p /tmp/bin && printf "%s\n" "#!/bin/sh" "ppid=\"\"; while [ \$$# -gt 0 ]; do if [ \"\$$1\" = \"--ppid\" ] && [ -n \"\$$2\" ]; then ppid=\"\$$2\"; shift 2; continue; fi; shift; done" "[ -z \"\$$ppid\" ] && exit 1; found=0" "for f in /proc/[0-9]*/stat; do [ -r \"\$$f\" ] || continue; line=\$$(cat \"\$$f\" 2>/dev/null) || continue; rest=\$${line##*) }; set -- \$$rest; if [ \"\$$2\" = \"\$$ppid\" ]; then pid=\$${f#/proc/}; echo \"\$${pid%/stat}\"; found=1; fi; done" "[ \"\$$found\" -eq 1 ] && exit 0 || exit 1" > /tmp/bin/ps && chmod +x /tmp/bin/ps && export PATH="/tmp/bin:$$PATH"; fi && pnpm run test:mutation'

qa-security:
	$(DOCKER_NODE_NET) pnpm audit --prod --audit-level=high
	bash ./scripts/verificar-secretos.sh
	bash ./scripts/auditar-infra.sh

qa-chaos:
	QA_UID="$(QA_UID)" QA_GID="$(QA_GID)" docker compose -f docker-compose.chaos.yml run --rm -T qa-chaos

qa-pack: qa-build
	$(COMPOSE_RUN) qa-runner sh -c '\
		pnpm pack --dry-run && \
		TMP_DIR=$$(mktemp -d /tmp/mcp-proxmox-smoke.XXXXXX) && \
		trap "rm -rf $$TMP_DIR" EXIT && \
		TGZ=$$(pnpm pack --pack-destination "$$TMP_DIR" | tail -n 1) && \
		mkdir -p "$$TMP_DIR/extract" && \
		tar -xzf "$$TGZ" -C "$$TMP_DIR/extract" && \
		test -f "$$TMP_DIR/extract/package/dist/cli.js" && \
		test -f "$$TMP_DIR/extract/package/README.md" && \
		node -e "const fs=require(\"node:fs\"),path=require(\"node:path\"),pkg=JSON.parse(fs.readFileSync(\"/app/package.json\",\"utf8\")),out=\"$$TMP_DIR/extract/package/node_modules\";fs.mkdirSync(out,{recursive:true});for(const dep of Object.keys(pkg.dependencies||{})){const src=fs.realpathSync(path.join(\"/app/node_modules\",dep)),dst=path.join(out,dep);fs.mkdirSync(path.dirname(dst),{recursive:true});fs.symlinkSync(src,dst);}if(fs.existsSync(path.join(out,\"vitest\"))||fs.existsSync(path.join(out,\"typescript\")))process.exit(1);" && \
		"$$TMP_DIR/extract/package/dist/cli.js" --version && \
		"$$TMP_DIR/extract/package/dist/cli.js" --help >/dev/null && \
		node -e "import(\"$$TMP_DIR/extract/package/dist/index.js\").then(m=>{if(m.MAX_MCP_TOOLS!==28)process.exit(1);})" \
	'

qa-all: qa-lint qa-format qa-unit qa-bats qa-dast qa-chaos qa-pack

lint: qa-lint
unit: qa-unit
bats: qa-bats
dast: qa-dast
mutation: qa-mutation
security: qa-security
chaos: qa-chaos
pack: qa-pack
all: qa-all

clean:
	bash ./scripts/limpieza.sh
