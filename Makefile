SHELL := /bin/bash
PROJECT_ID ?= $(GCP_PROJECT_ID)
CONFIRM_PROJECT ?=
REGION ?= us-central1
PREFIX ?= cymbal-health
DEPLOY_MODE ?= v3
TFVARS ?= terraform/terraform.tfvars
URL ?=
EXPOSURE_MODE ?=
PYTEST ?= pytest
TERRAFORM ?= terraform
HCLFMT ?= hclfmt

.PHONY: help test fmt fmt-check validate preflight bootstrap deploy seed verify teardown teardown-dry-run run-local

define require_project
	@if [[ -z "$(PROJECT_ID)" ]]; then \
		echo "[ERROR] PROJECT_ID is required. Run: make $@ PROJECT_ID=<YOUR_GCP_PROJECT_ID>" >&2; \
		exit 1; \
	fi
endef

help:
	@echo "Cymbal Health (v3.0.0) -- Clinical Authorizations Portal Automation"
	@echo ""
	@echo "Local quality targets:"
	@echo "  make test              Run unit, security, IAP JWT, and repo hygiene tests"
	@echo "  make fmt               Format Terraform HCL files in-place"
	@echo "  make fmt-check         Verify Terraform HCL formatting without modifying files"
	@echo "  make validate          Validate Terraform config and bash script syntax"
	@echo "  make run-local         Start local FastAPI server on http://127.0.0.1:8080"
	@echo ""
	@echo "GCP lifecycle targets (pass PROJECT_ID=<id> [REGION=us-central1] [PREFIX=cymbal-health]):"
	@echo "  make preflight         Check local CLI tools, gcloud auth, billing, CIDRs, and Org Policies"
	@echo "  make bootstrap         Enable bootstrap APIs, create TF state bucket, CI/CD SA, AR repo, and seed images"
	@echo "  make deploy            Run Terraform init, import, plan, and apply (uses TFVARS=$(TFVARS))"
	@echo "  make seed              Apply DB migrations, upload 7 sample PDFs, and trigger Vertex AI Search import"
	@echo "  make verify            Run live HTTP/TLS/IAP/WAF/direct-run.app/healthz/readyz verification"
	@echo "  make teardown-dry-run  Preview prefix-guarded teardown with zero GCP mutations"
	@echo "  make teardown          Execute zero-residue teardown (requires CONFIRM_PROJECT=<PROJECT_ID>)"

test:
	"$(PYTEST)" tests/ -q

fmt:
	@if command -v "$(TERRAFORM)" >/dev/null 2>&1; then \
		"$(TERRAFORM)" fmt -recursive terraform/; \
	elif command -v "$(HCLFMT)" >/dev/null 2>&1; then \
		"$(HCLFMT)" -w terraform/*.tf; \
	else \
		echo "[ERROR] Neither terraform nor hclfmt found in PATH." >&2; \
		exit 1; \
	fi

fmt-check:
	@if command -v "$(TERRAFORM)" >/dev/null 2>&1; then \
		"$(TERRAFORM)" fmt -check -recursive terraform/; \
		echo "[PASS] Terraform HCL files formatted cleanly."; \
	elif command -v "$(HCLFMT)" >/dev/null 2>&1; then \
		"$(HCLFMT)" -w -require-no-change terraform/*.tf; \
		echo "[PASS] Terraform HCL files formatted cleanly."; \
	else \
		echo "[INFO] Neither terraform nor hclfmt found in PATH; Cloud Build runs terraform fmt -check."; \
	fi

validate:
	@for f in scripts/*.sh; do \
		bash -n "$$f"; \
	done
	@echo "[PASS] All scripts/*.sh passed bash -n."
	@if command -v "$(TERRAFORM)" >/dev/null 2>&1; then \
		"$(TERRAFORM)" fmt -check -recursive terraform/; \
		"$(TERRAFORM)" -chdir=terraform init -backend=false -input=false >/dev/null; \
		"$(TERRAFORM)" -chdir=terraform validate; \
	else \
		echo "[ERROR] terraform CLI not found in PATH." >&2; \
		exit 1; \
	fi

preflight:
	@args=(--region "$(REGION)" --prefix "$(PREFIX)"); \
	if [[ -n "$(PROJECT_ID)" ]]; then args+=(--project "$(PROJECT_ID)"); fi; \
	scripts/preflight.sh "$${args[@]}"

bootstrap:
	$(require_project)
	scripts/bootstrap.sh \
		--project "$(PROJECT_ID)" \
		--region "$(REGION)" \
		--prefix "$(PREFIX)" \
		--deploy-mode "$(DEPLOY_MODE)"

deploy:
	$(require_project)
	@args=(--project "$(PROJECT_ID)"); \
	if [[ -f "$(TFVARS)" ]]; then \
		args+=(--var-file "$(TFVARS)"); \
		if [[ "$(origin REGION)" != "file" ]]; then args+=(--region "$(REGION)"); fi; \
		if [[ "$(origin PREFIX)" != "file" ]]; then args+=(--prefix "$(PREFIX)"); fi; \
	else \
		args+=(--region "$(REGION)" --prefix "$(PREFIX)"); \
	fi; \
	scripts/deploy.sh "$${args[@]}"

seed:
	$(require_project)
	scripts/seed_data.sh \
		--project "$(PROJECT_ID)" \
		--region "$(REGION)" \
		--prefix "$(PREFIX)" \
		--deploy-mode "$(DEPLOY_MODE)"

verify:
	@args=(--region "$(REGION)" --prefix "$(PREFIX)"); \
	if [[ -n "$(PROJECT_ID)" ]]; then args+=(--project "$(PROJECT_ID)"); fi; \
	if [[ -n "$(URL)" ]]; then args+=(--url "$(URL)"); fi; \
	if [[ -n "$(EXPOSURE_MODE)" ]]; then args+=(--exposure-mode "$(EXPOSURE_MODE)"); fi; \
	scripts/verify.sh "$${args[@]}"

teardown-dry-run:
	$(require_project)
	@args=(--project "$(PROJECT_ID)" --dry-run); \
	if [[ -f "$(TFVARS)" ]]; then \
		args+=(--var-file "$(TFVARS)"); \
		if [[ "$(origin REGION)" != "file" ]]; then args+=(--region "$(REGION)"); fi; \
		if [[ "$(origin PREFIX)" != "file" ]]; then args+=(--prefix "$(PREFIX)"); fi; \
	else \
		args+=(--region "$(REGION)" --prefix "$(PREFIX)"); \
	fi; \
	scripts/teardown.sh "$${args[@]}"

teardown:
	$(require_project)
	@if [[ "$(CONFIRM_PROJECT)" != "$(PROJECT_ID)" ]]; then \
		echo "[ERROR] Live teardown requires CONFIRM_PROJECT=$(PROJECT_ID)." >&2; \
		echo "        Example: make teardown PROJECT_ID=$(PROJECT_ID) CONFIRM_PROJECT=$(PROJECT_ID)" >&2; \
		exit 1; \
	fi
	@args=(--project "$(PROJECT_ID)" --confirm-project "$(CONFIRM_PROJECT)"); \
	if [[ -f "$(TFVARS)" ]]; then \
		args+=(--var-file "$(TFVARS)"); \
		if [[ "$(origin REGION)" != "file" ]]; then args+=(--region "$(REGION)"); fi; \
		if [[ "$(origin PREFIX)" != "file" ]]; then args+=(--prefix "$(PREFIX)"); fi; \
	else \
		args+=(--region "$(REGION)" --prefix "$(PREFIX)"); \
	fi; \
	scripts/teardown.sh "$${args[@]}"

run-local:
	uvicorn backend.app:app --host 127.0.0.1 --port 8080 --reload
