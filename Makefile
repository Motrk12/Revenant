# Project Revenant task runner (POSIX shell: Linux/macOS, or Git Bash + make on Windows).
# Windows PowerShell without make: .\tasks.ps1 <target> exposes the same targets.

COMPOSE := docker compose -f infra/docker-compose.yml

ifeq ($(OS),Windows_NT)
PYTHON ?= py -3.11
VENV_PY := .venv/Scripts/python
else
PYTHON ?= python3.11
VENV_PY := .venv/bin/python
endif

.PHONY: help setup run-backend run-dashboard gen-certs test test-docker train eval

help:
	@echo "targets: setup run-backend run-dashboard gen-certs test test-docker train eval"

setup: infra/.env
	$(PYTHON) -m venv .venv
	$(VENV_PY) -m pip install --upgrade pip
	$(VENV_PY) -m pip install -e "backend[dev]" -e "vault[dev]" -e "ml[dev]"
	cd dashboard && npm ci
	dotnet restore agent

infra/.env:
	sed "s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=$$($(PYTHON) -c 'import secrets; print(secrets.token_hex(24))')/" infra/.env.example > $@

run-backend: infra/.env
	$(COMPOSE) up --build

run-dashboard:
	cd dashboard && npm run dev

gen-certs:
	bash infra/gen-certs/gen-certs.sh

test:
	$(VENV_PY) -m pytest backend
	$(VENV_PY) -m pytest vault
	dotnet test agent
	cd dashboard && npm run build

# Python suites inside the dev container (no local Python 3.11 needed).
test-docker: infra/.env
	$(COMPOSE) run --rm --build dev sh -c "pytest backend && pytest vault && pytest ml"

# Train the ONNX models and evaluate them. Pass SMOKE=1 to use synthetic data (no downloads);
# otherwise the real datasets must be present in ml/data (see ml/DATASETS.md).
train:
	$(VENV_PY) -m revenant_ml.train $(if $(SMOKE),--smoke,)

eval:
	$(VENV_PY) -m revenant_ml.evaluate
