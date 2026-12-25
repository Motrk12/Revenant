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

.PHONY: help setup run-backend run-agent-api run-dashboard gen-certs test test-docker e2e-guardrails e2e train eval launcher agent-download

help:
	@echo "targets: setup run-backend run-agent-api run-dashboard gen-certs agent-bundle test test-docker e2e e2e-guardrails train eval launcher agent-download"

setup: infra/.env
	$(PYTHON) -m venv .venv
	$(VENV_PY) -m pip install --upgrade pip
	$(VENV_PY) -m pip install -e "backend[dev]" -e "vault[dev]" -e "ml[dev]" -e "sim[dev]"
	cd dashboard && npm ci
	dotnet restore agent

# Fills every empty KEY= in .env.example with its own random hex secret.
infra/.env:
	$(PYTHON) -c "import pathlib, re, secrets; \
src = pathlib.Path('infra/.env.example').read_text(encoding='utf-8'); \
out = re.sub(r'(?m)^([A-Z_]+)=$$', lambda m: m.group(1) + '=' + secrets.token_hex(24), src); \
pathlib.Path('$@').write_text(out, encoding='utf-8')"
	@echo "created $@"

# REVENANT_UID/GID let the container read the 0600 signing key without loosening it (see compose).
run-backend: infra/.env
	REVENANT_UID=$$(id -u) REVENANT_GID=$$(id -g) $(COMPOSE) up --build

run-dashboard:
	cd dashboard && npm run dev

gen-certs:
	bash infra/gen-certs/gen-certs.sh

test:
	$(VENV_PY) -m ruff check backend vault ml sim
	$(VENV_PY) -m pytest backend
	$(VENV_PY) -m pytest vault
	$(VENV_PY) -m pytest ml
	$(VENV_PY) -m pytest sim
	cd agent && dotnet test      # from inside: its global.json pins the .NET 8 SDK
	cd launcher && dotnet test
	cd dashboard && npm run lint && npm run test && npm run build

# Python suites inside the dev container (no local Python 3.11 needed).
test-docker: infra/.env
	$(COMPOSE) run --rm --build dev sh -c "pytest backend && pytest vault && pytest ml && pytest sim"

# One-command end-to-end scenario: simulated ransomware -> detected -> stopped -> files restored.
# OFFLINE VM ONLY. Needs the stack up (`make run-backend`) and exported models (`make train SMOKE=1`).
# REVENANT_DEV_TRUST_CN_HEADER=1 is required because the scenario stands in for the agent without a
# client certificate; bring the stack up with that flag set for the run.
e2e: infra/.env
	SANDBOX=1 $(VENV_PY) -m revenant_sim.scenario \
	  --vault-token "$$(grep -E '^VAULT_AGENT_TOKEN=' infra/.env | cut -d= -f2)"

# Prove the guardrails fire rather than only asserting them: a confident detection naming a critical
# Windows process must issue no terminate, and a sustained burst must hit the per-endpoint rate
# limit. Needs the backend only - no vault, so no token.
e2e-guardrails:
	SANDBOX=1 $(VENV_PY) -m revenant_sim.scenario --mode guardrails

# The mutual-TLS listener the agent on the other machine connects to (port 8443). Serves the SAME
# app as run-backend, but the TLS handshake is the authentication boundary: a peer without a
# certificate our CA signed cannot connect at all. Needs `make gen-certs` first, and refuses to
# start while REVENANT_DEV_TRUST_CN_HEADER is on. See docs/two-machine-setup.md.
run-agent-api:
	$(VENV_PY) -m revenant_backend.serve

# Train the ONNX models and evaluate them. Pass SMOKE=1 to use synthetic data (no downloads);
# otherwise the real datasets must be present in ml/data (see ml/DATASETS.md).
train:
	$(VENV_PY) -m revenant_ml.train $(if $(SMOKE),--smoke,)

eval:
	$(VENV_PY) -m revenant_ml.evaluate

# Build dist/launcher/Revenant.exe: double-click it to run the management server side natively (no Docker) and
# open the console. The project path is baked in, so the exe can be copied to the Desktop.
# See launcher/README.md.
launcher:
	dotnet publish launcher/src/Revenant.Launcher/Revenant.Launcher.csproj -c Release -r win-x64 --self-contained false -p:PublishSingleFile=true -p:DebugType=none -p:RepoRoot="$(CURDIR)" -o dist/launcher


# Build dist/agent-download/revenant-agent.zip: the agent PROGRAM only (no secrets), downloadable
# from the sign-in page. The certificate and vault token come separately, through enrollment.
agent-download:
	dotnet publish agent/src/Revenant.Agent/Revenant.Agent.csproj -c Release -r win-x64 --self-contained true -o dist/agent-download/revenant-agent
	dotnet publish agent/src/Revenant.Agent.App/Revenant.Agent.App.csproj -c Release -r win-x64 --self-contained true -o dist/agent-download/revenant-agent
	rm -rf dist/agent-download/revenant-agent/certs dist/agent-download/revenant-agent/appsettings.json
	cp docs/agent-download-readme.txt dist/agent-download/revenant-agent/README.txt
	cd dist/agent-download && rm -f revenant-agent.zip && zip -rq revenant-agent.zip revenant-agent
