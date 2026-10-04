# Dev/test image: Python 3.11 with the backend, vault and ml dependencies (CPU-only torch).
# The repo is bind-mounted at /src at run time; the three packages are installed editable from there,
# so code changes need no rebuild — only dependency changes do.
#   docker compose -f infra/docker-compose.yml run --rm dev pytest backend
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_ROOT_USER_ACTION=ignore

# lightgbm's manylinux wheel needs the OpenMP runtime.
RUN apt-get update \
    && apt-get install -y --no-install-recommends libgomp1 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src

# CPU-only torch first, so installing ml does not pull multi-GB CUDA wheels.
RUN pip install torch==2.14.0 --index-url https://download.pytorch.org/whl/cpu

COPY backend/pyproject.toml backend/README.md backend/
COPY backend/src/revenant_backend/__init__.py backend/src/revenant_backend/
COPY vault/pyproject.toml vault/README.md vault/
COPY vault/src/revenant_vault/__init__.py vault/src/revenant_vault/
COPY ml/pyproject.toml ml/README.md ml/
COPY ml/src/revenant_ml/__init__.py ml/src/revenant_ml/
COPY sim/pyproject.toml sim/README.md sim/
COPY sim/src/revenant_sim/__init__.py sim/src/revenant_sim/
RUN pip install -e "backend[dev]" -e "vault[dev]" -e "ml[dev]" -e "sim[dev]"
