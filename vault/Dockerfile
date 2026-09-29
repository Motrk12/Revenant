FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install . \
    && useradd --system --no-create-home revenant \
    && mkdir /data \
    && chown revenant /data

USER revenant
VOLUME /data
EXPOSE 8100
CMD ["uvicorn", "revenant_vault.main:app", "--host", "0.0.0.0", "--port", "8100"]
