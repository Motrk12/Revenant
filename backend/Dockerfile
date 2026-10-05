FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app
COPY pyproject.toml README.md alembic.ini docker-entrypoint.sh ./
COPY src ./src
RUN pip install . \
    && useradd --system --no-create-home revenant

USER revenant
EXPOSE 8000
# The entrypoint applies pending Alembic migrations, then hands off to the command below.
ENTRYPOINT ["sh", "/app/docker-entrypoint.sh"]
CMD ["uvicorn", "revenant_backend.main:app", "--host", "0.0.0.0", "--port", "8000"]
