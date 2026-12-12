# syntax=docker/dockerfile:1
# Dockerfile durci (C4) : multi-stage, image finale distroless, exécution non-root.

# ---------- Étape 1 : "builder" (pip et outils de build, jetée à la fin) ----------
FROM python:3.11-slim-bookworm AS builder
WORKDIR /build
COPY requirements.txt .
RUN grep -v -E '^(pytest|httpx|httpcore|iniconfig|pluggy|pygments|packaging)==' requirements.txt > requirements-prod.txt \
    && pip install --no-cache-dir --no-deps --target /install -r requirements-prod.txt

# ---------- Étape 2 : image finale minimale ----------
# Distroless : ni shell, ni gestionnaire de paquets, ni curl/wget/nc/vim.
# L'utilisateur 65532 (nonroot) exécute l'application sans privilèges root.
FROM gcr.io/distroless/python3-debian12:nonroot
WORKDIR /app
ENV PYTHONPATH=/install \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
COPY --from=builder /install /install
COPY app/ ./app/
USER 65532:65532
EXPOSE 8000
# L'ENTRYPOINT de l'image distroless est déjà l'interpréteur Python : on ne passe que ses arguments.
CMD ["-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
