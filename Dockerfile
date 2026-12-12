# syntax=docker/dockerfile:1
# Dockerfile durci (C4) : multi-stage, image finale distroless, exécution non-root.

# ---------- Étape 1 : "builder" (pip et outils de build, jetée à la fin) ----------
# Même version de Python que l'image finale : distroless Debian 13 embarque Python 3.13.
FROM python:3.13-slim-trixie AS builder

WORKDIR /build
COPY requirements.txt .

# On n'installe que les dépendances d'exécution : pytest, httpx et leurs dépendances
# exclusives (repérées grâce aux annotations "# via" de pip-compile) ne partent pas en prod.
RUN grep -v -E '^(pytest|httpx|httpcore|iniconfig|pluggy|pygments|packaging)==' requirements.txt > requirements-prod.txt \
    && pip install --no-cache-dir --no-deps --target /install -r requirements-prod.txt

# ---------- Étape 2 : image finale minimale ----------
# Distroless : ni shell, ni gestionnaire de paquets, ni curl/wget/nc/vim.
# Le tag ":nonroot" fait tourner le processus sous l'utilisateur 65532 (pas root).
# Debian 13 et non 12 : python3-debian12 n'est plus reconstruite par le projet distroless,
# ses paquets système ne reçoivent plus les correctifs Debian (48 CVE HIGH corrigeables au scan).
FROM gcr.io/distroless/python3-debian13:nonroot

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
