import os

APP_NAME = "PayFlow Merchant API (Intentionally Insecure Lab)"
APP_VERSION = "1.0.0"
DATABASE_PATH = os.getenv("PAYFLOW_DB_PATH", "/tmp/payflow.db")

# Secrets injectés à l'exécution par l'environnement (secret GitHub, Secret Kubernetes...),
# jamais écrits dans le code ni dans Git.
JWT_SIGNING_KEY = os.getenv("JWT_SIGNING_KEY")
STRIPE_WEBHOOK_SECRET = os.getenv("STRIPE_WEBHOOK_SECRET")
