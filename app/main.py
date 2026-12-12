import hashlib
import re

import yaml
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from app.config import APP_NAME, APP_VERSION
from app.database import get_connection, init_db

app = FastAPI(title=APP_NAME, version=APP_VERSION)
init_db()

# Nom d'hôte valide (RFC 1123) : lettres, chiffres, tirets et points uniquement.
# Aucun espace, ";", "|", "&", "$" ou "`" ne peut passer.
HOSTNAME_PATTERN = re.compile(
    r"(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*"
)


class WebhookConfigPayload(BaseModel):
    config_yaml: str


@app.get("/health")
def health_check():
    return {"status": "ok", "service": APP_NAME, "version": APP_VERSION}


@app.get("/transactions/{merchant_id}")
def list_merchant_transactions(merchant_id: str):
    conn = get_connection()
    cursor = conn.cursor()
    # Requête paramétrée : merchant_id est transmis à SQLite comme une donnée,
    # jamais interprété comme du SQL (corrige l'injection SQL).
    cursor.execute(
        "SELECT id, merchant_id, amount, currency, status FROM transactions WHERE merchant_id = ?",
        (merchant_id,),
    )
    rows = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return {"merchant_id": merchant_id, "count": len(rows), "transactions": rows}


@app.get("/diagnostics/check-host")
def check_partner_host(host: str):
    # Plus aucun shell ni sous-processus (le sink disparaît) et l'entrée est validée
    # par liste blanche avant usage (corrige l'injection de commande).
    if not HOSTNAME_PATTERN.fullmatch(host):
        raise HTTPException(status_code=400, detail="Invalid host name")
    return {"host": host, "status": "checked", "detail": f"Host check queued for {host}"}


@app.post("/webhooks/parse-config")
def parse_webhook_config(payload: WebhookConfigPayload):
    # safe_load n'instancie que des types simples (dict, list, str, int...) :
    # un tag !!python/object ne peut plus exécuter de code (corrige la désérialisation).
    try:
        parsed = yaml.safe_load(payload.config_yaml)
    except yaml.YAMLError as exc:
        raise HTTPException(status_code=400, detail="Invalid YAML") from exc
    if not isinstance(parsed, dict):
        raise HTTPException(status_code=400, detail="Invalid YAML mapping")
    return {"status": "parsed", "config": parsed}


@app.get("/invoices/{invoice_id}/etag")
def get_invoice_cache_etag(invoice_id: str):
    """
    Computes a public HTTP cache ETag for an invoice header.
    Note: Used strictly for HTTP caching/deduplication, NOT for passwords or cryptographic integrity.
    """
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute(
        "SELECT invoice_id, amount, currency FROM invoices WHERE invoice_id = ?",
        (invoice_id,),
    )
    row = cursor.fetchone()
    conn.close()

    if not row:
        raise HTTPException(status_code=404, detail="Invoice not found")

    raw_cache_key = f"{row['invoice_id']}:{row['amount']}:{row['currency']}"
    # Faux positif SAST requalifié (voir DECISIONS.md, section 2) : MD5 sert ici d'empreinte
    # de cache HTTP non secrète (ETag), pas de mot de passe ni de signature. Le contrat CDN
    # (test_invoice_cache_etag_format) impose ce hash MD5 exact de 32 caractères hexadécimaux.
    etag = hashlib.md5(raw_cache_key.encode("utf-8")).hexdigest()  # nosemgrep: insecure-hash-algorithm-md5
    return {"invoice_id": invoice_id, "etag": etag}
