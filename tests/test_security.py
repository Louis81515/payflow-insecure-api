"""Tests de non-régression sécurité (C2) : chaque attaque corrigée doit rester bloquée."""
from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_sql_injection_is_neutralized():
    # Avant correction, ce payload renvoyait TOUTES les transactions (3 au lieu de 0).
    response = client.get("/transactions/M-1001' OR '1'='1")
    assert response.status_code == 200
    assert response.json()["count"] == 0


def test_command_injection_is_rejected():
    response = client.get("/diagnostics/check-host", params={"host": "api.payflow.internal; id"})
    assert response.status_code == 400


def test_unsafe_yaml_tag_is_rejected():
    # Avant correction, yaml.Loader appelait builtins.dict() : la preuve qu'un tag Python
    # peut exécuter n'importe quelle fonction (os.system, subprocess...).
    payload = '!!python/object/apply:builtins.dict [[["pwned", true]]]'
    response = client.post("/webhooks/parse-config", json={"config_yaml": payload})
    assert response.status_code == 400
