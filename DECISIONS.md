# 📑 Security Architecture Decisions & Triage Log (`payflow-insecure-api`)

**Auteurs :** ⟨Prénom NOM⟩ · Émile CERON

## 1. Secrets — Gitleaks, TruffleHog et révocation
* **Purge `git-filter-repo`** : `.env` (clés AWS, Stripe, Anthropic factice, `DATABASE_URL`) retiré de tout l'historique ; `JWT_SIGNING_KEY` et `STRIPE_WEBHOOK_SECRET` remplacés par `***REMOVED***` dans toutes les versions de `app/config.py`, désormais lus par `os.getenv`. Gitleaks sur **tous** les commits (`fetch-depth: 0`) : ❌ à l'ouverture de la PR #1 → ✅ 0 fuite après purge.
* **Preuve live** : webhook Discord jetable créé le ⟨date⟩, poussé sur une PR dédiée → TruffleHog `verified` ❌ (⟨lien du run⟩) → webhook supprimé → re-run : 0 verified ✅ (⟨lien du run⟩), PR fermée sans merge. **La révocation passe avant la purge** : un secret poussé vit déjà dans les clones, forks et refs de PR ; réécrire l'historique ne le rend pas secret à nouveau.
* **Allowlist** : `condition = "AND"` → ignorée seulement si c'est la valeur exacte `sk_test_51PayFlowUnitTestMockKey0…` **et** le fichier `tests/test_api.py`. Par fichier seul, une vraie fuite dans les tests passerait ; par valeur seule, une clé de même format ailleurs aussi. `useDefault = true` conserve les règles par défaut. TruffleHog épinglé par SHA (référence `@main` modifiable) et sans `--fail` répété (déjà ajouté par l'action).

## 2. SAST — Faux positif requalifié (`app/main.py`)
* **Corrigé** : SQLi (requête paramétrée `?`), injection de commande (plus de shell + liste blanche RFC 1123), YAML (`safe_load`) ; Semgrep : 6 alertes sur `app/main.py` → 0. Prouvé par `tests/test_security.py` (3 tests rouges sur l'ancien code, verts après).
* **Faux positif** : `GET /invoices/{invoice_id}/etag`, règle `python.lang.security.insecure-hash-algorithms-md5.insecure-hash-algorithm-md5` (CWE-327). **Source** `invoice_id` → requête paramétrée → **sink** `hashlib.md5` sur (id, montant, devise) issus de la base → **ETag public** de cache. Aucune propriété de sécurité ne repose sur MD5 (ni secret, ni signature, ni mot de passe) : une collision donnerait au pire un cache périmé. Le test de contrat CDN impose ce MD5 exact (32 hex) → `# nosemgrep` ciblé sur cette règle et cette ligne.

## 3. SCA — Direct vs transitif et atteignabilité
* **Cas concret** : `starlette` n'est pas déclaré, il est imposé par `fastapi==0.109.0` (en 0.35.1). Trivy ne lit que les lignes de `requirements.txt` : le scan initial a trouvé 28 CVE (12 HIGH) sur urllib3, python-multipart, jinja2, requests et pytest, mais **aucune sur starlette** (ex. CVE-2024-47874), invisible. Correctif : montée de `fastapi` (seul levier sur starlette, passée en 1.10.0) et `requirements.txt` généré par `pip-compile` qui fige les 29 paquets, avec `# via` pour tracer chaque transitive. Inversement, `urllib3` était déclaré alors qu'il ne sert qu'à `requests`.
* **Atteignabilité** : (1) le paquet est-il importé ? `app/` n'importe que `fastapi`, `pydantic`, `yaml` → jinja2, requests et urllib3 ne sont jamais chargés ; (2) la fonction vulnérable est-elle appelée ? la CVE starlette vise `Request.form()` (multipart), or aucun endpoint n'accepte de formulaire ; (3) l'entrée est-elle contrôlée par un attaquant sur un actif exposé ? Tout a quand même été mis à jour (l'atteignabilité change au prochain endpoint) : 0 CVE connue, `.trivyignore` sans exception active.

## 4. Conteneur — Avant / Après
| Métrique | `Dockerfile` initial | `Dockerfile` durci |
| :--- | :---: | :---: |
| **Taille de l'image** | ⟨…⟩ | ⟨…⟩ |
| **Utilisateur (`UID`)** | `root (0)` | `nonroot (65532)` |
| **Shell / `curl` / `wget` / `nc` / `vim`** | Présents | Absents (exit 127, vérifié en CI) |
| **CVE `HIGH`/`CRITICAL` corrigeables** | ⟨…⟩ | **0** (Quality Gate ✅) |

Multi-stage (builder `python:3.13-slim`, même Python que l'image finale), seules les dépendances d'exécution copiées, `.dockerignore` (`.git/`, `infra/`, `tests/`, `triage/`, `.env`). **Leçon** : la 1re version sur `distroless/python3-debian12` restait à **48 CVE HIGH** corrigeables (glibc, OpenSSL, expat, Python 3.11), car cette image n'est plus reconstruite par le projet distroless. Une image minimale doit aussi être **maintenue** → passage à `python3-debian13`.

## 5. Triage — Trivy réel vs mock (`triage/report_p0_p4.md`)
* **Mock** : P0 2 · P1 2 · P2 2 · P3 3 · P4 3. **Trivy réel (28 CVE)** : P0 0 · P1 0 · P2 12 · P3 16 · P4 0. Exemple : CVE-2024-24762 (python-multipart) est **P0** dans le mock (KEV, score 27) mais seulement **P2** dans le Trivy brut (score 6).
* **Limite du CVSS brut** : sans contexte d'actif, KEV ni atteignabilité, l'exploitabilité vaut ×1 → score maximal 3×3×1 = 9 (P2) : rien ne monte en P0, rien n'est clôturé en P4. Or xz (CVE-2024-3094, CVSS **10.0**) tombe en **P4** car non atteignable (×0), et starlette (CVSS 8.7) monte en **P0** car exploitée (KEV) sur l'API exposée.
