# Rapport de priorisation des vulnérabilités (P0 à P4)

_Généré par `triage/prioritize.py` le 2026-12-12._

**Formule :** `Score = Contexte d'actif (1-3) × Sévérité CVSS (1-3) × Exploitabilité réelle (0-3)`

**Barème :** P0 ≥ 18 (< 24h) · P1 12-17 (7 j) · P2 6-11 (30 j) · P3 2-5 (90 j) · P4 0-1 (clôturé)

## 1. Synthèse comparative

| Priorité | SLA | Mock enrichi (`vuln_export.json`) | Trivy réel (`payflow-insecure-api`) |
|:---:|---|:---:|:---:|
| **P0** | < 24h | 2 | 0 |
| **P1** | 7 jours | 2 | 0 |
| **P2** | 30 jours | 2 | 12 |
| **P3** | 90 jours | 3 | 16 |
| **P4** | Clôturé | 3 | 0 |
| **Total** | | 12 | 28 |

## 2. Classement — Mock enrichi (`vuln_export.json`)

| # | CVE | Paquet | Version | Actif | Contexte | Sévérité (CVSS) | Exploitabilité | Calcul | Score | Priorité | SLA |
|---:|---|---|---|---|---|---|---|---|---:|:---:|---|
| 1 | CVE-2024-24762 | python-multipart | 0.0.6 | payflow-auth-gateway | INTERNET_FACING_CRITICAL | CRITICAL (9.1) | CISA_KEV_EXPLOITED | 3×3×3 | 27 | **P0** | < 24h |
| 2 | CVE-2024-47874 | starlette | 0.35.1 | payflow-insecure-api | INTERNET_FACING_CRITICAL | HIGH (8.7) | CISA_KEV_EXPLOITED | 3×2×3 | 18 | **P0** | < 24h |
| 3 | CVE-2024-37891 | urllib3 | 1.26.16 | payflow-backoffice-intranet | INTERNAL_SENSITIVE | CRITICAL (9.0) | PUBLIC_POC | 2×3×2 | 12 | **P1** | 7 jours |
| 4 | CVE-2024-34064 | jinja2 | 3.1.2 | payflow-insecure-api | INTERNET_FACING_CRITICAL | HIGH (7.5) | PUBLIC_POC | 3×2×2 | 12 | **P1** | 7 jours |
| 5 | CVE-2023-45803 | urllib3 | 1.26.16 | payflow-backoffice-intranet | INTERNAL_SENSITIVE | HIGH (7.1) | PUBLIC_POC | 2×2×2 | 8 | **P2** | 30 jours |
| 6 | CVE-2024-35195 | requests | 2.31.0 | payflow-insecure-api | INTERNET_FACING_CRITICAL | HIGH (7.4) | NO_KNOWN_EXPLOIT | 3×2×1 | 6 | **P2** | 30 jours |
| 7 | CVE-2024-22195 | jinja2 | 3.1.2 | payflow-billing-batch | INTERNAL_BATCH | HIGH (7.2) | PUBLIC_POC | 1×2×2 | 4 | **P3** | 90 jours |
| 8 | CVE-2024-53981 | python-multipart | 0.0.6 | payflow-backoffice-intranet | INTERNAL_SENSITIVE | MEDIUM (5.3) | PUBLIC_POC | 2×1×2 | 4 | **P3** | 90 jours |
| 9 | CVE-2023-43804 | urllib3 | 1.26.16 | payflow-billing-batch | INTERNAL_BATCH | HIGH (7.5) | NO_KNOWN_EXPLOIT | 1×2×1 | 2 | **P3** | 90 jours |
| 10 | CVE-2024-47081 | requests | 2.31.0 | payflow-billing-batch | INTERNAL_BATCH | LOW (3.7) | NO_KNOWN_EXPLOIT | 1×1×1 | 1 | **P4** | Clôturé |
| 11 | CVE-2024-3094 | xz-utils | 5.6.0 | payflow-insecure-api | INTERNET_FACING_CRITICAL | CRITICAL (10.0) | UNREACHABLE | 3×3×0 | 0 | **P4** | Clôturé |
| 12 | CVE-2023-35116 | jackson-databind | 2.14.0 | payflow-backoffice-intranet | INTERNAL_SENSITIVE | CRITICAL (9.8) | UNREACHABLE | 2×3×0 | 0 | **P4** | Clôturé |

## 3. Classement — Scan Trivy réel (`trivy_initial_report`)

Contexte d'actif fixé à `INTERNET_FACING_CRITICAL` (API exposée) et exploitabilité à `NO_KNOWN_EXPLOIT` : un scanner brut ne fournit pas ces informations.

| # | CVE | Paquet | Version | Contexte | Sévérité (CVSS) | Exploitabilité | Calcul | Score | Priorité | SLA |
|---:|---|---|---|---|---|---|---|---:|:---:|---|
| 1 | CVE-2023-43804 | urllib3 | 1.26.16 | INTERNET_FACING_CRITICAL | HIGH (8.1) | NO_KNOWN_EXPLOIT | 3×2×1 | 6 | **P2** | 30 jours |
| 2 | CVE-2026-97687 | urllib3 | 1.26.16 | INTERNET_FACING_CRITICAL | HIGH (8.1) | NO_KNOWN_EXPLOIT | 3×2×1 | 6 | **P2** | 30 jours |
| 3 | CVE-2024-24762 | python-multipart | 0.0.6 | INTERNET_FACING_CRITICAL | HIGH (7.5) | NO_KNOWN_EXPLOIT | 3×2×1 | 6 | **P2** | 30 jours |
| 4 | CVE-2024-53981 | python-multipart | 0.0.6 | INTERNET_FACING_CRITICAL | HIGH (7.5) | NO_KNOWN_EXPLOIT | 3×2×1 | 6 | **P2** | 30 jours |
| 5 | CVE-2026-24486 | python-multipart | 0.0.6 | INTERNET_FACING_CRITICAL | HIGH (7.5) | NO_KNOWN_EXPLOIT | 3×2×1 | 6 | **P2** | 30 jours |
| 6 | CVE-2026-42561 | python-multipart | 0.0.6 | INTERNET_FACING_CRITICAL | HIGH (7.5) | NO_KNOWN_EXPLOIT | 3×2×1 | 6 | **P2** | 30 jours |
| 7 | CVE-2026-53539 | python-multipart | 0.0.6 | INTERNET_FACING_CRITICAL | HIGH (7.5) | NO_KNOWN_EXPLOIT | 3×2×1 | 6 | **P2** | 30 jours |
| 8 | CVE-2025-66418 | urllib3 | 1.26.16 | INTERNET_FACING_CRITICAL | HIGH (7.5) | NO_KNOWN_EXPLOIT | 3×2×1 | 6 | **P2** | 30 jours |
| 9 | CVE-2025-66471 | urllib3 | 1.26.16 | INTERNET_FACING_CRITICAL | HIGH (7.5) | NO_KNOWN_EXPLOIT | 3×2×1 | 6 | **P2** | 30 jours |
| 10 | CVE-2026-21441 | urllib3 | 1.26.16 | INTERNET_FACING_CRITICAL | HIGH (7.5) | NO_KNOWN_EXPLOIT | 3×2×1 | 6 | **P2** | 30 jours |
| 11 | CVE-2026-97689 | urllib3 | 1.26.16 | INTERNET_FACING_CRITICAL | HIGH (7.5) | NO_KNOWN_EXPLOIT | 3×2×1 | 6 | **P2** | 30 jours |
| 12 | CVE-2026-44431 | urllib3 | 1.26.16 | INTERNET_FACING_CRITICAL | HIGH (5.3) | NO_KNOWN_EXPLOIT | 3×2×1 | 6 | **P2** | 30 jours |
| 13 | CVE-2024-56201 | jinja2 | 3.1.2 | INTERNET_FACING_CRITICAL | MEDIUM (8.8) | NO_KNOWN_EXPLOIT | 3×1×1 | 3 | **P3** | 90 jours |
| 14 | CVE-2025-27516 | jinja2 | 3.1.2 | INTERNET_FACING_CRITICAL | MEDIUM (8.8) | NO_KNOWN_EXPLOIT | 3×1×1 | 3 | **P3** | 90 jours |
| 15 | CVE-2024-56326 | jinja2 | 3.1.2 | INTERNET_FACING_CRITICAL | MEDIUM (7.8) | NO_KNOWN_EXPLOIT | 3×1×1 | 3 | **P3** | 90 jours |
| 16 | CVE-2025-71176 | pytest | 8.0.0 | INTERNET_FACING_CRITICAL | MEDIUM (6.8) | NO_KNOWN_EXPLOIT | 3×1×1 | 3 | **P3** | 90 jours |
| 17 | CVE-2024-37891 | urllib3 | 1.26.16 | INTERNET_FACING_CRITICAL | MEDIUM (6.5) | NO_KNOWN_EXPLOIT | 3×1×1 | 3 | **P3** | 90 jours |
| 18 | CVE-2024-22195 | jinja2 | 3.1.2 | INTERNET_FACING_CRITICAL | MEDIUM (6.1) | NO_KNOWN_EXPLOIT | 3×1×1 | 3 | **P3** | 90 jours |
| 19 | CVE-2025-50181 | urllib3 | 1.26.16 | INTERNET_FACING_CRITICAL | MEDIUM (6.1) | NO_KNOWN_EXPLOIT | 3×1×1 | 3 | **P3** | 90 jours |
| 20 | CVE-2024-35195 | requests | 2.31.0 | INTERNET_FACING_CRITICAL | MEDIUM (5.6) | NO_KNOWN_EXPLOIT | 3×1×1 | 3 | **P3** | 90 jours |
| 21 | CVE-2026-25645 | requests | 2.31.0 | INTERNET_FACING_CRITICAL | MEDIUM (5.5) | NO_KNOWN_EXPLOIT | 3×1×1 | 3 | **P3** | 90 jours |
| 22 | CVE-2024-34064 | jinja2 | 3.1.2 | INTERNET_FACING_CRITICAL | MEDIUM (5.4) | NO_KNOWN_EXPLOIT | 3×1×1 | 3 | **P3** | 90 jours |
| 23 | CVE-2026-40347 | python-multipart | 0.0.6 | INTERNET_FACING_CRITICAL | MEDIUM (5.3) | NO_KNOWN_EXPLOIT | 3×1×1 | 3 | **P3** | 90 jours |
| 24 | CVE-2026-53537 | python-multipart | 0.0.6 | INTERNET_FACING_CRITICAL | LOW (5.3) | NO_KNOWN_EXPLOIT | 3×1×1 | 3 | **P3** | 90 jours |
| 25 | CVE-2024-47081 | requests | 2.31.0 | INTERNET_FACING_CRITICAL | MEDIUM (5.3) | NO_KNOWN_EXPLOIT | 3×1×1 | 3 | **P3** | 90 jours |
| 26 | CVE-2023-45803 | urllib3 | 1.26.16 | INTERNET_FACING_CRITICAL | MEDIUM (4.2) | NO_KNOWN_EXPLOIT | 3×1×1 | 3 | **P3** | 90 jours |
| 27 | CVE-2026-53538 | python-multipart | 0.0.6 | INTERNET_FACING_CRITICAL | LOW (3.7) | NO_KNOWN_EXPLOIT | 3×1×1 | 3 | **P3** | 90 jours |
| 28 | CVE-2026-53540 | python-multipart | 0.0.6 | INTERNET_FACING_CRITICAL | LOW (3.7) | NO_KNOWN_EXPLOIT | 3×1×1 | 3 | **P3** | 90 jours |

## 4. Ce que le scanner brut ne sait pas

| Métadonnée | Mock enrichi | Trivy brut | Conséquence sur la priorité |
|---|---|---|---|
| Contexte d'actif | Exposé Internet / interne sensible / batch | Absent (même valeur pour tout) | Une faille sur un batch interne pèse autant que sur l'API publique |
| Exploitation active (CISA KEV) | Oui (`CISA_KEV_EXPLOITED` = ×3) | Absent | Une faille exploitée dans la nature n'est jamais escaladée en P0 |
| Atteignabilité (reachability) | Oui (`UNREACHABLE` = ×0) | Absent | Une faille non atteignable n'est jamais clôturée en P4, même avec un CVSS de 10 |
| Score CVSS | Oui | Oui | Seule donnée commune : insuffisante pour prioriser |

## 5. Constats

- **Trivy brut : scores entre 3 et 6.** Avec une exploitabilité neutre (×1), le maximum théorique est 3×3×1 = 9 : aucune alerte ne peut atteindre P0 ni P1, et aucune ne peut tomber en P4. Toutes se tassent en P2/P3, quel que soit le risque réel.
- **CVE-2024-3094 (xz-utils) : CVSS 10.0 mais P4.** Composant non atteignable : l'exploitabilité ×0 annule le score malgré la sévérité brute.
- **CVE-2023-35116 (jackson-databind) : CVSS 9.8 mais P4.** Composant non atteignable : l'exploitabilité ×0 annule le score malgré la sévérité brute.
- **CVE-2024-24762 (python-multipart) : P0** (CVSS 9.1, exploitée activement d'après le CISA KEV, sur un actif exposé).
- **CVE-2024-47874 (starlette) : P0** (CVSS 8.7, exploitée activement d'après le CISA KEV, sur un actif exposé).
- **CVE présentes dans les deux sources (même faille, priorité différente) :**
  - CVE-2024-24762 (python-multipart) : mock **P0** (score 27) vs Trivy **P2** (score 6)
  - CVE-2024-37891 (urllib3) : mock **P1** (score 12) vs Trivy **P3** (score 3)
  - CVE-2024-34064 (jinja2) : mock **P1** (score 12) vs Trivy **P3** (score 3)
  - CVE-2023-45803 (urllib3) : mock **P2** (score 8) vs Trivy **P3** (score 3)
  - CVE-2024-35195 (requests) : mock **P2** (score 6) vs Trivy **P3** (score 3)
  - CVE-2024-22195 (jinja2) : mock **P3** (score 4) vs Trivy **P3** (score 3)
  - CVE-2024-53981 (python-multipart) : mock **P3** (score 4) vs Trivy **P2** (score 6)
  - CVE-2023-43804 (urllib3) : mock **P3** (score 2) vs Trivy **P2** (score 6)
  - CVE-2024-47081 (requests) : mock **P4** (score 1) vs Trivy **P3** (score 3)
- **Alertes du mock sur payflow-insecure-api absentes du scan Trivy :**
  - CVE-2024-47874 (starlette 0.35.1) — Transitive dependency via fastapi==0.109.0 — Multipart DoS actively exploited.
  - CVE-2024-3094 (xz-utils 5.6.0) — SSH backdoor library present in base OS image, but sshd is never installed or executed in container.
  Trivy ne lit que les paquets écrits dans `requirements.txt` : une dépendance transitive non épinglée (ex. starlette, tirée par fastapi) et les paquets de l'OS de l'image sont invisibles pour un scan `fs`.
