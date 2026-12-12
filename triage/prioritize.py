#!/usr/bin/env python3
"""
PayFlow DevSecOps — Automated SCA Risk Triage Engine (P0 to P4)
Comparison: Enriched Mock Dataset vs. Real Trivy SCA Output

Objectives (Track 6):
1. Load the 12 enriched mock vulnerabilities from `triage/vuln_export.json`.
2. Parse your real Trivy SCA output (`triage/trivy_initial_report.json` generated via
   `trivy fs --format json --output triage/trivy_initial_report.json .`,
   or the SARIF file `triage/trivy_initial_report.sarif`).
3. Compute the risk score for every finding from both sources:
   Score = Asset_Context (1..3) * CVSS_Severity (1..3) * Real_Exploitability (0..3)
4. Classify each finding from P0 to P4 with its target SLA:
   - P0 (Score >= 18)  -> SLA < 24 Hours
   - P1 (Score 12..17) -> SLA 7 Days
   - P2 (Score 6..11)  -> SLA 30 Days
   - P3 (Score 2..5)   -> SLA 90 Days
   - P4 (Score 0..1)   -> Closed (False Positive / Unreachable)
5. Generate the comparative Markdown report `triage/report_p0_p4.md` containing:
   - Priority distribution comparison (Enriched Mock vs. Real Trivy SCA);
   - Ranked table for the Mock dataset (`vuln_export.json`);
   - Ranked table for your real Trivy SCA export.

Usage : python triage/prioritize.py
"""

import json
import re
import sys
from datetime import date
from pathlib import Path
from typing import Any, Dict, List

ASSET_CONTEXT_SCORES = {
    "INTERNET_FACING_CRITICAL": 3,
    "INTERNAL_SENSITIVE": 2,
    "INTERNAL_BATCH": 1,
}

SEVERITY_SCORES = {
    "CRITICAL": 3,
    "HIGH": 2,
    "MEDIUM": 1,
    "LOW": 1,
}

EXPLOITABILITY_SCORES = {
    "CISA_KEV_EXPLOITED": 3,
    "PUBLIC_POC": 2,
    "NO_KNOWN_EXPLOIT": 1,
    "UNREACHABLE": 0,
}

# Barème SLA : (score minimum, priorité, délai de traitement, action attendue)
PRIORITY_MATRIX = [
    (18, "P0", "< 24h", "Correctif ou mitigation d'urgence (astreinte), déploiement immédiat"),
    (12, "P1", "7 jours", "Correctif prioritaire dans le sprint en cours"),
    (6, "P2", "30 jours", "Correctif planifié dans le backlog de sécurité"),
    (2, "P3", "90 jours", "Mise à jour lors de la maintenance courante"),
    (0, "P4", "Clôturé", "Clôture documentée (non atteignable / faux positif) avec date de revue"),
]
PRIORITIES = [p for _, p, _, _ in PRIORITY_MATRIX]

TRIVY_DEFAULTS_NOTE = (
    "Contexte d'actif fixé à `INTERNET_FACING_CRITICAL` (API exposée) et exploitabilité à "
    "`NO_KNOWN_EXPLOIT` : un scanner brut ne fournit pas ces informations."
)

# (métadonnée, mock enrichi, Trivy brut, conséquence sur la priorité)
MISSING_METADATA = [
    ("Contexte d'actif", "Exposé Internet / interne sensible / batch", "Absent (même valeur pour tout)",
     "Une faille sur un batch interne pèse autant que sur l'API publique"),
    ("Exploitation active (CISA KEV)", "Oui (`CISA_KEV_EXPLOITED` = ×3)", "Absent",
     "Une faille exploitée dans la nature n'est jamais escaladée en P0"),
    ("Atteignabilité (reachability)", "Oui (`UNREACHABLE` = ×0)", "Absent",
     "Une faille non atteignable n'est jamais clôturée en P4, même avec un CVSS de 10"),
    ("Score CVSS", "Oui", "Oui", "Seule donnée commune : insuffisante pour prioriser"),
]

BASE_DIR = Path(__file__).parent
MOCK_INPUT_FILE = BASE_DIR / "vuln_export.json"
TRIVY_JSON_FILE = BASE_DIR / "trivy_initial_report.json"
TRIVY_SARIF_FILE = BASE_DIR / "trivy_initial_report.sarif"
OUTPUT_REPORT = BASE_DIR / "report_p0_p4.md"


def load_mock_vulnerabilities(path: Path) -> List[Dict[str, Any]]:
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def _best_cvss_v3(cvss: Dict[str, Any]) -> float:
    """Score CVSS v3 le plus fiable : NVD, puis GHSA, puis n'importe quelle source."""
    for source in ("nvd", "ghsa"):
        score = (cvss.get(source) or {}).get("V3Score")
        if score is not None:
            return float(score)
    for data in cvss.values():
        if isinstance(data, dict) and data.get("V3Score") is not None:
            return float(data["V3Score"])
    return 0.0


def _severity_from_cvss(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def _normalize(
    cve_id: str,
    package: str,
    version: str,
    severity: str,
    cvss_score: float,
    fixed_version: str,
    target: str,
    default_asset: str,
    default_context: str,
) -> Dict[str, Any]:
    """Même schéma que vuln_export.json, pour passer dans le même moteur de score."""
    return {
        "cve_id": cve_id,
        "package": package,
        "installed_version": version,
        "fixed_version": fixed_version or "-",
        "severity": (severity or "UNKNOWN").upper(),
        "cvss_score": cvss_score,
        "asset_name": default_asset,
        "asset_context": default_context,
        # Un scanner brut ne sait rien de l'exploitation réelle : valeur neutre par défaut.
        "exploitability": "NO_KNOWN_EXPLOIT",
        "notes": f"Trivy brut ({target}) — aucune donnée KEV / reachability / contexte d'actif",
    }


def _parse_trivy_json(path: Path, default_asset: str, default_context: str) -> List[Dict[str, Any]]:
    with path.open("r", encoding="utf-8") as f:
        report = json.load(f)

    findings: Dict[tuple, Dict[str, Any]] = {}
    for result in report.get("Results") or []:
        for vuln in result.get("Vulnerabilities") or []:
            key = (vuln.get("VulnerabilityID"), vuln.get("PkgName"), vuln.get("InstalledVersion"))
            if key in findings:  # même CVE vue dans plusieurs fichiers : une seule ligne
                continue
            findings[key] = _normalize(
                cve_id=vuln.get("VulnerabilityID", "?"),
                package=vuln.get("PkgName", "?"),
                version=vuln.get("InstalledVersion", "?"),
                severity=vuln.get("Severity", "UNKNOWN"),
                cvss_score=_best_cvss_v3(vuln.get("CVSS") or {}),
                fixed_version=vuln.get("FixedVersion", ""),
                target=result.get("Target", "?"),
                default_asset=default_asset,
                default_context=default_context,
            )
    return list(findings.values())


def _parse_trivy_sarif(path: Path, default_asset: str, default_context: str) -> List[Dict[str, Any]]:
    with path.open("r", encoding="utf-8") as f:
        sarif = json.load(f)

    findings: Dict[tuple, Dict[str, Any]] = {}
    for run in sarif.get("runs") or []:
        rules = {r.get("id"): r for r in (run.get("tool", {}).get("driver", {}).get("rules") or [])}
        for res in run.get("results") or []:
            rule_id = res.get("ruleId", "?")
            rule = rules.get(rule_id, {})
            text = (res.get("message") or {}).get("text", "")
            # Trivy écrit "Package: x / Installed Version: y / Severity: z / Fixed Version: w" dans le message
            fields = dict(re.findall(r"^\s*([A-Za-z ]+):\s*(.+?)\s*$", text, flags=re.M))
            props = rule.get("properties") or {}
            score = float(props.get("security-severity") or 0)
            tags = [t.upper() for t in props.get("tags") or []]
            severity = fields.get("Severity") or next(
                (t for t in tags if t in SEVERITY_SCORES), _severity_from_cvss(score)
            )
            key = (rule_id, fields.get("Package"), fields.get("Installed Version"))
            if key in findings:
                continue
            location = ((res.get("locations") or [{}])[0].get("physicalLocation") or {})
            findings[key] = _normalize(
                cve_id=rule_id,
                package=fields.get("Package", "?"),
                version=fields.get("Installed Version", "?"),
                severity=severity,
                cvss_score=score,
                fixed_version=fields.get("Fixed Version", ""),
                target=(location.get("artifactLocation") or {}).get("uri", "?"),
                default_asset=default_asset,
                default_context=default_context,
            )
    return list(findings.values())


def parse_trivy_report(
    trivy_json_path: Path,
    trivy_sarif_path: Path,
    default_asset: str = "payflow-insecure-api",
    default_context: str = "INTERNET_FACING_CRITICAL",
) -> List[Dict[str, Any]]:
    """
    Lit le rapport Trivy réel du C3 (JSON en priorité, sinon SARIF) et renvoie une liste
    au même schéma que vuln_export.json. Faute de métadonnées, chaque alerte reçoit le
    contexte d'actif par défaut et l'exploitabilité "NO_KNOWN_EXPLOIT".
    """
    if trivy_json_path.exists():
        return _parse_trivy_json(trivy_json_path, default_asset, default_context)
    if trivy_sarif_path.exists():
        return _parse_trivy_sarif(trivy_sarif_path, default_asset, default_context)
    raise FileNotFoundError(
        f"Aucun rapport Trivy trouvé ({trivy_json_path.name} ou {trivy_sarif_path.name}). "
        "Récupérez l'artefact 'trivy-fs-reports' du workflow trivy-fs.yml lancé sur le "
        "requirements.txt vulnérable et copiez-le dans triage/."
    )


def evaluate_vulnerability(vuln: Dict[str, Any]) -> Dict[str, Any]:
    """
    Score = Contexte d'actif (1..3) x Sévérité CVSS (1..3) x Exploitabilité réelle (0..3),
    puis priorité P0..P4, SLA et action selon la matrice de risque.
    Une valeur inconnue est signalée et traitée prudemment (contexte et sévérité au
    maximum, exploitabilité neutre), pour ne jamais sous-estimer un risque par erreur.
    """
    warnings = []
    ctx = vuln.get("asset_context", "")
    sev = str(vuln.get("severity", "")).upper()
    exp = vuln.get("exploitability", "")

    ctx_score = ASSET_CONTEXT_SCORES.get(ctx)
    if ctx_score is None:
        ctx_score = max(ASSET_CONTEXT_SCORES.values())
        warnings.append(f"contexte inconnu '{ctx}'")
    sev_score = SEVERITY_SCORES.get(sev)
    if sev_score is None:
        sev_score = max(SEVERITY_SCORES.values())
        warnings.append(f"sévérité inconnue '{sev}'")
    exp_score = EXPLOITABILITY_SCORES.get(exp)
    if exp_score is None:
        exp_score = EXPLOITABILITY_SCORES["NO_KNOWN_EXPLOIT"]
        warnings.append(f"exploitabilité inconnue '{exp}'")

    total_score = ctx_score * sev_score * exp_score
    for minimum, priority, sla, action in PRIORITY_MATRIX:
        if total_score >= minimum:
            break

    return {
        **vuln,
        "cvss_score": float(vuln.get("cvss_score") or 0.0),
        "ctx_score": ctx_score,
        "sev_score": sev_score,
        "exp_score": exp_score,
        "score": total_score,
        "priority": priority,
        "sla": sla,
        "action": action,
        "warnings": warnings,
    }


def _count_by_priority(results: List[Dict[str, Any]]) -> Dict[str, int]:
    counts = {p: 0 for p in PRIORITIES}
    for r in results:
        counts[r["priority"]] += 1
    return counts


def _ranking_table(results: List[Dict[str, Any]], with_asset: bool) -> List[str]:
    if not results:
        return ["_Aucune vulnérabilité dans cette source._", ""]
    header = "| # | CVE | Paquet | Version | Actif | Contexte | Sévérité (CVSS) | Exploitabilité | Calcul | Score | Priorité | SLA |"
    sep = "|---:|---|---|---|---|---|---|---|---|---:|:---:|---|"
    if not with_asset:
        header = header.replace(" Actif |", "")
        sep = sep.replace("|---|---|---|---|---|---|---|", "|---|---|---|---|---|---|", 1)
    lines = [header, sep]
    for i, r in enumerate(results, start=1):
        cells = [
            str(i),
            r["cve_id"],
            r["package"],
            r["installed_version"],
        ]
        if with_asset:
            cells.append(r["asset_name"])
        cells += [
            r["asset_context"],
            f"{r['severity']} ({r['cvss_score']:.1f})" if r["cvss_score"] else f"{r['severity']} (n/a)",
            r["exploitability"],
            f"{r['ctx_score']}×{r['sev_score']}×{r['exp_score']}",
            str(r["score"]),
            f"**{r['priority']}**",
            r["sla"],
        ]
        lines.append("| " + " | ".join(cells) + " |")
    lines.append("")
    return lines


def generate_markdown_report(
    mock_results: List[Dict[str, Any]],
    trivy_results: List[Dict[str, Any]],
    output_path: Path,
) -> None:
    """
    Génère triage/report_p0_p4.md : synthèse comparative, classement du mock enrichi,
    classement du scan Trivy réel, tableau des métadonnées manquantes et constats.
    """
    mock_counts = _count_by_priority(mock_results)
    trivy_counts = _count_by_priority(trivy_results)
    sla_by_priority = {p: sla for _, p, sla, _ in PRIORITY_MATRIX}

    lines: List[str] = [
        "# Rapport de priorisation des vulnérabilités (P0 à P4)",
        "",
        f"_Généré par `triage/prioritize.py` le {date.today().isoformat()}._",
        "",
        "**Formule :** `Score = Contexte d'actif (1-3) × Sévérité CVSS (1-3) × Exploitabilité réelle (0-3)`",
        "",
        "**Barème :** P0 ≥ 18 (< 24h) · P1 12-17 (7 j) · P2 6-11 (30 j) · P3 2-5 (90 j) · P4 0-1 (clôturé)",
        "",
        "## 1. Synthèse comparative",
        "",
        "| Priorité | SLA | Mock enrichi (`vuln_export.json`) | Trivy réel (`payflow-insecure-api`) |",
        "|:---:|---|:---:|:---:|",
    ]
    for p in PRIORITIES:
        lines.append(f"| **{p}** | {sla_by_priority[p]} | {mock_counts[p]} | {trivy_counts[p]} |")
    lines += [
        f"| **Total** | | {len(mock_results)} | {len(trivy_results)} |",
        "",
        "## 2. Classement — Mock enrichi (`vuln_export.json`)",
        "",
    ]
    lines += _ranking_table(mock_results, with_asset=True)
    lines += [
        "## 3. Classement — Scan Trivy réel (`trivy_initial_report`)",
        "",
        TRIVY_DEFAULTS_NOTE,
        "",
    ]
    lines += _ranking_table(trivy_results, with_asset=False)

    lines += [
        "## 4. Ce que le scanner brut ne sait pas",
        "",
        "| Métadonnée | Mock enrichi | Trivy brut | Conséquence sur la priorité |",
        "|---|---|---|---|",
    ]
    lines += [f"| {meta} | {mock} | {raw} | {impact} |" for meta, mock, raw, impact in MISSING_METADATA]
    lines += [
        "",
        "## 5. Constats",
        "",
    ]

    if trivy_results:
        top = max(r["score"] for r in trivy_results)
        low = min(r["score"] for r in trivy_results)
        lines.append(
            f"- **Trivy brut : scores entre {low} et {top}.** Avec une exploitabilité neutre (×1), le "
            "maximum théorique est 3×3×1 = 9 : aucune alerte ne peut atteindre P0 ni P1, et aucune "
            "ne peut tomber en P4. Toutes se tassent en P2/P3, quel que soit le risque réel."
        )
    unreachable = [r for r in mock_results if r["exploitability"] == "UNREACHABLE"]
    for r in unreachable:
        lines.append(
            f"- **{r['cve_id']} ({r['package']}) : CVSS {r['cvss_score']:.1f} mais {r['priority']}.** "
            "Composant non atteignable : l'exploitabilité ×0 annule le score malgré la sévérité brute."
        )
    kev = [r for r in mock_results if r["exploitability"] == "CISA_KEV_EXPLOITED"]
    for r in kev:
        lines.append(
            f"- **{r['cve_id']} ({r['package']}) : {r['priority']}** (CVSS {r['cvss_score']:.1f}, "
            "exploitée activement d'après le CISA KEV, sur un actif exposé)."
        )

    trivy_ids = {r["cve_id"] for r in trivy_results}
    common = [r for r in mock_results if r["cve_id"] in trivy_ids]
    missing = [r for r in mock_results if r["cve_id"] not in trivy_ids and r["asset_name"] == "payflow-insecure-api"]
    if common:
        lines.append("- **CVE présentes dans les deux sources (même faille, priorité différente) :**")
        trivy_by_id = {r["cve_id"]: r for r in trivy_results}
        for r in common:
            t = trivy_by_id[r["cve_id"]]
            lines.append(
                f"  - {r['cve_id']} ({r['package']}) : mock **{r['priority']}** (score {r['score']}) "
                f"vs Trivy **{t['priority']}** (score {t['score']})"
            )
    if missing and trivy_results:
        lines.append("- **Alertes du mock sur payflow-insecure-api absentes du scan Trivy :**")
        for r in missing:
            lines.append(f"  - {r['cve_id']} ({r['package']} {r['installed_version']}) — {r['notes']}")
        lines.append(
            "  Trivy ne lit que les paquets écrits dans `requirements.txt` : une dépendance "
            "transitive non épinglée (ex. starlette, tirée par fastapi) et les paquets de l'OS "
            "de l'image sont invisibles pour un scan `fs`."
        )
    warn = [r for r in mock_results + trivy_results if r["warnings"]]
    if warn:
        lines.append("- **Valeurs inconnues traitées prudemment :** " + ", ".join(
            f"{r['cve_id']} ({'; '.join(r['warnings'])})" for r in warn))
    lines.append("")

    output_path.write_text("\n".join(lines), encoding="utf-8")


def main() -> None:
    mock_raw = load_mock_vulnerabilities(MOCK_INPUT_FILE)
    mock_results = [evaluate_vulnerability(v) for v in mock_raw]
    mock_results.sort(key=lambda r: (r["score"], r.get("cvss_score", 0)), reverse=True)

    try:
        trivy_raw = parse_trivy_report(TRIVY_JSON_FILE, TRIVY_SARIF_FILE)
    except FileNotFoundError as exc:
        sys.exit(f"[Erreur] {exc}")
    trivy_results = [evaluate_vulnerability(v) for v in trivy_raw]
    trivy_results.sort(key=lambda r: (r["score"], r.get("cvss_score", 0)), reverse=True)

    print(f"\n[Mock]  {len(mock_results)} vulnerabilities triaged.")
    print(f"[Trivy] {len(trivy_results)} real SCA vulnerabilities triaged.")
    for label, results in (("Mock", mock_results), ("Trivy", trivy_results)):
        counts = _count_by_priority(results)
        print(f"        {label:<5} " + "  ".join(f"{p}={counts[p]}" for p in PRIORITIES))

    generate_markdown_report(mock_results, trivy_results, OUTPUT_REPORT)
    print(f"\nComparative report generated successfully: {OUTPUT_REPORT}")


if __name__ == "__main__":
    main()
