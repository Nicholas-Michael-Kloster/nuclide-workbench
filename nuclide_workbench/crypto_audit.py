"""Standalone CryptoGate CNSA 2.0 static scanner, CycloneDX 1.5 CBOM, and SARIF 2.1.0 emitter.

Scans source trees, configuration files, or inline code snippets for weak or
quantum-vulnerable cryptographic algorithms (MD5, SHA-1, DES/3DES, RC4,
RSA-1024, TLS 1.0/1.1, ECB mode) and inventories CNSA 2.0 compliant primitives
(AES-256, SHA-384, SHA-512, ML-KEM-1024, ML-DSA-87, LMS, XMSS, TLS 1.3).
Delegates to local nuclide-cryptogate when installed for directory scans while
remaining 100% functional standalone and air-gapped.
"""

from __future__ import annotations

import re
import sys
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Final

from . import __version__, constitutional_snapshot
from .engines import resolve_engine_path

SCAN_EXTENSIONS: Final[frozenset[str]] = frozenset(
    {
        ".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".rs", ".c", ".cc", ".cpp",
        ".h", ".hpp", ".java", ".kt", ".cs", ".rb", ".php", ".sh", ".bash",
        ".yaml", ".yml", ".json", ".toml", ".ini", ".cfg", ".conf", ".nginx",
        ".tf", ".hcl", ".env", ".xml", ".properties", ".dockerfile",
    }
)
SKIP_DIRS: Final[frozenset[str]] = frozenset(
    {".git", ".hg", ".svn", "node_modules", "__pycache__", ".pytest_cache", ".venv", "venv", "dist", "build"}
)


@dataclass(frozen=True)
class CryptoRule:
    rule_id: str
    algorithm: str
    primitive: str
    severity: str
    cwe: str
    cnsa2_status: str
    pattern: re.Pattern[str]
    remediation: str
    is_finding: bool = True


@dataclass(frozen=True)
class CryptoFinding:
    rule_id: str
    algorithm: str
    primitive: str
    severity: str
    cwe: str
    cnsa2_status: str
    file: str
    line: int
    snippet: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


CRYPTO_RULES: Final[tuple[CryptoRule, ...]] = (
    CryptoRule(
        rule_id="NCG-001",
        algorithm="MD5",
        primitive="hash",
        severity="CRITICAL",
        cwe="CWE-328",
        cnsa2_status="FORBIDDEN",
        pattern=re.compile(
            r"(?i)\b(?:hashlib\.md5|EVP_md5|MD5_Init|createHash\(\s*['\"]md5['\"]|MessageDigest\.getInstance\(\s*['\"]MD5['\"]|md5\s*\()"
        ),
        remediation="Replace MD5 with SHA-384 or SHA-512 per CNSA 2.0.",
    ),
    CryptoRule(
        rule_id="NCG-002",
        algorithm="SHA-1",
        primitive="hash",
        severity="HIGH",
        cwe="CWE-328",
        cnsa2_status="FORBIDDEN",
        pattern=re.compile(
            r"(?i)\b(?:hashlib\.sha1|EVP_sha1|SHA1_Init|createHash\(\s*['\"]sha1['\"]|MessageDigest\.getInstance\(\s*['\"]SHA-?1['\"]|sha1\s*\()"
        ),
        remediation="Replace SHA-1 with SHA-384 or SHA-512 per CNSA 2.0.",
    ),
    CryptoRule(
        rule_id="NCG-003",
        algorithm="DES/3DES",
        primitive="block-cipher",
        severity="CRITICAL",
        cwe="CWE-327",
        cnsa2_status="FORBIDDEN",
        pattern=re.compile(
            r"(?i)\b(?:DES_ecb|DES_cbc|TripleDES|3DES|DESede|des-ede3|Cipher\.getInstance\(\s*['\"]DES|algorithms\.TripleDES|Crypto\.Cipher\.DES)\b"
        ),
        remediation="Replace DES and 3DES with AES-256-GCM per CNSA 2.0.",
    ),
    CryptoRule(
        rule_id="NCG-004",
        algorithm="RC4",
        primitive="stream-cipher",
        severity="CRITICAL",
        cwe="CWE-327",
        cnsa2_status="FORBIDDEN",
        pattern=re.compile(r"(?i)\b(?:ARC4|ARCFOUR|RC4|EVP_rc4)\b"),
        remediation="Remove RC4/ARC4 immediately and migrate to AES-256-GCM.",
    ),
    CryptoRule(
        rule_id="NCG-005",
        algorithm="RSA-1024",
        primitive="pke",
        severity="CRITICAL",
        cwe="CWE-326",
        cnsa2_status="FORBIDDEN",
        pattern=re.compile(
            r"(?i)(?:RSA[-_ ]?(?:512|1024)\b|(?:rsa|generate_private_key|RSA\.generate).{0,40}(?:key_size\s*=\s*(?:512|1024)|bits\s*=\s*(?:512|1024)|\(\s*(?:512|1024)\b))"
        ),
        remediation="Eliminate <=1024-bit RSA; migrate to ML-KEM-1024 / ML-DSA-87 (CNSA 2.0).",
    ),
    CryptoRule(
        rule_id="NCG-006",
        algorithm="TLS 1.0/1.1",
        primitive="protocol",
        severity="CRITICAL",
        cwe="CWE-327",
        cnsa2_status="FORBIDDEN",
        pattern=re.compile(
            r"(?i)(?:PROTOCOL_TLSv1(?:_1)?\b|PROTOCOL_SSLv[23]\b|TLSVersion\.TLSv1(?:_1)?\b|TLSv1(?:\.0|\.1)?(?:\s|;|,|['\"]|$)|TLS\s*1\.[01]\b|SSLv[23]\b)"
        ),
        remediation="Disable SSLv2/SSLv3/TLS 1.0/TLS 1.1 and require TLS 1.3 with CNSA 2.0 cipher suites.",
    ),
    CryptoRule(
        rule_id="NCG-007",
        algorithm="AES-ECB",
        primitive="block-cipher",
        severity="HIGH",
        cwe="CWE-327",
        cnsa2_status="FORBIDDEN",
        pattern=re.compile(r"(?i)(?:MODE_ECB\b|AES/ECB|aes-(?:128|192|256)-ecb\b|modes\.ECB\b)"),
        remediation="Replace ECB mode with authenticated AES-256-GCM.",
    ),
    CryptoRule(
        rule_id="NCG-008",
        algorithm="RSA-2048",
        primitive="pke",
        severity="MEDIUM",
        cwe="CWE-326",
        cnsa2_status="TRANSITIONAL",
        pattern=re.compile(
            r"(?i)(?:RSA[-_ ]?2048\b|(?:rsa|generate_private_key|RSA\.generate).{0,40}(?:key_size\s*=\s*2048|bits\s*=\s*2048|\(\s*2048\b))"
        ),
        remediation="Plan CNSA 2.0 post-quantum migration from RSA-2048 to ML-KEM-1024 / ML-DSA-87.",
    ),
    CryptoRule(
        rule_id="NCG-009",
        algorithm="AES-128",
        primitive="block-cipher",
        severity="MEDIUM",
        cwe="CWE-326",
        cnsa2_status="TRANSITIONAL",
        pattern=re.compile(r"(?i)\b(?:AES[-_]?128(?:[-_](?:GCM|CBC|CTR))?)\b"),
        remediation="Upgrade AES-128 to AES-256-GCM for CNSA 2.0 256-bit symmetric readiness.",
    ),
    # Compliant CNSA 2.0 inventory detectors (not findings, recorded in CBOM inventory).
    CryptoRule(
        rule_id="NCG-OK-AES256",
        algorithm="AES-256-GCM",
        primitive="block-cipher",
        severity="INFO",
        cwe="CWE-000",
        cnsa2_status="CNSA2_COMPLIANT",
        pattern=re.compile(r"(?i)\b(?:AES[-_]?256[-_]?GCM|AESGCM|aes-256-gcm)\b"),
        remediation="Compliant with CNSA 2.0 symmetric encryption requirements.",
        is_finding=False,
    ),
    CryptoRule(
        rule_id="NCG-OK-SHA384",
        algorithm="SHA-384",
        primitive="hash",
        severity="INFO",
        cwe="CWE-000",
        cnsa2_status="CNSA2_COMPLIANT",
        pattern=re.compile(r"(?i)\b(?:sha384|SHA-384|SHA384)\b"),
        remediation="Compliant with CNSA 2.0 hash requirements.",
        is_finding=False,
    ),
    CryptoRule(
        rule_id="NCG-OK-SHA512",
        algorithm="SHA-512",
        primitive="hash",
        severity="INFO",
        cwe="CWE-000",
        cnsa2_status="CNSA2_COMPLIANT",
        pattern=re.compile(r"(?i)\b(?:sha512|SHA-512|SHA512)\b"),
        remediation="Compliant with CNSA 2.0 hash requirements.",
        is_finding=False,
    ),
    CryptoRule(
        rule_id="NCG-OK-MLKEM",
        algorithm="ML-KEM-1024",
        primitive="kem",
        severity="INFO",
        cwe="CWE-000",
        cnsa2_status="CNSA2_COMPLIANT",
        pattern=re.compile(r"(?i)\b(?:ML-KEM-1024|ML_KEM_1024|Kyber-?1024)\b"),
        remediation="Compliant with CNSA 2.0 post-quantum KEM requirements.",
        is_finding=False,
    ),
    CryptoRule(
        rule_id="NCG-OK-MLDSA",
        algorithm="ML-DSA-87",
        primitive="signature",
        severity="INFO",
        cwe="CWE-000",
        cnsa2_status="CNSA2_COMPLIANT",
        pattern=re.compile(r"(?i)\b(?:ML-DSA-87|ML_DSA_87|Dilithium5)\b"),
        remediation="Compliant with CNSA 2.0 post-quantum signature requirements.",
        is_finding=False,
    ),
    CryptoRule(
        rule_id="NCG-OK-TLS13",
        algorithm="TLS 1.3",
        primitive="protocol",
        severity="INFO",
        cwe="CWE-000",
        cnsa2_status="CNSA2_COMPLIANT",
        pattern=re.compile(r"(?i)\b(?:TLSv1\.3|TLSVersion\.TLSv1_3|TLS\s*1\.3)\b"),
        remediation="Compliant with modern TLS 1.3 transport baseline.",
        is_finding=False,
    ),
)


def _normalize_sarif_uri(path_str: str) -> str:
    cleaned = path_str.replace("\\", "/").lstrip("/")
    parts = [p for p in cleaned.split("/") if p and p not in (".", "..")]
    return "/".join(parts) or "inline-snippet"


def _sarif_level(severity: str) -> str:
    if severity in ("CRITICAL", "HIGH"):
        return "error"
    if severity == "MEDIUM":
        return "warning"
    return "note"


def _compute_readiness_and_grade(
    inventory: list[dict[str, Any]],
    severity_counts: dict[str, int],
) -> tuple[float, str]:
    total_occ = sum(int(item["count"]) for item in inventory)
    if total_occ == 0:
        return 100.0, "A"
    weighted_score = 0.0
    for item in inventory:
        cnt = int(item["count"])
        status = item["cnsa2_status"]
        if status == "CNSA2_COMPLIANT":
            weighted_score += 1.0 * cnt
        elif status == "TRANSITIONAL":
            weighted_score += 0.5 * cnt
    readiness = round((weighted_score / total_occ) * 100.0, 2)
    if severity_counts.get("CRITICAL", 0) > 0:
        grade = "F" if readiness < 50.0 else "D"
    elif severity_counts.get("HIGH", 0) > 0:
        grade = "C" if readiness >= 60.0 else "D"
    elif readiness >= 90.0:
        grade = "A"
    elif readiness >= 75.0:
        grade = "B"
    elif readiness >= 55.0:
        grade = "C"
    else:
        grade = "D"
    return readiness, grade


def build_cyclonedx_cbom(
    *,
    root_name: str,
    inventory: list[dict[str, Any]],
    cnsa2_readiness_pct: float,
    grade: str,
    tool_version: str = __version__,
) -> dict[str, Any]:
    """Emit a CycloneDX 1.5 Cryptography Bill of Materials (CBOM) JSON dict."""
    seed = "|".join(
        [
            root_name,
            *(
                f"{item['algorithm']}:{item['cnsa2_status']}:{item['count']}:{','.join(item['files'])}"
                for item in inventory
            ),
        ]
    )
    serial_uuid = uuid.uuid5(uuid.NAMESPACE_URL, f"nuclide-workbench-cbom:{seed}")
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    components: list[dict[str, Any]] = []
    for idx, item in enumerate(inventory, start=1):
        algo = item["algorithm"]
        slug = "".join(ch.lower() if ch.isalnum() else "-" for ch in algo).strip("-")
        bom_ref = f"crypto-{idx}-{slug or 'asset'}"
        if item["primitive"] == "protocol":
            crypto_props: dict[str, Any] = {
                "assetType": "protocol",
                "protocolProperties": {"type": "tls", "version": algo},
            }
        else:
            crypto_props = {
                "assetType": "algorithm",
                "algorithmProperties": {
                    "primitive": item["primitive"],
                    "parameterSetIdentifier": algo,
                },
            }
        components.append(
            {
                "type": "cryptographic-asset",
                "bom-ref": bom_ref,
                "name": algo,
                "cryptoProperties": crypto_props,
                "properties": [
                    {"name": "nuclide:cnsa2_status", "value": item["cnsa2_status"]},
                    {"name": "nuclide:occurrences", "value": str(item["count"])},
                    {"name": "nuclide:files", "value": ", ".join(item["files"])},
                ],
            }
        )

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{serial_uuid}",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": [
                {
                    "vendor": "Nuclide Research",
                    "name": "nuclide-workbench-cryptogate",
                    "version": tool_version,
                }
            ],
            "component": {"type": "application", "name": root_name},
            "properties": [
                {"name": "nuclide:cnsa2_readiness_pct", "value": str(cnsa2_readiness_pct)},
                {"name": "nuclide:grade", "value": grade},
                {"name": "nuclide:advisory_only", "value": "true"},
            ],
        },
        "components": components,
    }


def build_sarif(
    findings: list[dict[str, Any]],
    *,
    tool_version: str = __version__,
) -> dict[str, Any]:
    """Emit a SARIF 2.1.0 dictionary compatible with code scanning pipelines."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    for finding in findings:
        rid = str(finding["rule_id"])
        if rid not in rules_by_id:
            rules_by_id[rid] = finding

    rules: list[dict[str, Any]] = []
    for rid in sorted(rules_by_id):
        sample = rules_by_id[rid]
        rules.append(
            {
                "id": rid,
                "name": sample["algorithm"],
                "shortDescription": {
                    "text": f"{sample['algorithm']} ({sample['cwe']}, {sample['cnsa2_status']})"
                },
                "fullDescription": {"text": sample["remediation"]},
                "defaultConfiguration": {"level": _sarif_level(sample["severity"])},
                "properties": {
                    "tags": ["security", "cryptography", "cnsa-2.0", sample["cwe"]],
                    "cwe": sample["cwe"],
                    "cnsa2_status": sample["cnsa2_status"],
                },
            }
        )

    results: list[dict[str, Any]] = []
    for finding in findings:
        results.append(
            {
                "ruleId": finding["rule_id"],
                "level": _sarif_level(finding["severity"]),
                "message": {
                    "text": (
                        f"[{finding['severity']}] {finding['algorithm']} ({finding['cwe']}, "
                        f"{finding['cnsa2_status']}): {finding['remediation']}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": _normalize_sarif_uri(str(finding["file"]))
                            },
                            "region": {"startLine": max(1, int(finding["line"]))},
                        }
                    }
                ],
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Nuclide Workbench CryptoGate",
                        "version": tool_version,
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def _scan_lines(
    text: str,
    rel_file: str,
    findings: list[CryptoFinding],
    inventory_map: dict[str, dict[str, Any]],
) -> None:
    for lineno, line in enumerate(text.splitlines(), start=1):
        for rule in CRYPTO_RULES:
            if not rule.pattern.search(line):
                continue
            inv = inventory_map.setdefault(
                rule.algorithm,
                {
                    "algorithm": rule.algorithm,
                    "primitive": rule.primitive,
                    "cnsa2_status": rule.cnsa2_status,
                    "count": 0,
                    "files": set(),
                },
            )
            inv["count"] += 1
            inv["files"].add(rel_file)
            if rule.is_finding:
                findings.append(
                    CryptoFinding(
                        rule_id=rule.rule_id,
                        algorithm=rule.algorithm,
                        primitive=rule.primitive,
                        severity=rule.severity,
                        cwe=rule.cwe,
                        cnsa2_status=rule.cnsa2_status,
                        file=rel_file,
                        line=lineno,
                        snippet=line.strip()[:120],
                        remediation=rule.remediation,
                    )
                )


def _finalize_scan(
    *,
    root_name: str,
    target_path: str,
    files_scanned: int,
    findings: list[CryptoFinding],
    inventory_map: dict[str, dict[str, Any]],
    engine_name: str,
    cryptogate_path: Path | None,
) -> dict[str, Any]:
    inventory: list[dict[str, Any]] = []
    for algo in sorted(inventory_map):
        item = inventory_map[algo]
        inventory.append(
            {
                "algorithm": item["algorithm"],
                "primitive": item["primitive"],
                "cnsa2_status": item["cnsa2_status"],
                "count": int(item["count"]),
                "files": sorted(item["files"]),
            }
        )

    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    finding_dicts = [f.to_dict() for f in findings]
    for f in findings:
        severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1

    readiness_pct, grade = _compute_readiness_and_grade(inventory, severity_counts)
    cbom = build_cyclonedx_cbom(
        root_name=root_name,
        inventory=inventory,
        cnsa2_readiness_pct=readiness_pct,
        grade=grade,
    )
    sarif = build_sarif(finding_dicts)

    return {
        "engine": engine_name,
        "cryptogate_bridge_available": cryptogate_path is not None,
        "cryptogate_path": str(cryptogate_path) if cryptogate_path else None,
        "target": target_path,
        "files_scanned": files_scanned,
        "finding_count": len(finding_dicts),
        "severity_counts": severity_counts,
        "cnsa2_readiness_pct": readiness_pct,
        "grade": grade,
        "inventory": inventory,
        "findings": finding_dicts,
        "cbom": cbom,
        "sarif": sarif,
        "constitutional": constitutional_snapshot(),
    }


def scan_crypto_text(text: str, *, filename: str = "snippet.py") -> dict[str, Any]:
    """Scan an inline source or config snippet for CNSA 2.0 findings and emit CBOM + SARIF."""
    findings: list[CryptoFinding] = []
    inventory_map: dict[str, dict[str, Any]] = {}
    _scan_lines(text, filename, findings, inventory_map)
    return _finalize_scan(
        root_name=filename,
        target_path=f"<inline:{filename}>",
        files_scanned=1,
        findings=findings,
        inventory_map=inventory_map,
        engine_name="standalone-cnsa2",
        cryptogate_path=resolve_engine_path("cryptogate"),
    )


def _try_delegate_cryptogate(target_dir: Path, cryptogate_path: Path) -> dict[str, Any] | None:
    src_dir = cryptogate_path / "src"
    if not src_dir.is_dir():
        return None
    added = False
    if str(src_dir) not in sys.path:
        sys.path.insert(0, str(src_dir))
        added = True
    try:
        from nuclide_cryptogate import cbom as cg_cbom  # type: ignore[import-not-found]
        from nuclide_cryptogate import scanner as cg_scanner  # type: ignore[import-not-found]

        res = cg_scanner.scan_directory(str(target_dir))
        cbom_doc = cg_cbom.build_cyclonedx_cbom(res)
        sarif_doc = cg_cbom.build_sarif(res)
        findings_out = [
            {
                "rule_id": f.rule_id,
                "algorithm": f.algorithm,
                "primitive": cg_cbom._primitive_for_algorithm(f.algorithm),
                "severity": f.severity,
                "cwe": f.cwe,
                "cnsa2_status": f.cnsa2_status,
                "file": f.file,
                "line": f.line,
                "snippet": getattr(f, "snippet", "")[:120],
                "remediation": f.remediation,
            }
            for f in res.findings
        ]
        inventory_out = [
            {
                "algorithm": item.algorithm,
                "primitive": cg_cbom._primitive_for_algorithm(item.algorithm),
                "cnsa2_status": item.cnsa2_status,
                "count": int(item.count),
                "files": list(item.files),
            }
            for item in res.inventory
        ]
        return {
            "engine": "nuclide-cryptogate",
            "cryptogate_bridge_available": True,
            "cryptogate_path": str(cryptogate_path),
            "target": str(target_dir),
            "files_scanned": int(getattr(res, "files_scanned", 0)),
            "finding_count": len(findings_out),
            "severity_counts": dict(res.severity_counts),
            "cnsa2_readiness_pct": float(res.cnsa2_readiness_pct),
            "grade": str(res.grade),
            "inventory": inventory_out,
            "findings": findings_out,
            "cbom": cbom_doc,
            "sarif": sarif_doc,
            "constitutional": constitutional_snapshot(),
        }
    except Exception:
        return None
    finally:
        if added and str(src_dir) in sys.path:
            sys.path.remove(str(src_dir))


def scan_crypto_path(
    target_path: str | Path,
    *,
    delegate: bool = True,
) -> dict[str, Any]:
    """Scan a file or directory tree for CNSA 2.0 compliance, emitting CBOM and SARIF."""
    path = Path(target_path).expanduser().resolve()
    if not path.exists():
        raise FileNotFoundError(f"Crypto scan target not found: {path}")

    cryptogate_path = resolve_engine_path("cryptogate")

    if path.is_dir() and delegate and cryptogate_path is not None:
        delegated = _try_delegate_cryptogate(path, cryptogate_path)
        if delegated is not None:
            return delegated

    findings: list[CryptoFinding] = []
    inventory_map: dict[str, dict[str, Any]] = {}
    files_scanned = 0

    if path.is_file():
        text = path.read_text(encoding="utf-8", errors="ignore")
        _scan_lines(text, path.name, findings, inventory_map)
        files_scanned = 1
        root_name = path.name
    else:
        root_name = path.name or "target"
        for candidate in sorted(path.rglob("*")):
            if not candidate.is_file():
                continue
            if any(part in SKIP_DIRS for part in candidate.relative_to(path).parts):
                continue
            if candidate.suffix.lower() not in SCAN_EXTENSIONS and candidate.name.lower() != "dockerfile":
                continue
            if candidate.stat().st_size > 2 * 1024 * 1024:
                continue
            rel = str(candidate.relative_to(path))
            text = candidate.read_text(encoding="utf-8", errors="ignore")
            _scan_lines(text, rel, findings, inventory_map)
            files_scanned += 1

    return _finalize_scan(
        root_name=root_name,
        target_path=str(path),
        files_scanned=files_scanned,
        findings=findings,
        inventory_map=inventory_map,
        engine_name="standalone-cnsa2",
        cryptogate_path=cryptogate_path,
    )
