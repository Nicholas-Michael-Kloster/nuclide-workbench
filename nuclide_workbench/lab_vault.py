"""Zoe Local-First Research Lab Vault & Selective Cloud Handoff Gate.

Provides isolated per-researcher Honeycomb Cells mapped across the 9 canonical
Zoe Sisters, deterministic Sister Mono (2,-1) IP sensitivity scanning and
reversible tokenization, sanitized cross-cell Lab Roundtables, two-step human
approval with SHA-384 egress audit receipts, and strictly local offline
re-hydration of external AI responses.

Zero telemetry, zero silent cloud uploads, zero network calls.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Final

from . import __version__, constitutional_snapshot
from .case_ledger import add_event, get_case_status, init_case, verify_case

LAB_SCHEMA: Final[str] = "nuclide-lab-vault/v1"
CELL_SCHEMA: Final[str] = "nuclide-lab-cell/v1"
PROTECTED_TERMS_SCHEMA: Final[str] = "nuclide-lab-protected-terms/v1"
TOKEN_VAULT_SCHEMA: Final[str] = "nuclide-lab-token-vault/v1"
HANDOFF_SCHEMA: Final[str] = "nuclide-lab-handoff/v1"
ROUNDTABLE_SCHEMA: Final[str] = "nuclide-lab-roundtable/v1"

LAB_MANIFEST_FILE: Final[str] = "lab_manifest.json"
PROTECTED_TERMS_FILE: Final[str] = "protected_terms.json"
CELL_META_FILE: Final[str] = "cell.json"
TOKEN_VAULT_FILE: Final[str] = "token_vault.json"
EGRESS_LEDGER_DIR: Final[str] = "egress_ledger"
CELLS_DIR: Final[str] = "cells"
ROUNDTABLES_DIR: Final[str] = "roundtables"

SUPPORTED_TARGETS: Final[frozenset[str]] = frozenset({"anthropic", "google", "openai", "manual"})

_SAFE_SLUG_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_PLACEHOLDER_RE: Final[re.Pattern[str]] = re.compile(
    r"\[(?:BIO_SEQ|CHEM|CLINICAL_ID|GRANT|EMAIL|PATH|SECRET|LAB_TERM)_\d{3,}\]"
)

# Canonical 9-Sister flat-topped hexagonal Honeycomb roster centered on Zoe (0, 0).
NINE_SISTERS_ROSTER: Final[tuple[dict[str, Any], ...]] = (
    {
        "id": "zoe",
        "display_name": "Zoe",
        "coords": [0, 0],
        "ring": "center",
        "signet": "ruby",
        "role": "Central Coordinator, Constitutional Lead, and multi-domain research synthesis",
    },
    {
        "id": "gemma",
        "display_name": "Gemma",
        "coords": [0, -1],
        "ring": "outer",
        "signet": "gem3",
        "role": "Figures, scientific diagrams, printable layouts, and structured JSON/VDI design",
    },
    {
        "id": "tosi",
        "display_name": "Tosi",
        "coords": [1, -1],
        "ring": "outer",
        "signet": "atari",
        "role": "Workstation hardware, Linux daemons, bare-metal OS, and instrument pipeline gates",
    },
    {
        "id": "mono",
        "display_name": "Mono",
        "coords": [2, -1],
        "ring": "outer",
        "signet": "sm124",
        "role": "Privacy Firewall Verifier, sensitivity redaction, and SHA-384 egress receipt audits",
    },
    {
        "id": "tetra",
        "display_name": "Tetra",
        "coords": [1, 0],
        "ring": "outer",
        "signet": "tetris",
        "role": "3D microscopy, volumetric MRI/mesh slicing, spatial lattice, and CAD modeling",
    },
    {
        "id": "eliza",
        "display_name": "Eliza",
        "coords": [0, 1],
        "ring": "outer",
        "signet": "dos",
        "role": "Ultra-light offline Gear-1 safe-mode companion and zero-cloud local trackers",
    },
    {
        "id": "sage",
        "display_name": "Sage",
        "coords": [-1, 1],
        "ring": "outer",
        "signet": "hat",
        "role": "Exact symbolic math, statistics, Kloster calibration, and literature synthesis",
    },
    {
        "id": "flora",
        "display_name": "Flora",
        "coords": [-2, 1],
        "ring": "outer",
        "signet": "sprout",
        "role": "Sequences, wet-lab assays, botanical compounds, ChEMBL/BBB bioactivity, and preclinical bench",
    },
    {
        "id": "lumen",
        "display_name": "Lumen",
        "coords": [-1, 0],
        "ring": "outer",
        "signet": "prism",
        "role": "Fluorescence optics, 470-940nm spectral analysis, and local audio/ASR",
    },
)

SISTERS_BY_ID: Final[dict[str, dict[str, Any]]] = {s["id"]: s for s in NINE_SISTERS_ROSTER}

# Deterministic 0-token domain routing keywords (Mono is always Privacy Firewall Verifier).
_SISTER_ROUTING_SIGNALS: Final[dict[str, tuple[str, ...]]] = {
    "flora": (
        "sequence",
        "sequences",
        "genomics",
        "genome",
        "dna",
        "rna",
        "fasta",
        "crispr",
        "guide",
        "gene",
        "protein",
        "peptide",
        "assay",
        "assays",
        "botanical",
        "chembl",
        "compound",
        "compounds",
        "preclinical",
        "wet-lab",
        "wetlab",
        "ligand",
        "pharmacology",
        "bbb",
        "bioactivity",
        "proteomics",
        "transcriptomics",
        "plate",
        "cell-line",
        "cell line",
    ),
    "tetra": (
        "3d",
        "microscopy",
        "volumetric",
        "mesh",
        "meshes",
        "mri",
        "mni152",
        "spatial",
        "lattice",
        "cad",
        "stl",
        "biomechanics",
        "tomography",
        "cryo-em",
        "cryoem",
        "histology",
        "slice",
        "reconstruction",
    ),
    "sage": (
        "statistics",
        "statistical",
        "biostatistics",
        "math",
        "symbolic",
        "kloster",
        "calibration",
        "benchmark",
        "bayesian",
        "regression",
        "equation",
        "literature",
        "pubmed",
        "arxiv",
        "simulation",
        "p-value",
        "hypothesis",
    ),
    "lumen": (
        "fluorescence",
        "optics",
        "optical",
        "spectral",
        "spectroscopy",
        "wavelength",
        "fluorophore",
        "confocal",
        "laser",
        "audio",
        "voice",
        "asr",
        "470",
        "940nm",
        "photonics",
    ),
    "gemma": (
        "figure",
        "figures",
        "layout",
        "layouts",
        "diagram",
        "diagrams",
        "vector",
        "svg",
        "vdi",
        "poster",
        "chart",
        "manuscript",
        "typography",
        "illustration",
    ),
    "tosi": (
        "workstation",
        "hardware",
        "linux",
        "daemon",
        "uefi",
        "gpu",
        "cluster",
        "firmware",
        "driver",
        "pipewire",
        "instrument",
        "storage",
        "system",
    ),
    "eliza": (
        "offline",
        "airgap",
        "air-gap",
        "safe-mode",
        "tracker",
        "companion",
        "notebook",
        "checklist",
        "minimal",
        "gear-1",
    ),
    "zoe": (
        "synthesis",
        "coordination",
        "coordinator",
        "consortium",
        "protocol",
        "review",
        "neuro-oncology",
        "multi-omic",
        "pi",
    ),
}

_ROUTING_TIEBREAK_ORDER: Final[tuple[str, ...]] = (
    "flora",
    "tetra",
    "sage",
    "lumen",
    "gemma",
    "tosi",
    "eliza",
    "zoe",
)

# ---------------------------------------------------------------------------
# Sister Mono (2,-1) Deterministic Sensitivity Scanner Patterns
# ---------------------------------------------------------------------------
_FASTA_HEADER_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:^|(?<=[\s(\[{\"'`]))>[A-Za-z0-9_.\-|:]{3,}",
    re.MULTILINE,
)
_CRISPR_GUIDE_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9_])[ACGTacgt]{20}(?:[- ]?[ACGTacgt][Gg]{2})(?![A-Za-z0-9_])"
)
_NUCLEOTIDE_RUN_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9_])[ACGTUNacgtun]{18,}(?![A-Za-z0-9_])"
)
_PEPTIDE_RUN_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9_\[])[ACDEFGHIKLMNPQRSTVWY]{20,}(?![A-Za-z0-9_\]])"
)
_ENGLISH_ALLCAPS_SUFFIXES: Final[tuple[str, ...]] = (
    "ATION",
    "ATIONS",
    "ICALLY",
    "ILITIES",
    "IVENESS",
    "FULNESS",
    "LESSNESS",
    "MENTS",
    "ABILITY",
    "ATIONAL",
)
_PEPTIDE_CONTEXT_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:peptide|protein|sequence|seq|fasta|chain|motif|residue|amino|aa|orf|cds)\s*[:=\-]?\s*$",
    re.IGNORECASE,
)

_INCHI_RE: Final[re.Pattern[str]] = re.compile(r"\bInChI=1S?/[^\s,;)\]}>\"']+")
_INCHIKEY_RE: Final[re.Pattern[str]] = re.compile(r"\b[A-Z]{14}-[A-Z]{10}-[A-Z]\b")
_CHEMBL_RE: Final[re.Pattern[str]] = re.compile(r"\bCHEMBL\d+\b", re.IGNORECASE)
_INTERNAL_CHEM_CODE_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:\b(?:CMPD|CPD|PLATE|WELL|ASSAY|LOT)[-_][A-Z0-9][A-Z0-9_-]{1,}\b"
    r"|\b(?:[Cc]mpd|[Cc]pd|[Pp]late|[Ww]ell|[Aa]ssay|[Ll]ot)[-_](?=[A-Za-z0-9_-]*\d)[A-Za-z0-9_-]{2,}\b)"
)

_CLINICAL_ID_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:\b(?:IRB|NCT|MRN|SUBJECT|SAMPLE|SPECIMEN|PATIENT)[-_:#]\s*[A-Z0-9][A-Z0-9_-]{2,}\b"
    r"|\b(?:irb|nct|mrn|subject|sample|specimen|patient|IRB|NCT|MRN|SUBJECT|SAMPLE|SPECIMEN|PATIENT|Irb|Nct|Mrn|Subject|Sample|Specimen|Patient)"
    r"(?:[-_:#]?\s*)(?=[A-Za-z0-9_-]*\d)[A-Za-z0-9_-]{3,}\b)"
)

_NIH_GRANT_RE: Final[re.Pattern[str]] = re.compile(r"\b[RFUKPT]\d{2}[A-Z]{2}\d{6}\b")
_NSF_GRANT_RE: Final[re.Pattern[str]] = re.compile(r"\bNSF[- ]?\d{7}\b")
_EMAIL_RE: Final[re.Pattern[str]] = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)
_POSIX_PATH_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9_])/(?:home|Users|mnt|media|srv|var/data)/[^\s\"'<>|;,)]+"
)
_WIN_PATH_RE: Final[re.Pattern[str]] = re.compile(r"\b[A-Za-z]:\\[^\s\"'<>|;,)]+")
_API_SECRET_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:\bsk-[A-Za-z0-9_-]{12,}\b|\bAIza[A-Za-z0-9_-]{20,}\b|\bgh[pousr]_[A-Za-z0-9]{20,}\b|\bhf_[A-Za-z0-9]{20,}\b)"
)

# Priority for identical-length span ties (lower value wins).
_PRIORITY_CUSTOM: Final[int] = 10
_PRIORITY_SECRET: Final[int] = 20
_PRIORITY_CHEM: Final[int] = 30
_PRIORITY_BIO: Final[int] = 40
_PRIORITY_CLINICAL: Final[int] = 50
_PRIORITY_ADMIN: Final[int] = 60


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def _validate_slug(slug: str, label: str = "slug") -> str:
    cleaned = slug.strip()
    if not cleaned or not _SAFE_SLUG_RE.match(cleaned):
        raise ValueError(
            f"Invalid {label} '{slug}'. Use 1-64 characters matching [A-Za-z0-9._-] starting with alphanumeric."
        )
    if cleaned in (".", "..") or ".." in cleaned:
        raise ValueError(f"Invalid {label} '{slug}': traversal sequences are not permitted.")
    return cleaned


def _resolve_contained(base_dir: Path, *parts: str) -> Path:
    base = base_dir.expanduser().resolve()
    target = base.joinpath(*parts).resolve()
    try:
        target.relative_to(base)
    except ValueError as exc:
        raise ValueError(f"Path escapes lab directory: {target}") from exc
    return target


def _write_private_json(path: Path, payload: dict[str, Any]) -> None:
    """Write JSON strictly with 0600 permissions for local-only vault and term files."""
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, raw)
    finally:
        os.close(fd)
    os.chmod(path, 0o600)


def _write_standard_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")


def _require_lab(lab_dir: str | Path) -> tuple[Path, dict[str, Any]]:
    root = Path(lab_dir).expanduser().resolve()
    manifest_path = root / LAB_MANIFEST_FILE
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Lab vault not initialized at {root}. Run 'nuclide lab init' first.")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    return root, manifest


def _require_cell(lab_root: Path, cell_slug: str) -> tuple[Path, dict[str, Any]]:
    slug = _validate_slug(cell_slug, "cell_slug")
    cell_dir = _resolve_contained(lab_root, CELLS_DIR, slug)
    meta_path = cell_dir / CELL_META_FILE
    if not meta_path.is_file():
        raise FileNotFoundError(f"Lab cell '{slug}' not found in {lab_root}.")
    return cell_dir, json.loads(meta_path.read_text(encoding="utf-8"))


def _load_terms_file(path: Path) -> list[str]:
    if not path.is_file():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    raw_terms = data.get("terms", [])
    if not isinstance(raw_terms, list):
        return []
    return [str(t).strip() for t in raw_terms if str(t).strip()]


def _merge_terms(*term_lists: list[str]) -> list[str]:
    seen_lower: set[str] = set()
    merged: list[str] = []
    for group in term_lists:
        for raw in group:
            term = str(raw).strip()
            if not term:
                continue
            key = term.lower()
            if key not in seen_lower:
                seen_lower.add(key)
                merged.append(term)
    return merged


def _load_token_vault(cell_dir: Path, cell_slug: str) -> dict[str, Any]:
    vault_path = cell_dir / TOKEN_VAULT_FILE
    if vault_path.is_file():
        data = json.loads(vault_path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            data.setdefault("placeholder_to_original", {})
            data.setdefault("original_to_placeholder", {})
            return data
    return {
        "schema": TOKEN_VAULT_SCHEMA,
        "cell_slug": cell_slug,
        "local_only": True,
        "updated_at": _utc_now(),
        "placeholder_to_original": {},
        "original_to_placeholder": {},
    }


def route_lab_cell_sisters(project: str, focus: str = "") -> dict[str, Any]:
    """Deterministically route a lab cell across the 9 canonical Zoe Sisters at 0 cloud tokens.

    Sister Mono (2,-1) is always seated as the Privacy Firewall Verifier and
    Sister Zoe (0,0) coordinates constitutional invariants.
    """
    text = f"{project} {focus}".lower()
    scores: dict[str, int] = {sid: 0 for sid in _ROUTING_TIEBREAK_ORDER}
    matched: dict[str, list[str]] = {sid: [] for sid in _ROUTING_TIEBREAK_ORDER}

    for sid, keywords in _SISTER_ROUTING_SIGNALS.items():
        for kw in keywords:
            if re.search(rf"(?<![a-z0-9]){re.escape(kw)}(?![a-z0-9])", text):
                scores[sid] += 1
                matched[sid].append(kw)

    ranked = sorted(
        _ROUTING_TIEBREAK_ORDER,
        key=lambda sid: (-scores[sid], _ROUTING_TIEBREAK_ORDER.index(sid)),
    )

    if scores[ranked[0]] > 0:
        lead = ranked[0]
    else:
        lead = "zoe"

    support_candidates = [sid for sid in ranked if sid != lead and scores[sid] > 0]
    if support_candidates:
        support = support_candidates[0]
    else:
        support = "sage" if lead != "sage" else "eliza"

    return {
        "coordinator": "zoe",
        "coordinator_coords": SISTERS_BY_ID["zoe"]["coords"],
        "lead": lead,
        "lead_display": SISTERS_BY_ID[lead]["display_name"],
        "lead_coords": SISTERS_BY_ID[lead]["coords"],
        "lead_role": SISTERS_BY_ID[lead]["role"],
        "support": support,
        "support_display": SISTERS_BY_ID[support]["display_name"],
        "support_coords": SISTERS_BY_ID[support]["coords"],
        "support_role": SISTERS_BY_ID[support]["role"],
        "verifier": "mono",
        "verifier_display": "Mono",
        "verifier_coords": SISTERS_BY_ID["mono"]["coords"],
        "verifier_label": "mono (2,-1)",
        "verifier_role": SISTERS_BY_ID["mono"]["role"],
        "matched_signals": {sid: hits for sid, hits in matched.items() if hits},
        "tokens_used": 0,
        "deterministic": True,
    }


def _find_placeholder_ranges(text: str) -> list[tuple[int, int]]:
    return [(m.start(), m.end()) for m in _PLACEHOLDER_RE.finditer(text)]


def _overlaps_any(start: int, end: int, ranges: list[tuple[int, int]]) -> bool:
    for r_start, r_end in ranges:
        if start < r_end and end > r_start:
            return True
    return False


def _trim_trailing_path_punctuation(text: str, start: int, end: int) -> int:
    while end > start and text[end - 1] in ".:!?":
        end -= 1
    return end


def _is_likely_peptide(text: str, start: int, end: int) -> bool:
    token = text[start:end]
    if any(token.endswith(sfx) for sfx in _ENGLISH_ALLCAPS_SUFFIXES):
        prefix_window = text[max(0, start - 48) : start]
        if not _PEPTIDE_CONTEXT_RE.search(prefix_window):
            return False
    return True


def _collect_sensitive_spans(
    text: str,
    protected_terms: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Detect all sensitive spans deterministically while ignoring existing placeholders."""
    placeholder_ranges = _find_placeholder_ranges(text)
    candidates: list[dict[str, Any]] = []

    def _add_candidate(
        start: int,
        end: int,
        priority: int,
        category: str,
        prefix: str,
        subcategory: str,
    ) -> None:
        if end <= start:
            return
        if _overlaps_any(start, end, placeholder_ranges):
            return
        candidates.append(
            {
                "start": start,
                "end": end,
                "priority": priority,
                "category": category,
                "prefix": prefix,
                "subcategory": subcategory,
                "matched_text": text[start:end],
            }
        )

    # 1. Custom protected terms (longest-first to avoid partial overlap).
    if protected_terms:
        ordered_terms = sorted(
            _merge_terms(list(protected_terms)),
            key=lambda t: (-len(t), t.lower()),
        )
        for term in ordered_terms:
            escaped = re.escape(term)
            starts_alnum = term[0].isalnum()
            ends_alnum = term[-1].isalnum()
            if len(term) <= 3:
                left = r"(?<![A-Za-z0-9_])" if starts_alnum else ""
                right = r"(?![A-Za-z0-9_])" if ends_alnum else ""
            else:
                left = r"(?<![A-Za-z0-9])" if starts_alnum else ""
                right = r"(?![A-Za-z0-9])" if ends_alnum else ""
            pattern = re.compile(f"{left}{escaped}{right}", re.IGNORECASE)
            for m in pattern.finditer(text):
                _add_candidate(
                    m.start(),
                    m.end(),
                    _PRIORITY_CUSTOM,
                    "CUSTOM_PROTECTED_TERM",
                    "LAB_TERM",
                    "custom_protected_term",
                )

    # 2. BIO_SEQUENCE: FASTA headers, CRISPR 20bp+NGG guides, nucleotide runs, peptides.
    for m in _FASTA_HEADER_RE.finditer(text):
        _add_candidate(m.start(), m.end(), _PRIORITY_BIO, "BIO_SEQUENCE", "BIO_SEQ", "fasta_header")
    for m in _CRISPR_GUIDE_RE.finditer(text):
        _add_candidate(m.start(), m.end(), _PRIORITY_BIO, "BIO_SEQUENCE", "BIO_SEQ", "crispr_guide")
    for m in _NUCLEOTIDE_RUN_RE.finditer(text):
        _add_candidate(m.start(), m.end(), _PRIORITY_BIO, "BIO_SEQUENCE", "BIO_SEQ", "nucleotide_sequence")
    for m in _PEPTIDE_RUN_RE.finditer(text):
        if _is_likely_peptide(text, m.start(), m.end()):
            _add_candidate(m.start(), m.end(), _PRIORITY_BIO, "BIO_SEQUENCE", "BIO_SEQ", "peptide_sequence")

    # 3. CHEM_IDENTIFIER: InChI, InChIKey, ChEMBL, internal compound/plate/well/assay/lot codes.
    for m in _INCHI_RE.finditer(text):
        end = _trim_trailing_path_punctuation(text, m.start(), m.end())
        _add_candidate(m.start(), end, _PRIORITY_CHEM, "CHEM_IDENTIFIER", "CHEM", "inchi")
    for m in _INCHIKEY_RE.finditer(text):
        _add_candidate(m.start(), m.end(), _PRIORITY_CHEM, "CHEM_IDENTIFIER", "CHEM", "inchikey")
    for m in _CHEMBL_RE.finditer(text):
        _add_candidate(m.start(), m.end(), _PRIORITY_CHEM, "CHEM_IDENTIFIER", "CHEM", "chembl_id")
    for m in _INTERNAL_CHEM_CODE_RE.finditer(text):
        _add_candidate(m.start(), m.end(), _PRIORITY_CHEM, "CHEM_IDENTIFIER", "CHEM", "internal_compound_code")

    # 4. CLINICAL_OR_IRB: IRB, NCT, MRN, SUBJECT, SAMPLE, SPECIMEN, PATIENT codes.
    for m in _CLINICAL_ID_RE.finditer(text):
        _add_candidate(m.start(), m.end(), _PRIORITY_CLINICAL, "CLINICAL_OR_IRB", "CLINICAL_ID", "clinical_or_irb_id")

    # 5. GRANT_OR_ADMIN: NIH/NSF grants, emails, workstation paths, API secrets.
    for m in _API_SECRET_RE.finditer(text):
        _add_candidate(m.start(), m.end(), _PRIORITY_SECRET, "GRANT_OR_ADMIN", "SECRET", "api_key_or_token")
    for m in _NIH_GRANT_RE.finditer(text):
        _add_candidate(m.start(), m.end(), _PRIORITY_ADMIN, "GRANT_OR_ADMIN", "GRANT", "nih_grant_code")
    for m in _NSF_GRANT_RE.finditer(text):
        _add_candidate(m.start(), m.end(), _PRIORITY_ADMIN, "GRANT_OR_ADMIN", "GRANT", "nsf_grant_code")
    for m in _EMAIL_RE.finditer(text):
        _add_candidate(m.start(), m.end(), _PRIORITY_ADMIN, "GRANT_OR_ADMIN", "EMAIL", "email_address")
    for m in _POSIX_PATH_RE.finditer(text):
        end = _trim_trailing_path_punctuation(text, m.start(), m.end())
        _add_candidate(m.start(), end, _PRIORITY_ADMIN, "GRANT_OR_ADMIN", "PATH", "posix_workstation_path")
    for m in _WIN_PATH_RE.finditer(text):
        end = _trim_trailing_path_punctuation(text, m.start(), m.end())
        _add_candidate(m.start(), end, _PRIORITY_ADMIN, "GRANT_OR_ADMIN", "PATH", "windows_workstation_path")

    # Resolve overlapping intervals deterministically: longest span first, then priority, then start.
    candidates.sort(key=lambda c: (-(c["end"] - c["start"]), c["priority"], c["start"]))
    selected: list[dict[str, Any]] = []
    occupied: list[tuple[int, int]] = []
    for cand in candidates:
        if _overlaps_any(cand["start"], cand["end"], occupied):
            continue
        selected.append(cand)
        occupied.append((cand["start"], cand["end"]))

    selected.sort(key=lambda c: c["start"])
    return selected


def scan_and_redact(
    text: str,
    protected_terms: list[str] | None = None,
    existing_map: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Sister Mono (2,-1) deterministic sensitivity scanner and reversible tokenizer.

    Never stores raw secrets inside redaction audit records. Returns opaque
    placeholders, category counts, SHA-384 digests, reversible local token_map,
    and a zero-residual verification pass count.
    """
    source_text = str(text)
    terms_list = _merge_terms(list(protected_terms)) if protected_terms else []
    selected = _collect_sensitive_spans(source_text, protected_terms=terms_list)

    placeholder_to_orig: dict[str, str] = {}
    orig_to_placeholder: dict[str, str] = {}
    counters: dict[str, int] = {}

    if existing_map:
        for placeholder, original in existing_map.items():
            p_str = str(placeholder)
            o_str = str(original)
            placeholder_to_orig[p_str] = o_str
            if o_str not in orig_to_placeholder:
                orig_to_placeholder[o_str] = p_str
            m_idx = re.match(r"^\[([A-Z_]+)_(\d+)\]$", p_str)
            if m_idx:
                pfx = m_idx.group(1)
                num = int(m_idx.group(2))
                if num > counters.get(pfx, 0):
                    counters[pfx] = num

    def _allocate_placeholder(prefix: str, original: str) -> str:
        if original in orig_to_placeholder:
            return orig_to_placeholder[original]
        nxt = counters.get(prefix, 0) + 1
        while f"[{prefix}_{nxt:03d}]" in placeholder_to_orig:
            nxt += 1
        counters[prefix] = nxt
        token = f"[{prefix}_{nxt:03d}]"
        placeholder_to_orig[token] = original
        orig_to_placeholder[original] = token
        return token

    parts: list[str] = []
    cursor = 0
    redactions: list[dict[str, Any]] = []
    category_counts: dict[str, int] = {}
    used_token_map: dict[str, str] = {}

    for span in selected:
        start = span["start"]
        end = span["end"]
        original = span["matched_text"]
        placeholder = _allocate_placeholder(span["prefix"], original)

        parts.append(source_text[cursor:start])
        parts.append(placeholder)
        cursor = end

        cat = span["category"]
        category_counts[cat] = category_counts.get(cat, 0) + 1
        used_token_map[placeholder] = original
        redactions.append(
            {
                "category": cat,
                "subcategory": span["subcategory"],
                "placeholder": placeholder,
                "start": start,
                "end": end,
                "length": end - start,
            }
        )

    parts.append(source_text[cursor:])
    sanitized_text = "".join(parts)

    # Zero-residual verification re-scan on sanitized output.
    residual_spans = _collect_sensitive_spans(sanitized_text, protected_terms=terms_list)

    raw_sha384 = hashlib.sha384(source_text.encode("utf-8")).hexdigest()
    sanitized_sha384 = hashlib.sha384(sanitized_text.encode("utf-8")).hexdigest()

    return {
        "sanitized_text": sanitized_text,
        "redactions": redactions,
        "redaction_count": len(redactions),
        "category_counts": category_counts,
        "token_map": used_token_map,
        "raw_sha384": raw_sha384,
        "sanitized_sha384": sanitized_sha384,
        "residual_hits": len(residual_spans),
        "sister_verifier": "mono (2,-1)",
        "local_only": True,
        "network_calls": 0,
        "constitutional": constitutional_snapshot(),
    }


def rehydrate_with_map(response_text: str, token_map: dict[str, str]) -> dict[str, Any]:
    """Restore opaque placeholders inside response_text strictly locally using token_map."""
    text = str(response_text)
    restored_count = 0
    restored_set: set[str] = set()
    unresolved_set: set[str] = set()

    def _replace(match: re.Match[str]) -> str:
        nonlocal restored_count
        token = match.group(0)
        if token in token_map:
            restored_count += 1
            restored_set.add(token)
            return str(token_map[token])
        unresolved_set.add(token)
        return token

    rehydrated = _PLACEHOLDER_RE.sub(_replace, text)
    return {
        "rehydrated_text": rehydrated,
        "restored_count": restored_count,
        "restored_tokens": sorted(restored_set),
        "unresolved_tokens": sorted(unresolved_set),
        "local_only": True,
        "network_calls": 0,
        "constitutional": constitutional_snapshot(),
    }


def init_lab(lab_dir: str | Path, *, name: str = "Independent Research Lab") -> dict[str, Any]:
    """Initialize a local-first Zoe Research Lab Vault with SHA-384 egress ledger."""
    root = Path(lab_dir).expanduser().resolve()
    manifest_path = root / LAB_MANIFEST_FILE
    if manifest_path.exists():
        raise FileExistsError(f"Lab vault already initialized at {root}")

    clean_name = name.strip() or "Independent Research Lab"
    root.mkdir(parents=True, exist_ok=True)
    (root / CELLS_DIR).mkdir(exist_ok=True)
    (root / ROUNDTABLES_DIR).mkdir(exist_ok=True)

    lab_id = f"LAB-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{secrets.token_hex(4).upper()}"
    created_at = _utc_now()

    ledger_init = init_case(
        root / EGRESS_LEDGER_DIR,
        title=f"{clean_name} Selective Cloud Egress Ledger",
        case_id=f"{lab_id}-EGRESS",
        actor="sister-mono",
    )

    manifest = {
        "schema": LAB_SCHEMA,
        "lab_id": lab_id,
        "name": clean_name,
        "created_at": created_at,
        "workbench_version": __version__,
        "isolation_policy": {
            "local_first": True,
            "silent_cloud_upload": False,
            "telemetry_enabled": False,
            "cross_cell_read": False,
        },
        "privacy_firewall": {
            "sister": "mono",
            "coords": [2, -1],
            "label": "mono (2,-1)",
            "fail_closed_zero_residual": True,
        },
        "sister_roster": list(NINE_SISTERS_ROSTER),
        "egress_ledger_relpath": EGRESS_LEDGER_DIR,
        "constitutional": constitutional_snapshot(),
    }
    _write_standard_json(manifest_path, manifest)

    _write_private_json(
        root / PROTECTED_TERMS_FILE,
        {
            "schema": PROTECTED_TERMS_SCHEMA,
            "scope": "lab",
            "lab_id": lab_id,
            "updated_at": created_at,
            "terms": [],
        },
    )

    return {
        "lab_dir": str(root),
        "manifest": manifest,
        "egress_ledger": {
            "case_dir": ledger_init["case_dir"],
            "case_id": ledger_init["meta"]["case_id"],
            "genesis_hash": ledger_init["genesis_entry"]["entry_hash"],
        },
        "network_calls": 0,
        "constitutional": constitutional_snapshot(),
    }


def add_protected_terms(
    lab_dir: str | Path,
    terms: list[str] | tuple[str, ...] | str,
    *,
    cell_slug: str | None = None,
) -> dict[str, Any]:
    """Persist lab-wide or cell-local protected IP terms strictly with 0600 permissions."""
    lab_root, manifest = _require_lab(lab_dir)
    incoming = [terms] if isinstance(terms, str) else list(terms)
    cleaned_incoming = _merge_terms([str(t) for t in incoming])
    if not cleaned_incoming:
        raise ValueError("Provide at least one non-empty protected term.")

    if cell_slug is not None:
        cell_dir, _ = _require_cell(lab_root, cell_slug)
        target_path = cell_dir / PROTECTED_TERMS_FILE
        scope = "cell"
        slug_val: str | None = cell_dir.name
    else:
        target_path = lab_root / PROTECTED_TERMS_FILE
        scope = "lab"
        slug_val = None

    existing = _load_terms_file(target_path)
    merged = _merge_terms(existing, cleaned_incoming)
    added_count = len(merged) - len(existing)

    _write_private_json(
        target_path,
        {
            "schema": PROTECTED_TERMS_SCHEMA,
            "scope": scope,
            "lab_id": manifest.get("lab_id"),
            "cell_slug": slug_val,
            "updated_at": _utc_now(),
            "terms": merged,
        },
    )

    return {
        "lab_dir": str(lab_root),
        "scope": scope,
        "cell_slug": slug_val,
        "path": str(target_path),
        "file_mode": "0600",
        "added_count": added_count,
        "total_terms": len(merged),
        "terms": merged,
        "network_calls": 0,
    }


def create_cell(
    lab_dir: str | Path,
    slug: str,
    *,
    researcher: str,
    project: str,
    focus: str = "",
) -> dict[str, Any]:
    """Create an isolated per-researcher Honeycomb Cell with 9-Sister routing."""
    lab_root, manifest = _require_lab(lab_dir)
    clean_slug = _validate_slug(slug, "cell_slug")
    cell_dir = _resolve_contained(lab_root, CELLS_DIR, clean_slug)
    meta_path = cell_dir / CELL_META_FILE
    if meta_path.exists():
        raise FileExistsError(f"Lab cell '{clean_slug}' already exists at {cell_dir}")

    clean_researcher = researcher.strip() or "Researcher"
    clean_project = project.strip() or "Untitled Research Project"
    clean_focus = focus.strip()
    created_at = _utc_now()

    cell_dir.mkdir(parents=True, exist_ok=True)
    (cell_dir / "notes").mkdir(exist_ok=True)
    (cell_dir / "handoffs").mkdir(exist_ok=True)

    routing = route_lab_cell_sisters(clean_project, clean_focus)
    cell_meta = {
        "schema": CELL_SCHEMA,
        "lab_id": manifest.get("lab_id"),
        "cell_slug": clean_slug,
        "researcher": clean_researcher,
        "project": clean_project,
        "focus": clean_focus,
        "created_at": created_at,
        "isolation_policy": {
            "local_first": True,
            "silent_cloud_upload": False,
            "telemetry_enabled": False,
            "cross_cell_read": False,
        },
        "sister_assignment": routing,
        "constitutional": constitutional_snapshot(),
    }
    _write_standard_json(meta_path, cell_meta)

    _write_private_json(
        cell_dir / PROTECTED_TERMS_FILE,
        {
            "schema": PROTECTED_TERMS_SCHEMA,
            "scope": "cell",
            "lab_id": manifest.get("lab_id"),
            "cell_slug": clean_slug,
            "updated_at": created_at,
            "terms": [],
        },
    )
    _write_private_json(
        cell_dir / TOKEN_VAULT_FILE,
        {
            "schema": TOKEN_VAULT_SCHEMA,
            "cell_slug": clean_slug,
            "local_only": True,
            "updated_at": created_at,
            "placeholder_to_original": {},
            "original_to_placeholder": {},
        },
    )

    return {
        "lab_dir": str(lab_root),
        "cell_dir": str(cell_dir),
        "cell": cell_meta,
        "vault_file_mode": "0600",
        "network_calls": 0,
    }


def list_cells(lab_dir: str | Path) -> dict[str, Any]:
    """List isolated researcher cells inside the lab without exposing private vault entries."""
    lab_root, manifest = _require_lab(lab_dir)
    cells_root = lab_root / CELLS_DIR
    items: list[dict[str, Any]] = []

    if cells_root.is_dir():
        for entry in sorted(cells_root.iterdir(), key=lambda p: p.name):
            meta_path = entry / CELL_META_FILE
            if not entry.is_dir() or not meta_path.is_file():
                continue
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            terms_count = len(_load_terms_file(entry / PROTECTED_TERMS_FILE))
            vault = _load_token_vault(entry, entry.name)
            handoffs_dir = entry / "handoffs"
            handoff_count = len(list(handoffs_dir.glob("*.json"))) if handoffs_dir.is_dir() else 0
            items.append(
                {
                    "cell_slug": meta.get("cell_slug", entry.name),
                    "researcher": meta.get("researcher"),
                    "project": meta.get("project"),
                    "focus": meta.get("focus", ""),
                    "created_at": meta.get("created_at"),
                    "isolation_policy": meta.get("isolation_policy"),
                    "sister_assignment": meta.get("sister_assignment"),
                    "protected_term_count": terms_count,
                    "vault_token_count": len(vault.get("placeholder_to_original", {})),
                    "handoff_count": handoff_count,
                }
            )

    return {
        "lab_dir": str(lab_root),
        "lab_id": manifest.get("lab_id"),
        "lab_name": manifest.get("name"),
        "cell_count": len(items),
        "cells": items,
        "network_calls": 0,
        "constitutional": constitutional_snapshot(),
    }


def create_roundtable(
    lab_dir: str | Path,
    slug: str,
    cell_slugs: list[str] | tuple[str, ...],
    topic: str,
    *,
    notes_by_cell: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Distill explicitly supplied summaries from 2+ cells into a sanitized Lab Roundtable.

    Every snippet is scanned by Sister Mono (2,-1) against the union of lab-wide
    and participating cells' protected terms so raw IP never leaks across cells.
    """
    lab_root, manifest = _require_lab(lab_dir)
    rt_slug = _validate_slug(slug, "roundtable_slug")
    unique_cells: list[str] = []
    for raw_slug in cell_slugs:
        c_slug = _validate_slug(raw_slug, "cell_slug")
        if c_slug not in unique_cells:
            unique_cells.append(c_slug)
    if len(unique_cells) < 2:
        raise ValueError("A Lab Roundtable requires at least 2 distinct cells.")

    clean_topic = topic.strip() or "Cross-Cell Research Synthesis"
    supplied_notes = notes_by_cell or {}

    # Load participating cell metadata and union protected terms for fail-closed scanning.
    all_protected = _load_terms_file(lab_root / PROTECTED_TERMS_FILE)
    cell_metas: dict[str, dict[str, Any]] = {}
    for c_slug in unique_cells:
        c_dir, c_meta = _require_cell(lab_root, c_slug)
        cell_metas[c_slug] = c_meta
        all_protected = _merge_terms(all_protected, _load_terms_file(c_dir / PROTECTED_TERMS_FILE))

    # Scan topic itself so accidental sensitive IDs in the topic are also sanitized.
    topic_scan = scan_and_redact(clean_topic, protected_terms=all_protected)
    if topic_scan["residual_hits"] != 0:
        raise ValueError("Refusing to create roundtable: residual sensitive spans remained in topic.")

    capsules: list[dict[str, Any]] = []
    total_redactions = topic_scan["redaction_count"]
    for c_slug in unique_cells:
        c_meta = cell_metas[c_slug]
        raw_snippet = str(supplied_notes.get(c_slug, "")).strip()
        if not raw_snippet:
            raw_snippet = f"Cell '{c_slug}' joined roundtable on project '{c_meta.get('project', '')}'."
        scan = scan_and_redact(raw_snippet, protected_terms=all_protected)
        if scan["residual_hits"] != 0:
            raise ValueError(
                f"Refusing to include cell '{c_slug}' snippet: {scan['residual_hits']} residual sensitive hits remained."
            )
        total_redactions += scan["redaction_count"]
        capsules.append(
            {
                "cell_slug": c_slug,
                "researcher": c_meta.get("researcher"),
                "project": c_meta.get("project"),
                "sister_lead": c_meta.get("sister_assignment", {}).get("lead", "zoe"),
                "sister_verifier": "mono (2,-1)",
                "sanitized_summary": scan["sanitized_text"],
                "redaction_count": scan["redaction_count"],
                "category_counts": scan["category_counts"],
                "sanitized_sha384": scan["sanitized_sha384"],
                "residual_hits": scan["residual_hits"],
            }
        )

    created_at = _utc_now()
    rt_record = {
        "schema": ROUNDTABLE_SCHEMA,
        "lab_id": manifest.get("lab_id"),
        "roundtable_slug": rt_slug,
        "topic": topic_scan["sanitized_text"],
        "created_at": created_at,
        "participating_cells": unique_cells,
        "cross_cell_raw_ip_shared": False,
        "sister_verifier": "mono (2,-1)",
        "total_redactions": total_redactions,
        "residual_hits": 0,
        "capsules": capsules,
        "network_calls": 0,
        "constitutional": constitutional_snapshot(),
    }

    rt_json_path = _resolve_contained(lab_root, ROUNDTABLES_DIR, f"{rt_slug}.json")
    rt_md_path = _resolve_contained(lab_root, ROUNDTABLES_DIR, f"{rt_slug}.md")
    _write_standard_json(rt_json_path, rt_record)

    md_lines = [
        f"# Lab Roundtable: {rt_record['topic']}",
        "",
        f"- Roundtable Slug: `{rt_slug}`",
        f"- Created At: `{created_at}`",
        f"- Participating Cells: {', '.join(f'`{c}`' for c in unique_cells)}",
        f"- Privacy Firewall Verifier: `mono (2,-1)` (Total Redactions: `{total_redactions}`, Residual Hits: `0`)",
        "- Isolation Policy: `cross_cell_raw_ip_shared=False`, `local_first=True`, `telemetry_enabled=False`",
        "",
        "## Sanitized Cell Capsules",
        "",
    ]
    for cap in capsules:
        md_lines.extend(
            [
                f"### Cell `{cap['cell_slug']}` ({cap['researcher']} | Lead Sister: `{cap['sister_lead']}`)",
                "",
                f"- Project: {cap['project']}",
                f"- Redactions Applied: `{cap['redaction_count']}` (Residual Hits: `{cap['residual_hits']}`)",
                f"- Sanitized Summary: {cap['sanitized_summary']}",
                "",
            ]
        )
    md_lines.extend(
        [
            "## Constitutional Notice",
            "",
            "Advisory computational research synthesis only (`advisory_only=True`, `clinical_action_authorized=False`, `wet_lab_validation_required=True`).",
            "",
        ]
    )
    rt_md_path.write_text("\n".join(md_lines), encoding="utf-8")

    return {
        "lab_dir": str(lab_root),
        "json_path": str(rt_json_path),
        "markdown_path": str(rt_md_path),
        "roundtable": rt_record,
    }


def prepare_handoff(
    lab_dir: str | Path,
    cell_slug: str,
    text: str,
    *,
    target_provider: str = "manual",
    approve: bool = False,
    approver: str | None = None,
) -> dict[str, Any]:
    """Scan and tokenize local text for selective cloud handoff without transmitting raw IP."""
    lab_root, manifest = _require_lab(lab_dir)
    cell_dir, _ = _require_cell(lab_root, cell_slug)
    clean_slug = cell_dir.name

    provider = target_provider.strip().lower() or "manual"
    if provider not in SUPPORTED_TARGETS:
        raise ValueError(
            f"Unsupported target_provider '{target_provider}'. Allowed: {sorted(SUPPORTED_TARGETS)}"
        )

    lab_terms = _load_terms_file(lab_root / PROTECTED_TERMS_FILE)
    cell_terms = _load_terms_file(cell_dir / PROTECTED_TERMS_FILE)
    combined_terms = _merge_terms(lab_terms, cell_terms)

    vault = _load_token_vault(cell_dir, clean_slug)
    existing_map = dict(vault.get("placeholder_to_original", {}))

    scan = scan_and_redact(text, protected_terms=combined_terms, existing_map=existing_map)

    # Persist updated reversible token vault strictly inside the cell with 0600 permissions.
    merged_p2o = dict(existing_map)
    merged_p2o.update(scan["token_map"])
    merged_o2p = {orig: ph for ph, orig in merged_p2o.items()}
    vault["updated_at"] = _utc_now()
    vault["placeholder_to_original"] = merged_p2o
    vault["original_to_placeholder"] = merged_o2p
    _write_private_json(cell_dir / TOKEN_VAULT_FILE, vault)

    handoff_id = f"HND-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-{secrets.token_hex(4).upper()}"
    created_at = _utc_now()
    handoff_record: dict[str, Any] = {
        "schema": HANDOFF_SCHEMA,
        "lab_id": manifest.get("lab_id"),
        "handoff_id": handoff_id,
        "cell_slug": clean_slug,
        "target_provider": provider,
        "created_at": created_at,
        "status": "PENDING_APPROVAL",
        "sanitized_text": scan["sanitized_text"],
        "redactions": scan["redactions"],
        "redaction_count": scan["redaction_count"],
        "category_counts": scan["category_counts"],
        "placeholder_keys": sorted(scan["token_map"].keys()),
        "raw_sha384": scan["raw_sha384"],
        "sanitized_sha384": scan["sanitized_sha384"],
        "residual_hits": scan["residual_hits"],
        "raw_ip_transmitted": False,
        "sister_verifier": "mono (2,-1)",
        "approved_at": None,
        "approver": None,
        "egress_ledger_seq": None,
        "egress_ledger_entry_hash": None,
        "network_calls": 0,
        "constitutional": constitutional_snapshot(),
    }

    handoff_path = _resolve_contained(cell_dir, "handoffs", f"{handoff_id}.json")
    _write_private_json(handoff_path, handoff_record)

    if approve:
        return approve_handoff(
            lab_root,
            clean_slug,
            handoff_id,
            approver=approver or "researcher",
        )

    return {
        "lab_dir": str(lab_root),
        "handoff_path": str(handoff_path),
        **handoff_record,
    }


def approve_handoff(
    lab_dir: str | Path,
    cell_slug: str,
    handoff_id: str,
    *,
    approver: str = "researcher",
) -> dict[str, Any]:
    """Verify zero residual sensitive spans and record a SHA-384 egress receipt."""
    lab_root, _ = _require_lab(lab_dir)
    cell_dir, _ = _require_cell(lab_root, cell_slug)
    clean_slug = cell_dir.name
    clean_hid = _validate_slug(handoff_id, "handoff_id")

    handoff_path = _resolve_contained(cell_dir, "handoffs", f"{clean_hid}.json")
    if not handoff_path.is_file():
        raise FileNotFoundError(f"Handoff '{clean_hid}' not found in cell '{clean_slug}'.")

    handoff = json.loads(handoff_path.read_text(encoding="utf-8"))
    if handoff.get("status") == "APPROVED":
        raise ValueError(f"Handoff '{clean_hid}' is already approved.")

    # Fail-closed double check: stored residual_hits == 0 AND live re-scan == 0.
    if int(handoff.get("residual_hits", 1)) != 0:
        raise ValueError(
            f"Refusing to approve handoff '{clean_hid}': recorded residual_hits={handoff.get('residual_hits')}."
        )
    combined_terms = _merge_terms(
        _load_terms_file(lab_root / PROTECTED_TERMS_FILE),
        _load_terms_file(cell_dir / PROTECTED_TERMS_FILE),
    )
    rescan = _collect_sensitive_spans(str(handoff.get("sanitized_text", "")), protected_terms=combined_terms)
    if rescan:
        raise ValueError(
            f"Refusing to approve handoff '{clean_hid}': live verification detected {len(rescan)} residual sensitive spans."
        )

    clean_approver = approver.strip() or "researcher"
    provider = str(handoff.get("target_provider", "manual"))
    redaction_count = int(handoff.get("redaction_count", 0))

    ledger_entry = add_event(
        lab_root / EGRESS_LEDGER_DIR,
        event_type="lab_selective_egress",
        summary=(
            f"Approved sanitized handoff {clean_hid} from cell '{clean_slug}' "
            f"to {provider} ({redaction_count} redactions, 0 residual hits)"
        ),
        payload={
            "handoff_id": clean_hid,
            "cell_slug": clean_slug,
            "target_provider": provider,
            "approver": clean_approver,
            "raw_ip_transmitted": False,
            "raw_sha384": handoff["raw_sha384"],
            "sanitized_sha384": handoff["sanitized_sha384"],
            "redaction_count": redaction_count,
            "category_counts": handoff.get("category_counts", {}),
            "residual_hits": 0,
            "sister_verifier": "mono (2,-1)",
            "network_calls": 0,
        },
        actor=clean_approver,
    )

    handoff["status"] = "APPROVED"
    handoff["approved_at"] = _utc_now()
    handoff["approver"] = clean_approver
    handoff["egress_ledger_seq"] = ledger_entry["seq"]
    handoff["egress_ledger_entry_hash"] = ledger_entry["entry_hash"]
    _write_private_json(handoff_path, handoff)

    return {
        "lab_dir": str(lab_root),
        "handoff_path": str(handoff_path),
        **handoff,
        "ledger_entry": ledger_entry,
    }


def rehydrate_response(
    lab_dir: str | Path,
    cell_slug: str,
    handoff_id: str,
    response_text: str,
) -> dict[str, Any]:
    """Re-hydrate opaque placeholders inside an external AI reply strictly locally."""
    lab_root, _ = _require_lab(lab_dir)
    cell_dir, _ = _require_cell(lab_root, cell_slug)
    clean_slug = cell_dir.name
    clean_hid = _validate_slug(handoff_id, "handoff_id")

    handoff_path = _resolve_contained(cell_dir, "handoffs", f"{clean_hid}.json")
    if not handoff_path.is_file():
        raise FileNotFoundError(f"Handoff '{clean_hid}' not found in cell '{clean_slug}'.")

    vault = _load_token_vault(cell_dir, clean_slug)
    token_map = dict(vault.get("placeholder_to_original", {}))
    restored = rehydrate_with_map(response_text, token_map)
    return {
        "lab_dir": str(lab_root),
        "cell_slug": clean_slug,
        "handoff_id": clean_hid,
        **restored,
    }


def verify_lab_egress(lab_dir: str | Path) -> dict[str, Any]:
    """Verify the SHA-384 egress ledger chain and local vault 0600 permissions."""
    lab_root, manifest = _require_lab(lab_dir)
    ledger_dir = lab_root / EGRESS_LEDGER_DIR
    ledger_ver = verify_case(ledger_dir)
    ledger_status = get_case_status(ledger_dir)
    egress_events = [
        e for e in ledger_status.get("entries", []) if e.get("event_type") == "lab_selective_egress"
    ]

    perm_issues: list[str] = []
    private_files: list[Path] = [lab_root / PROTECTED_TERMS_FILE]

    cell_count = 0
    approved_handoffs = 0
    pending_handoffs = 0
    cells_root = lab_root / CELLS_DIR
    if cells_root.is_dir():
        for entry in sorted(cells_root.iterdir(), key=lambda p: p.name):
            if not entry.is_dir() or not (entry / CELL_META_FILE).is_file():
                continue
            cell_count += 1
            private_files.append(entry / PROTECTED_TERMS_FILE)
            private_files.append(entry / TOKEN_VAULT_FILE)
            h_dir = entry / "handoffs"
            if h_dir.is_dir():
                for h_file in sorted(h_dir.glob("*.json")):
                    try:
                        h_doc = json.loads(h_file.read_text(encoding="utf-8"))
                        if h_doc.get("status") == "APPROVED":
                            approved_handoffs += 1
                        else:
                            pending_handoffs += 1
                    except Exception as exc:
                        perm_issues.append(f"Corrupt handoff metadata {h_file.name}: {exc}")

    for pfile in private_files:
        if pfile.is_file():
            mode = stat.S_IMODE(pfile.stat().st_mode)
            if mode != 0o600:
                perm_issues.append(f"{pfile} has mode {oct(mode)} (expected 0o600)")

    rt_root = lab_root / ROUNDTABLES_DIR
    roundtable_count = len(list(rt_root.glob("*.json"))) if rt_root.is_dir() else 0

    return {
        "valid": bool(ledger_ver["valid"]),
        "lab_dir": str(lab_root),
        "lab_id": manifest.get("lab_id"),
        "lab_name": manifest.get("name"),
        "hash_algorithm": "sha384",
        "entries_checked": ledger_ver["entries_checked"],
        "head_hash": ledger_ver["head_hash"],
        "egress_event_count": len(egress_events),
        "cell_count": cell_count,
        "roundtable_count": roundtable_count,
        "approved_handoffs": approved_handoffs,
        "pending_handoffs": pending_handoffs,
        "vault_permissions_ok": len(perm_issues) == 0,
        "permission_issues": perm_issues,
        "errors": list(ledger_ver.get("errors", [])),
        "ledger_verification": ledger_ver,
        "sister_verifier": "mono (2,-1)",
        "network_calls": 0,
        "constitutional": constitutional_snapshot(),
    }
