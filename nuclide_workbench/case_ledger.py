"""CEROTTO-aligned SHA-384 hash-chained forensic case ledger.

Maintains a tamper-evident append-only case directory uniting binary RE triage
receipts, MCP firewall audits, CNSA 2.0 CBOM/SARIF scans, and analyst events
into one verifiable SHA-384 hash chain.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Final

from . import __version__, constitutional_snapshot
from .engines import resolve_engine_path

CASE_SCHEMA: Final[str] = "nuclide-cerotto-case/v1"
GENESIS_HASH: Final[str] = "0" * 96
CASE_META_FILE: Final[str] = "case.json"
LEDGER_FILE: Final[str] = "ledger.jsonl"
ARTIFACTS_DIR: Final[str] = "artifacts"


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canonical_json(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _compute_entry_hash(entry_without_hash: dict[str, Any]) -> str:
    return hashlib.sha384(_canonical_json(entry_without_hash)).hexdigest()


def _safe_filename(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._")
    return cleaned or "artifact"


def _hash_file_digests(file_path: Path) -> tuple[str, str, int]:
    h256 = hashlib.sha256()
    h384 = hashlib.sha384()
    total = 0
    with file_path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h256.update(chunk)
            h384.update(chunk)
            total += len(chunk)
    return h256.hexdigest(), h384.hexdigest(), total


def _read_entries(case_dir: Path) -> list[dict[str, Any]]:
    ledger_path = case_dir / LEDGER_FILE
    if not ledger_path.is_file():
        return []
    entries: list[dict[str, Any]] = []
    for raw_line in ledger_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        entries.append(json.loads(line))
    return entries


def init_case(
    case_dir: str | Path,
    *,
    title: str = "Nuclide Security Investigation",
    case_id: str | None = None,
    actor: str = "nuclide-workbench",
) -> dict[str, Any]:
    """Initialize a new CEROTTO-aligned SHA-384 forensic case directory."""
    root = Path(case_dir).expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True)
    (root / ARTIFACTS_DIR).mkdir(exist_ok=True)

    meta_path = root / CASE_META_FILE
    if meta_path.exists():
        raise FileExistsError(f"Case ledger already initialized at {root}")

    created_at = _utc_now()
    cid = case_id or f"CASE-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{secrets.token_hex(4).upper()}"
    cerotto_path = resolve_engine_path("cerotto")
    meta = {
        "schema": CASE_SCHEMA,
        "case_id": cid,
        "title": title.strip() or "Nuclide Security Investigation",
        "created_at": created_at,
        "workbench_version": __version__,
        "hash_algorithm": "sha384",
        "genesis_hash": GENESIS_HASH,
        "cerotto_engine_available": cerotto_path is not None,
        "constitutional": constitutional_snapshot(),
    }
    meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")

    # Write genesis sequence-1 event into ledger.jsonl.
    entry = add_event(
        root,
        event_type="case_init",
        summary=f"Initialized case {cid}: {meta['title']}",
        payload={"case_id": cid, "title": meta["title"], "hash_algorithm": "sha384"},
        actor=actor,
    )
    return {
        "case_dir": str(root),
        "meta": meta,
        "genesis_entry": entry,
    }


def add_event(
    case_dir: str | Path,
    *,
    event_type: str,
    summary: str,
    payload: dict[str, Any] | None = None,
    actor: str = "nuclide-workbench",
) -> dict[str, Any]:
    """Append a SHA-384 hash-chained forensic event to ledger.jsonl."""
    root = Path(case_dir).expanduser().resolve()
    if not (root / CASE_META_FILE).is_file():
        raise FileNotFoundError(f"Case metadata not found at {root}. Run 'nuclide case init' first.")

    entries = _read_entries(root)
    if entries:
        prev_hash = str(entries[-1].get("entry_hash", ""))
        seq = int(entries[-1].get("seq", len(entries))) + 1
    else:
        prev_hash = GENESIS_HASH
        seq = 1

    body: dict[str, Any] = {
        "seq": seq,
        "timestamp": _utc_now(),
        "event_type": event_type.strip() or "analyst_event",
        "actor": actor.strip() or "nuclide-workbench",
        "summary": summary.strip(),
        "payload": payload if payload is not None else {},
        "prev_hash": prev_hash,
    }
    entry_hash = _compute_entry_hash(body)
    record = {**body, "entry_hash": entry_hash}

    ledger_path = root / LEDGER_FILE
    with ledger_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n")
    return record


def add_artifact(
    case_dir: str | Path,
    artifact_path: str | Path,
    *,
    category: str = "evidence",
    summary: str | None = None,
    actor: str = "nuclide-workbench",
    extra_metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Hash a file strictly read-only, save an artifact receipt, and append to the ledger."""
    root = Path(case_dir).expanduser().resolve()
    if not (root / CASE_META_FILE).is_file():
        raise FileNotFoundError(f"Case metadata not found at {root}. Run 'nuclide case init' first.")

    src = Path(artifact_path).expanduser().resolve()
    if not src.is_file():
        raise FileNotFoundError(f"Artifact file not found: {src}")

    sha256_hex, sha384_hex, size_bytes = _hash_file_digests(src)
    receipt_name = f"{sha384_hex[:16]}_{_safe_filename(src.name)}.receipt.json"
    receipt_path = root / ARTIFACTS_DIR / receipt_name
    receipt = {
        "schema": "nuclide-artifact-receipt/v1",
        "recorded_at": _utc_now(),
        "category": category,
        "filename": src.name,
        "source_path": str(src),
        "size_bytes": size_bytes,
        "sha256": sha256_hex,
        "sha384": sha384_hex,
        "read_only_ingested": True,
        "metadata": extra_metadata or {},
    }
    receipt_bytes = json.dumps(receipt, indent=2, sort_keys=True).encode("utf-8") + b"\n"
    receipt_path.write_bytes(receipt_bytes)
    receipt_sha384 = hashlib.sha384(receipt_bytes).hexdigest()

    entry = add_event(
        root,
        event_type="artifact_ingested",
        summary=summary or f"Ingested {category} artifact: {src.name} ({size_bytes} bytes)",
        payload={
            "category": category,
            "filename": src.name,
            "source_path": str(src),
            "size_bytes": size_bytes,
            "sha256": sha256_hex,
            "sha384": sha384_hex,
            "receipt_relpath": f"{ARTIFACTS_DIR}/{receipt_name}",
            "receipt_sha384": receipt_sha384,
        },
        actor=actor,
    )
    return {"receipt": receipt, "receipt_path": str(receipt_path), "entry": entry}


def verify_case(case_dir: str | Path) -> dict[str, Any]:
    """Verify every SHA-384 chain link and artifact receipt inside case_dir."""
    root = Path(case_dir).expanduser().resolve()
    errors: list[str] = []

    meta_path = root / CASE_META_FILE
    ledger_path = root / LEDGER_FILE
    if not meta_path.is_file():
        return {
            "valid": False,
            "case_dir": str(root),
            "entries_checked": 0,
            "head_hash": None,
            "errors": [f"Missing {CASE_META_FILE}"],
            "cerotto_aligned": True,
        }

    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return {
            "valid": False,
            "case_dir": str(root),
            "entries_checked": 0,
            "head_hash": None,
            "errors": [f"Invalid {CASE_META_FILE}: {exc}"],
            "cerotto_aligned": True,
        }

    if meta.get("schema") != CASE_SCHEMA:
        errors.append(f"Unexpected schema: {meta.get('schema')}")
    if meta.get("hash_algorithm") != "sha384":
        errors.append(f"Unexpected hash algorithm: {meta.get('hash_algorithm')}")

    if not ledger_path.is_file():
        errors.append(f"Missing {LEDGER_FILE}")
        return {
            "valid": False,
            "case_dir": str(root),
            "case_id": meta.get("case_id"),
            "entries_checked": 0,
            "head_hash": None,
            "errors": errors,
            "cerotto_aligned": True,
        }

    expected_prev = GENESIS_HASH
    head_hash: str | None = None
    entries_checked = 0
    raw_lines = [ln for ln in ledger_path.read_text(encoding="utf-8").splitlines() if ln.strip()]

    for idx, line in enumerate(raw_lines, start=1):
        try:
            record = json.loads(line)
        except Exception as exc:
            errors.append(f"Line {idx}: malformed JSON ({exc})")
            continue

        if not isinstance(record, dict):
            errors.append(f"Line {idx}: ledger record is not a JSON object")
            continue

        entries_checked += 1
        seq = record.get("seq")
        if seq != idx:
            errors.append(f"Line {idx}: sequence mismatch (expected {idx}, got {seq})")

        prev_hash = str(record.get("prev_hash", ""))
        if not hmac.compare_digest(prev_hash, expected_prev):
            errors.append(
                f"Seq {idx}: broken prev_hash chain (expected {expected_prev[:16]}..., got {prev_hash[:16]}...)"
            )

        stored_hash = str(record.get("entry_hash", ""))
        body = {k: v for k, v in record.items() if k != "entry_hash"}
        recomputed = _compute_entry_hash(body)
        if not hmac.compare_digest(stored_hash, recomputed):
            errors.append(
                f"Seq {idx}: SHA-384 entry_hash tamper detected (expected {recomputed[:16]}..., got {stored_hash[:16]}...)"
            )

        # Verify stored receipt integrity if referenced.
        payload = record.get("payload")
        if isinstance(payload, dict) and payload.get("receipt_relpath"):
            rel = str(payload["receipt_relpath"])
            receipt_file = (root / rel).resolve()
            try:
                receipt_file.relative_to(root)
            except ValueError:
                errors.append(f"Seq {idx}: receipt path escapes case directory ({rel})")
            else:
                if not receipt_file.is_file():
                    errors.append(f"Seq {idx}: missing artifact receipt ({rel})")
                else:
                    actual_rhash = hashlib.sha384(receipt_file.read_bytes()).hexdigest()
                    expected_rhash = str(payload.get("receipt_sha384", ""))
                    if expected_rhash and not hmac.compare_digest(actual_rhash, expected_rhash):
                        errors.append(f"Seq {idx}: artifact receipt tampered ({rel})")

        expected_prev = stored_hash
        head_hash = stored_hash

    if entries_checked == 0:
        errors.append("Ledger contains zero entries")

    return {
        "valid": len(errors) == 0,
        "case_dir": str(root),
        "case_id": meta.get("case_id"),
        "title": meta.get("title"),
        "hash_algorithm": "sha384",
        "entries_checked": entries_checked,
        "head_hash": head_hash,
        "errors": errors,
        "cerotto_aligned": True,
        "constitutional": constitutional_snapshot(),
    }


def get_case_status(case_dir: str | Path) -> dict[str, Any]:
    """Return case metadata, verification state, and full event timeline."""
    root = Path(case_dir).expanduser().resolve()
    verification = verify_case(root)
    meta_path = root / CASE_META_FILE
    meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.is_file() else {}
    entries = _read_entries(root) if (root / LEDGER_FILE).is_file() else []
    artifacts = [e for e in entries if e.get("event_type") == "artifact_ingested"]
    cerotto_path = resolve_engine_path("cerotto")
    return {
        "case_dir": str(root),
        "initialized": meta_path.is_file(),
        "meta": meta,
        "verification": verification,
        "entry_count": len(entries),
        "artifact_count": len(artifacts),
        "entries": entries,
        "cerotto_engine_available": cerotto_path is not None,
        "cerotto_path": str(cerotto_path) if cerotto_path else None,
        "constitutional": constitutional_snapshot(),
    }


def export_report(
    case_dir: str | Path,
    *,
    output_path: str | Path | None = None,
    fmt: str = "json",
) -> dict[str, Any]:
    """Export a tamper-verified forensic case report in JSON or Markdown."""
    status = get_case_status(case_dir)
    exported_at = _utc_now()
    report_body: dict[str, Any] = {
        "schema": "nuclide-case-report/v1",
        "exported_at": exported_at,
        "case_id": status["meta"].get("case_id"),
        "title": status["meta"].get("title"),
        "case_dir": status["case_dir"],
        "verification": status["verification"],
        "entry_count": status["entry_count"],
        "artifact_count": status["artifact_count"],
        "entries": status["entries"],
        "constitutional": constitutional_snapshot(),
    }
    report_body["report_sha384"] = hashlib.sha384(_canonical_json(report_body)).hexdigest()

    if fmt == "md":
        lines = [
            f"# Nuclide Forensic Case Report: {report_body['case_id']}",
            "",
            f"- Title: {report_body['title']}",
            f"- Exported At: {exported_at}",
            f"- Chain Valid: {report_body['verification']['valid']}",
            f"- Entries Checked: {report_body['verification']['entries_checked']}",
            f"- Head SHA-384: `{report_body['verification']['head_hash']}`",
            f"- Report SHA-384: `{report_body['report_sha384']}`",
            "",
            "## Timeline",
            "",
            "| Seq | Timestamp | Event Type | Actor | Summary | Entry SHA-384 (prefix) |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        for entry in status["entries"]:
            lines.append(
                f"| {entry['seq']} | {entry['timestamp']} | {entry['event_type']} | "
                f"{entry['actor']} | {entry['summary'].replace('|', '/')} | `{entry['entry_hash'][:16]}` |"
            )
        rendered = "\n".join(lines) + "\n"
    else:
        rendered = json.dumps(report_body, indent=2) + "\n"

    if output_path is not None:
        out = Path(output_path).expanduser().resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(rendered, encoding="utf-8")
        report_body["written_to"] = str(out)

    report_body["rendered"] = rendered
    return report_body
