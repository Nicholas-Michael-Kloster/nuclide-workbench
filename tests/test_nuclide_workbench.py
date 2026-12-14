"""Comprehensive verification suite for Nuclide Workbench v1.0.0."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
import struct
import tarfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from nuclide_workbench import CONSTITUTIONAL_INVARIANTS, __version__
from nuclide_workbench.case_ledger import (
    add_artifact,
    add_event,
    export_report,
    init_case,
    verify_case,
)
from nuclide_workbench.cli import main as cli_main
from nuclide_workbench.crypto_audit import scan_crypto_path, scan_crypto_text
from nuclide_workbench.engines import discover_engines, triage_binary_file
from nuclide_workbench.firewall_audit import (
    audit_mcp_config_data,
    audit_mcp_path,
    build_kevlar_launch_cmd,
)
from nuclide_workbench.gui_server import create_server, run_gui_self_test
from nuclide_workbench.license import (
    load_active_license,
    verify_license_data,
    verify_license_file,
)
from nuclide_workbench.metacog_gate import (
    accessible_volume,
    evaluate_metacog_gate,
    make_bandpass_ruler,
    ruler_quadratic,
    ruler_quartic,
    ruler_uniform,
    sorted_knot_layer_cake,
)
from scripts.nuclide_keygen import init_keypair, sign_license
from scripts.package_release import build_offline_release

REPO_ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# 1. Offline Ed25519 License Verification & Keygen Tests
# ---------------------------------------------------------------------------
def test_ed25519_license_sign_verify_and_pure_python_agreement(tmp_path: Path) -> None:
    key_dir = tmp_path / "founder-keys"
    key_info = init_keypair(key_dir)
    pub_b64 = key_info["public_key_b64"]
    assert key_info["status"] == "created"
    priv_mode = stat.S_IMODE(Path(key_info["private_key_path"]).stat().st_mode)
    assert priv_mode == 0o600

    lic_path = tmp_path / "acme_pro.lic"
    sign_license(
        key_dir=key_dir,
        customer="Acme Defense Labs",
        tier="pro",
        seats=5,
        days=365,
        perpetual=False,
        output_path=lic_path,
    )

    res_crypto = verify_license_file(lic_path, public_key_b64=pub_b64, force_pure_python=False)
    res_stdlib = verify_license_file(lic_path, public_key_b64=pub_b64, force_pure_python=True)

    assert res_crypto["valid"] is True
    assert res_stdlib["valid"] is True
    assert res_crypto["tier"] == "pro"
    assert res_stdlib["tier"] == "pro"
    assert res_crypto["seats"] == 5
    assert res_crypto["telemetry_enabled"] is False
    assert res_stdlib["verifier"] == "stdlib-rfc8032-ed25519"


def test_ed25519_license_tamper_wrong_key_and_expiration(tmp_path: Path) -> None:
    key_dir = tmp_path / "founder-a"
    other_dir = tmp_path / "founder-b"
    pub_a = init_keypair(key_dir)["public_key_b64"]
    pub_b = init_keypair(other_dir)["public_key_b64"]

    lic_path = tmp_path / "customer.lic"
    sign_license(
        key_dir=key_dir,
        customer="Org Alpha",
        tier="team",
        seats=10,
        days=30,
        perpetual=False,
        output_path=lic_path,
    )

    # Wrong public key must fail cleanly.
    wrong_key = verify_license_file(lic_path, public_key_b64=pub_b)
    assert wrong_key["valid"] is False
    assert wrong_key["reason"] == "tampered_signature"

    # Tampered payload field (tier escalation attempt) must fail on both verifiers.
    doc = json.loads(lic_path.read_text(encoding="utf-8"))
    tampered = json.loads(json.dumps(doc))
    tampered["payload"]["tier"] = "enterprise"
    assert verify_license_data(tampered, public_key_b64=pub_a)["valid"] is False
    assert verify_license_data(tampered, public_key_b64=pub_a, force_pure_python=True)["valid"] is False

    # Bit-flipped signature must fail.
    raw_sig = bytearray(base64.b64decode(doc["signature"]))
    raw_sig[0] ^= 0xFF
    bad_sig_doc = dict(doc)
    bad_sig_doc["signature"] = base64.b64encode(bytes(raw_sig)).decode("ascii")
    assert verify_license_data(bad_sig_doc, public_key_b64=pub_a)["valid"] is False

    # Expiration detection via future now_utc.
    future = datetime.now(timezone.utc) + timedelta(days=45)
    expired = verify_license_file(lic_path, public_key_b64=pub_a, now_utc=future)
    assert expired["valid"] is False
    assert expired["reason"] == "expired"

    # Not-yet-valid detection via past now_utc.
    past = datetime.now(timezone.utc) - timedelta(days=5)
    early = verify_license_file(lic_path, public_key_b64=pub_a, now_utc=past)
    assert early["valid"] is False
    assert early["reason"] == "not_yet_valid"


def test_keygen_refuses_writing_inside_repo() -> None:
    with pytest.raises(ValueError, match="Refusing to write private signing keys"):
        init_keypair(REPO_ROOT / "illegal_keys")


def test_community_license_fallback_offline(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("NUCLIDE_LICENSE_PATH", raising=False)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    lic = load_active_license()
    assert lic["valid"] is True
    assert lic["tier"] == "community"
    assert lic["offline"] is True
    assert lic["telemetry_enabled"] is False


# ---------------------------------------------------------------------------
# 2. Engine Auto-Discovery & Read-Only Binary RE Triage Tests
# ---------------------------------------------------------------------------
def test_engine_discovery_handles_airgapped_standalone() -> None:
    engines = discover_engines(
        overrides={
            "ablation": "/nonexistent/airgap/ablation",
            "kevlar": "/nonexistent/airgap/kevlar",
            "cerotto": "/nonexistent/airgap/cerotto",
            "cryptogate": "/nonexistent/airgap/cryptogate",
            "metacog_gate": "/nonexistent/airgap/metacog",
            "zoe_aza": "/nonexistent/airgap/aza",
        }
    )
    assert len(engines) == 6
    for info in engines.values():
        assert info["installed"] is False
        assert info["status"] == "standalone_fallback"
        assert info["fallback_mode"]


def test_re_triage_elf_pe_and_strict_no_execution(tmp_path: Path) -> None:
    # 64-bit little-endian AArch64 ELF header
    elf = bytearray(64)
    elf[0:4] = b"\x7fELF"
    elf[4] = 2
    elf[5] = 1
    elf[6] = 1
    struct.pack_into("<HHI", elf, 16, 3, 0xB7, 1)  # ET_DYN, AArch64
    struct.pack_into("<QQQIHHHHH", elf, 24, 0x401000, 64, 0, 0, 64, 56, 2, 64, 5)
    elf_path = tmp_path / "arm64.elf"
    elf_path.write_bytes(bytes(elf))

    res_elf = triage_binary_file(elf_path)
    assert res_elf["read_only"] is True
    assert res_elf["executed"] is False
    assert res_elf["sha256"] == hashlib.sha256(bytes(elf)).hexdigest()
    assert res_elf["sha384"] == hashlib.sha384(bytes(elf)).hexdigest()
    assert res_elf["header"]["format"] == "ELF"
    assert res_elf["header"]["bits"] == 64
    assert "AArch64" in res_elf["header"]["architecture"]
    assert res_elf["header"]["section_headers"] == 5

    # Minimal PE32+ (AMD64) header
    pe = bytearray(256)
    pe[0:2] = b"MZ"
    struct.pack_into("<I", pe, 60, 0x80)
    pe[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", pe, 0x84, 0x8664, 4, 1700000000, 0, 0, 240, 0x0002)
    struct.pack_into("<H", pe, 0x84 + 20, 0x20B)  # PE32+
    pe_path = tmp_path / "sample.exe"
    pe_path.write_bytes(bytes(pe))

    res_pe = triage_binary_file(pe_path)
    assert res_pe["header"]["format"] == "PE"
    assert res_pe["header"]["subtype"] == "PE32+"
    assert res_pe["header"]["bits"] == 64
    assert "AMD64" in res_pe["header"]["architecture"]

    # Executable script that MUST NEVER be executed during triage
    marker = tmp_path / "must_not_exist.flag"
    script_path = tmp_path / "untrusted.sh"
    script_path.write_text(f"#!/bin/sh\ntouch {marker}\n", encoding="utf-8")
    os.chmod(script_path, 0o755)
    res_script = triage_binary_file(script_path)
    assert res_script["header"]["format"] == "Script"
    assert res_script["executed"] is False
    assert not marker.exists()


# ---------------------------------------------------------------------------
# 3. MCP Firewall Auditor Tests
# ---------------------------------------------------------------------------
def test_firewall_audit_detects_all_risk_classes_and_redacts_secrets(tmp_path: Path) -> None:
    # Assemble synthetic test token dynamically so static scanners see zero literal credentials.
    synthetic_val = "sk-proj-" + ("9" * 24)
    risky_cfg = {
        "mcpServers": {
            "dangerous_shell": {
                "command": "bash",
                "args": ["-c", "cat /etc/passwd | head"],
                "env": {"PROVIDER_API_KEY": synthetic_val},
                "autoApprove": ["*"],
            },
            "broad_fs": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"],
            },
            "remote_http": {
                "url": "http://mcp.untrusted.example/sse",
            },
        }
    }
    cfg_path = tmp_path / "mcp_config.json"
    cfg_path.write_text(json.dumps(risky_cfg), encoding="utf-8")

    res = audit_mcp_path(cfg_path)
    assert res["status"] == "FAIL"
    assert res["servers_audited"] == 3
    rule_ids = {f["rule_id"] for f in res["findings"]}
    assert {"FW-001", "FW-002", "FW-003", "FW-004", "FW-005", "FW-006", "FW-007"}.issubset(rule_ids)
    # Secret must never be echoed verbatim in audit output.
    assert synthetic_val not in json.dumps(res)

    # Hardened KEVLAR-wrapped config must PASS.
    safe_cfg = {
        "mcpServers": {
            "pinned_local": {
                "command": "kevlar",
                "args": ["--mode", "strict", "--", "/usr/bin/python3", "/opt/safe/server.py"],
                "env": {"SERVICE_TOKEN": "${SERVICE_TOKEN}"},
            }
        }
    }
    res_safe = audit_mcp_config_data(safe_cfg)
    assert res_safe["status"] == "PASS"
    assert res_safe["severity_counts"]["CRITICAL"] == 0
    assert res_safe["severity_counts"]["HIGH"] == 0

    # KEVLAR proxy command builder
    cmd = build_kevlar_launch_cmd(["python3", "srv.py"], mode="strict", log_path="/tmp/k.jsonl")
    assert "--mode" in cmd and "strict" in cmd and "--" in cmd


# ---------------------------------------------------------------------------
# 4. CEROTTO-Aligned SHA-384 Forensic Case Ledger Tests
# ---------------------------------------------------------------------------
def test_case_ledger_chain_verification_and_tamper_detection(tmp_path: Path) -> None:
    case_dir = tmp_path / "case_001"
    evidence = tmp_path / "sample.bin"
    evidence.write_bytes(b"forensic evidence payload 0123456789")

    init_res = init_case(case_dir, title="Incident 2026-01")
    assert init_res["meta"]["hash_algorithm"] == "sha384"

    art_res = add_artifact(case_dir, evidence, category="binary_sample")
    assert art_res["receipt"]["sha384"] == hashlib.sha384(evidence.read_bytes()).hexdigest()

    add_event(
        case_dir,
        event_type="firewall_audit",
        summary="Completed MCP firewall review",
        payload={"findings": 0},
    )

    ver_ok = verify_case(case_dir)
    assert ver_ok["valid"] is True
    assert ver_ok["entries_checked"] == 3
    assert ver_ok["cerotto_aligned"] is True

    # Export JSON and Markdown reports before tampering.
    rep_json = export_report(case_dir, output_path=tmp_path / "report.json", fmt="json")
    assert len(rep_json["report_sha384"]) == 96
    rep_md = export_report(case_dir, output_path=tmp_path / "report.md", fmt="md")
    assert "# Nuclide Forensic Case Report:" in rep_md["rendered"]

    # Tamper test 1: alter artifact receipt on disk.
    receipt_file = Path(art_res["receipt_path"])
    original_receipt = receipt_file.read_bytes()
    receipt_file.write_bytes(original_receipt + b" ")
    ver_tampered_receipt = verify_case(case_dir)
    assert ver_tampered_receipt["valid"] is False
    assert any("artifact receipt tampered" in e for e in ver_tampered_receipt["errors"])
    receipt_file.write_bytes(original_receipt)
    assert verify_case(case_dir)["valid"] is True

    # Tamper test 2: alter summary inside ledger.jsonl.
    ledger_path = case_dir / "ledger.jsonl"
    tampered_text = ledger_path.read_text(encoding="utf-8").replace(
        "Completed MCP firewall review", "Altered MCP firewall review"
    )
    ledger_path.write_text(tampered_text, encoding="utf-8")
    ver_tampered_ledger = verify_case(case_dir)
    assert ver_tampered_ledger["valid"] is False
    assert any("SHA-384 entry_hash tamper detected" in e for e in ver_tampered_ledger["errors"])


# ---------------------------------------------------------------------------
# 5. CryptoGate CNSA 2.0 CBOM & SARIF Scanner Tests
# ---------------------------------------------------------------------------
def test_crypto_audit_cbom_and_sarif_generation(tmp_path: Path) -> None:
    sample_code = "\n".join(
        [
            "import hashlib, ssl",
            "h1 = hashlib.md5(b'legacy').hexdigest()",
            "h2 = hashlib.sha1(b'legacy').hexdigest()",
            "cipher = 'TripleDES'  # forbidden",
            "stream = 'RC4'",
            "key = rsa.generate_private_key(key_size=1024)",
            "ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_1)",
            "# compliant targets: AES-256-GCM SHA-384 ML-KEM-1024 ML-DSA-87 TLSv1.3",
        ]
    )
    res = scan_crypto_text(sample_code, filename="legacy_crypto.py")
    algos = {f["algorithm"] for f in res["findings"]}
    assert {"MD5", "SHA-1", "DES/3DES", "RC4", "RSA-1024", "TLS 1.0/1.1"}.issubset(algos)
    assert res["grade"] in ("D", "F")

    cbom = res["cbom"]
    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["specVersion"] == "1.5"
    assert cbom["serialNumber"].startswith("urn:uuid:")
    assert len(cbom["components"]) >= 6

    sarif = res["sarif"]
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1
    assert len(sarif["runs"][0]["results"]) == res["finding_count"]

    # Directory scan (both delegated and standalone)
    src_file = tmp_path / "app.py"
    src_file.write_text(sample_code, encoding="utf-8")
    dir_standalone = scan_crypto_path(tmp_path, delegate=False)
    assert dir_standalone["engine"] == "standalone-cnsa2"
    assert dir_standalone["finding_count"] >= 6
    dir_delegated = scan_crypto_path(tmp_path, delegate=True)
    assert dir_delegated["cbom"]["bomFormat"] == "CycloneDX"
    assert dir_delegated["sarif"]["version"] == "2.1.0"


# ---------------------------------------------------------------------------
# 6. Operational Metacognition Kloster Gate Tests
# ---------------------------------------------------------------------------
def test_metacog_gate_exact_math_and_decisions() -> None:
    probs = [0.70, 0.20, 0.10]
    # Strict superlevel set: p > 0.10 holds only for 0.70 and 0.20 -> A_0.10 = 2
    assert accessible_volume(probs, 0.10) == 2
    assert accessible_volume(probs, 0.05) == 3

    # Exact sorted-knot layer-cake quadrature matches analytical sums
    assert sorted_knot_layer_cake(probs, ruler_uniform) == pytest.approx(1.0, abs=1e-12)
    assert sorted_knot_layer_cake(probs, ruler_quadratic) == pytest.approx(0.49 + 0.04 + 0.01, abs=1e-12)
    assert sorted_knot_layer_cake(probs, ruler_quartic) == pytest.approx(
        0.70**4 + 0.20**4 + 0.10**4, abs=1e-12
    )
    bp = make_bandpass_ruler(0.05, 0.45)
    expected_bp = sum(bp(x) for x in probs)
    assert sorted_knot_layer_cake(probs, bp) == pytest.approx(expected_bp, abs=1e-12)

    # Decisive -> LOCAL_EXECUTE
    decisive = evaluate_metacog_gate([0.84, 0.12, 0.04], tau=0.05)
    assert decisive["a_tau"] == 2
    assert decisive["decision"] == "LOCAL_EXECUTE"
    if decisive["bridge"]["bridge_verified"]:
        assert decisive["bridge"]["exact_match"] is True

    # Ambiguous -> ESCALATE_HIGHER_TIER
    ambig = evaluate_metacog_gate([0.34, 0.33, 0.33], tau=0.05)
    assert ambig["a_tau"] == 3
    assert ambig["decision"] == "ESCALATE_HIGHER_TIER"

    # Zero support above craft floor -> ABSTAIN_AND_WIDEN
    flat = evaluate_metacog_gate([0.02] * 50, tau=0.05, tau_min=0.05)
    assert flat["a_tau"] == 0
    assert flat["decision"] == "ABSTAIN_AND_WIDEN"


# ---------------------------------------------------------------------------
# 7. Loopback GUI Workbench & Strict CSP Tests
# ---------------------------------------------------------------------------
def test_gui_refuses_non_loopback_and_passes_self_test(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="Refusing to bind non-loopback"):
        create_server(host="0.0.0.0", port=0, case_dir=tmp_path / "c")

    report = run_gui_self_test()
    assert report["passed"] is True
    for check_name, passed in report["checks"].items():
        assert passed is True, f"GUI self-test check failed: {check_name}"


# ---------------------------------------------------------------------------
# 8. CLI End-to-End & Deterministic Release Packager Tests
# ---------------------------------------------------------------------------
def test_cli_subcommands_end_to_end(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli_main(["status", "--json"]) == 0
    status_out = json.loads(capsys.readouterr().out)
    assert status_out["version"] == __version__

    assert cli_main(["gui", "--self-test"]) == 0
    gui_out = json.loads(capsys.readouterr().out)
    assert gui_out["passed"] is True

    sample_file = tmp_path / "code.py"
    sample_file.write_text("import hashlib\nh = hashlib.md5(b'a')\n", encoding="utf-8")
    assert cli_main(["re", "triage", str(sample_file), "--json"]) == 0
    re_out = json.loads(capsys.readouterr().out)
    assert re_out["read_only"] is True

    assert cli_main(["crypto", "scan", str(sample_file), "--format", "cbom", "--standalone"]) == 0
    cbom_out = json.loads(capsys.readouterr().out)
    assert cbom_out["bomFormat"] == "CycloneDX"

    assert cli_main(["gate", "eval", "--probs", "0.80,0.15,0.05", "--tau", "0.05", "--json"]) == 0
    gate_out = json.loads(capsys.readouterr().out)
    assert gate_out["decision"] == "LOCAL_EXECUTE"

    cdir = tmp_path / "cli_case"
    assert cli_main(["case", "init", str(cdir), "--title", "CLI Case"]) == 0
    capsys.readouterr()
    assert cli_main(["case", "add", str(cdir), "--artifact", str(sample_file)]) == 0
    capsys.readouterr()
    assert cli_main(["case", "verify", str(cdir)]) == 0
    ver_out = json.loads(capsys.readouterr().out)
    assert ver_out["valid"] is True


def test_deterministic_release_packager(tmp_path: Path) -> None:
    out_a = tmp_path / "dist_a"
    out_b = tmp_path / "dist_b"

    res_a = build_offline_release(repo_root=REPO_ROOT, output_dir=out_a, source_date_epoch=1765728000)
    res_b = build_offline_release(repo_root=REPO_ROOT, output_dir=out_b, source_date_epoch=1765728000)

    assert res_a["sha256"] == res_b["sha256"]
    assert res_a["size_bytes"] == res_b["size_bytes"]

    sums_line = Path(res_a["sums_path"]).read_text(encoding="utf-8").strip()
    assert sums_line == f"{res_a['sha256']}  {res_a['archive_name']}"

    with tarfile.open(res_a["archive_path"], "r:gz") as tf:
        names = tf.getnames()
        assert any(n.endswith("nuclide_workbench/__init__.py") for n in names)
        assert not any(n.endswith((".key", ".pem", ".lic")) for n in names)
        assert not any("/.git/" in n or "/dist/" in n for n in names)


# ---------------------------------------------------------------------------
# 9. Constitutional & Repository Hygiene Checks
# ---------------------------------------------------------------------------
def test_constitutional_invariants_and_zero_em_dashes() -> None:
    assert CONSTITUTIONAL_INVARIANTS["advisory_only"] is True
    assert CONSTITUTIONAL_INVARIANTS["clinical_action_authorized"] is False
    assert CONSTITUTIONAL_INVARIANTS["cure_claim"] is False
    assert CONSTITUTIONAL_INVARIANTS["wet_lab_validation_required"] is True
    assert CONSTITUTIONAL_INVARIANTS["sentience_claimed"] is False
    assert CONSTITUTIONAL_INVARIANTS["zoe_clone_claimed"] is False
    assert CONSTITUTIONAL_INVARIANTS["l5_agi_qualified"] is False

    for path in REPO_ROOT.rglob("*"):
        if any(part in (".git", "dist", "__pycache__", ".pytest_cache") for part in path.parts):
            continue
        if path.is_file() and path.suffix in (".py", ".md", ".toml", ".txt"):
            text = path.read_text(encoding="utf-8")
            assert "\u2014" not in text, f"Found forbidden U+2014 em dash in {path}"
