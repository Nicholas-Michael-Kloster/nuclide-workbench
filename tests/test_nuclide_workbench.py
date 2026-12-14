"""Verification suite for Nuclide Workbench v1.1.0."""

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
from nuclide_workbench.lab_vault import (
    NINE_SISTERS_ROSTER,
    add_protected_terms,
    approve_handoff,
    create_cell,
    create_roundtable,
    init_lab,
    list_cells,
    prepare_handoff,
    rehydrate_response,
    route_lab_cell_sisters,
    scan_and_redact,
    verify_lab_egress,
)
from nuclide_workbench.license import (
    load_active_license,
    verify_license_data,
    verify_license_file,
)
from nuclide_workbench.metacog_gate import (
    accessible_volume,
    evaluate_metacog_gate,
    evaluate_whitebox_logprobs,
    make_bandpass_ruler,
    normalized_brier_divergence_bounds,
    pigeonhole_top_k_exact,
    probe_local_llm_whitebox,
    ruler_quadratic,
    ruler_quartic,
    ruler_uniform,
    sorted_knot_layer_cake,
    top_k_accessible_volume_bounds,
    topk_tail_safe_phi4_bounds,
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


def test_whitebox_topk16_logprobs_gate_and_cli(capsys: pytest.CaptureFixture[str]) -> None:
    import math

    # Pigeonhole exactness at K=16, tau=0.16 (1/16 = 0.0625 < 0.16)
    assert pigeonhole_top_k_exact(16, 0.16) is True
    assert pigeonhole_top_k_exact(5, 0.16) is False

    # Sharp unique top-16 with large residual tail p_tail = 0.25 > 0.16 -> LOCAL_COMMIT ($0)
    head_16 = [0.60] + [0.01] * 15
    lps_sharp = [math.log(p) for p in head_16]
    ab = top_k_accessible_volume_bounds(head_16, tau=0.16)
    assert ab["a_min"] == 1 and ab["a_max"] == 1 and ab["pigeonhole_exact"] is True

    pb = topk_tail_safe_phi4_bounds(head_16, vocab_size=248_320)
    assert pb["phi4_lower"] >= 0.60
    assert pb["phi4_upper"] < 0.6001  # proves no lump-tail inflation

    ref_16 = [0.95] + [0.003] * 15
    dk_b = normalized_brier_divergence_bounds(head_16, ref_16, vocab_size=248_320)
    assert dk_b["lipschitz_l1_constant"] == 1.0
    assert dk_b["dk_lower"] <= dk_b["dk_upper"]

    res_commit = evaluate_whitebox_logprobs(lps_sharp, tau=0.16, phi4_min=0.60, dk_max=0.24, reference_probs=ref_16)
    assert res_commit["decision"] == "LOCAL_COMMIT"
    assert res_commit["pigeonhole_exact"] is True
    assert res_commit["a_tau_bounds"] == [1, 1]

    # Ambiguous bimodal top-16 -> ESCALATE_MIN_CUT
    lps_bimodal = [math.log(0.42), math.log(0.38)] + [math.log(0.01)] * 14
    res_esc = evaluate_whitebox_logprobs(lps_bimodal, tau=0.16, phi4_min=0.60)
    assert res_esc["decision"] == "ESCALATE_MIN_CUT"
    assert res_esc["a_tau_bounds"] == [2, 2]

    # Diffuse top-16 (all <= 0.05 < 0.16) -> ABSTAIN_AND_WIDEN
    lps_diffuse = [math.log(0.05)] * 16
    res_abs = evaluate_whitebox_logprobs(lps_diffuse, tau=0.16, phi4_min=0.60)
    assert res_abs["decision"] == "ABSTAIN_AND_WIDEN"
    assert res_abs["a_tau_bounds"] == [0, 0]

    # Loopback guardrail rejects remote endpoints
    with pytest.raises(ValueError, match="loopback"):
        probe_local_llm_whitebox("test", base_url="https://api.openai.com/v1")

    # CLI `nuclide gate logprobs --json`
    lp_csv = ",".join(f"{lp:.10f}" for lp in lps_sharp)
    assert cli_main(["gate", "logprobs", "--logprobs", lp_csv, "--tau", "0.16", "--json"]) == 0
    cli_out = json.loads(capsys.readouterr().out)
    assert cli_out["decision"] == "LOCAL_COMMIT"
    assert cli_out["pigeonhole_exact"] is True


# ---------------------------------------------------------------------------
# 7. Loopback GUI Workbench & Strict CSP Tests
# ---------------------------------------------------------------------------
def test_gui_refuses_non_loopback_and_passes_self_test(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="Refusing to bind non-loopback"):
        create_server(host="0.0.0.0", port=0, case_dir=tmp_path / "c")

    report = run_gui_self_test()
    assert report["passed"] is True
    assert len(report["checks"]) == 16
    assert report["checks"]["api_gate_logprobs_ok"] is True
    assert report["checks"]["api_lab_handoff_ok"] is True
    assert report["checks"]["api_lab_rehydrate_ok"] is True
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
# 9. Zoe Local-First Research Lab Vault & Selective Cloud Handoff Tests
# ---------------------------------------------------------------------------
def test_lab_init_cells_and_nine_sister_routing(tmp_path: Path) -> None:
    assert len(NINE_SISTERS_ROSTER) == 9
    lab_dir = tmp_path / "lab_vault"
    init_res = init_lab(lab_dir, name="Independent Research Institute")
    assert init_res["network_calls"] == 0
    assert (lab_dir / "lab_manifest.json").is_file()
    assert (lab_dir / "egress_ledger" / "case.json").is_file()
    assert stat.S_IMODE((lab_dir / "protected_terms.json").stat().st_mode) == 0o600

    # Deterministic 0-token domain routing across all specialist sisters, Mono always verifier.
    assert route_lab_cell_sisters("CRISPR assay sequence screening", "preclinical botanical")["lead"] == "flora"
    assert route_lab_cell_sisters("3D volumetric microscopy mesh", "spatial lattice")["lead"] == "tetra"
    assert route_lab_cell_sisters("Kloster calibration statistics", "bayesian regression")["lead"] == "sage"
    assert route_lab_cell_sisters("Fluorescence spectral optics", "470nm confocal")["lead"] == "lumen"
    assert route_lab_cell_sisters("Manuscript figures and vector layouts", "svg diagram")["lead"] == "gemma"
    assert route_lab_cell_sisters("Linux workstation GPU daemon", "hardware instrument")["lead"] == "tosi"
    assert route_lab_cell_sisters("Offline safe-mode tracker", "air-gap notebook")["lead"] == "eliza"
    default_route = route_lab_cell_sisters("General coordination", "")
    assert default_route["lead"] == "zoe"
    assert default_route["verifier"] == "mono"
    assert default_route["verifier_coords"] == [2, -1]
    assert default_route["tokens_used"] == 0

    cell_a = create_cell(
        lab_dir,
        "genomics-cell-01",
        researcher="Researcher Alpha",
        project="Preclinical CRISPR sequence assay",
        focus="wet-lab genomics",
    )
    assert cell_a["cell"]["sister_assignment"]["lead"] == "flora"
    assert cell_a["cell"]["sister_assignment"]["verifier"] == "mono"
    assert cell_a["cell"]["isolation_policy"] == {
        "local_first": True,
        "silent_cloud_upload": False,
        "telemetry_enabled": False,
        "cross_cell_read": False,
    }
    assert stat.S_IMODE((lab_dir / "cells" / "genomics-cell-01" / "token_vault.json").stat().st_mode) == 0o600
    assert stat.S_IMODE((lab_dir / "cells" / "genomics-cell-01" / "protected_terms.json").stat().st_mode) == 0o600

    create_cell(
        lab_dir,
        "imaging-cell-02",
        researcher="Researcher Beta",
        project="3D volumetric microscopy mesh reconstruction",
        focus="spatial imaging",
    )
    listing = list_cells(lab_dir)
    assert listing["cell_count"] == 2
    slugs = [c["cell_slug"] for c in listing["cells"]]
    assert slugs == ["genomics-cell-01", "imaging-cell-02"]


def test_sister_mono_scanner_all_categories_and_zero_false_positives() -> None:
    # Build synthetic credentials dynamically so static secret scanners see zero literals.
    synth_api_key = "sk-lab-" + ("9" * 20)
    synth_gh_key = "ghp_" + ("A" * 24)
    synth_peptide = "MKTAYIAKQRQISFVKSHFSRQLEERLGLIEV"
    synth_dna = "ATGGCTAGCTAGCTAGCTAGCTAA"
    synth_crispr = "GCTAGCTAGCTAGCTAGCTA-AGG"
    synth_inchi = "InChI=1S/C8H10N4O2/c1-10-4-9-6-5(10)7(13)12(3)8(14)11(6)2/h4H,1-3H3"
    synth_inchikey = "RYYVLZVUVIJVGH-UHFFFAOYSA-N"

    raw_text = "\n".join(
        [
            "Note for Independent Research Institute on GENE-NOVEL-42 and GENE-NOVEL-42-ALPHA.",
            ">GENE-NOVEL-42_CDS",
            synth_dna,
            f"Guide: {synth_crispr}",
            f"Peptide: {synth_peptide}",
            f"Compound CMPD-8841 (CHEMBL25, PLATE-07, WELL-B12) {synth_inchi} {synth_inchikey}",
            "Protocol IRB-2026-0412 trial NCT04512345 record MRN-884210 specimen SAMPLE_2026_09",
            f"Grant R01CA248192 and NSF-2345678 contact alpha@independent-lab.example",
            r"Files: /home/researcher/assay_plate7.csv and C:\labdata\plate7.csv",
            f"Tokens: {synth_api_key} {synth_gh_key}",
            "Normal prose: well-known method, sample output, patient safety review.",
        ]
    )

    res = scan_and_redact(
        raw_text,
        protected_terms=["GENE-NOVEL-42", "GENE-NOVEL-42-ALPHA", "Independent Research Institute"],
    )
    assert res["residual_hits"] == 0
    assert res["network_calls"] == 0
    assert res["sister_verifier"] == "mono (2,-1)"

    sanitized = res["sanitized_text"]
    for secret_str in (
        "Independent Research Institute",
        "GENE-NOVEL-42",
        "GENE-NOVEL-42-ALPHA",
        ">GENE-NOVEL-42_CDS",
        synth_dna,
        synth_crispr,
        synth_peptide,
        "CMPD-8841",
        "CHEMBL25",
        "PLATE-07",
        "WELL-B12",
        synth_inchi,
        synth_inchikey,
        "IRB-2026-0412",
        "NCT04512345",
        "MRN-884210",
        "SAMPLE_2026_09",
        "R01CA248192",
        "NSF-2345678",
        "alpha@independent-lab.example",
        "/home/researcher/assay_plate7.csv",
        r"C:\labdata\plate7.csv",
        synth_api_key,
        synth_gh_key,
    ):
        assert secret_str not in sanitized, f"Sensitive value leaked into sanitized text: {secret_str}"
        # Raw secrets must never appear inside redaction audit records either.
        assert secret_str not in json.dumps(res["redactions"])

    # Normal English prose must remain untouched.
    assert "well-known method" in sanitized
    assert "sample output" in sanitized
    assert "patient safety review" in sanitized

    cats = set(res["category_counts"].keys())
    assert {
        "BIO_SEQUENCE",
        "CHEM_IDENTIFIER",
        "CLINICAL_OR_IRB",
        "GRANT_OR_ADMIN",
        "CUSTOM_PROTECTED_TERM",
    }.issubset(cats)


def test_lab_handoff_approval_rehydrate_roundtable_and_tamper_detection(tmp_path: Path) -> None:
    lab_dir = tmp_path / "secure_lab"
    init_lab(lab_dir, name="Independent Research Institute")
    add_protected_terms(lab_dir, ["GENE-NOVEL-42", "Independent Research Institute"])

    create_cell(
        lab_dir,
        "cell-alpha",
        researcher="Researcher Alpha",
        project="Preclinical sequence assays",
        focus="genomics",
    )
    create_cell(
        lab_dir,
        "cell-beta",
        researcher="Researcher Beta",
        project="Statistical calibration",
        focus="kloster biostatistics",
    )
    add_protected_terms(lab_dir, ["CODENAME-ORBIT-9"], cell_slug="cell-alpha")
    assert stat.S_IMODE((lab_dir / "cells" / "cell-alpha" / "protected_terms.json").stat().st_mode) == 0o600

    draft = (
        "Cell study on GENE-NOVEL-42 and CODENAME-ORBIT-9 with CMPD-8841 under IRB-2026-0412.\n"
        ">GENE-NOVEL-42_ORF\n"
        "ATGGCTAGCTAGCTAGCTAGCTAA\n"
        "Source: /home/researcher/assay_plate7.csv"
    )
    pending = prepare_handoff(
        lab_dir,
        "cell-alpha",
        draft,
        target_provider="anthropic",
        approve=False,
    )
    assert pending["status"] == "PENDING_APPROVAL"
    assert pending["residual_hits"] == 0
    assert pending["raw_ip_transmitted"] is False
    assert "GENE-NOVEL-42" not in pending["sanitized_text"]
    assert "CODENAME-ORBIT-9" not in pending["sanitized_text"]
    assert "CMPD-8841" not in pending["sanitized_text"]

    # Step 2 explicit approval records SHA-384 egress receipt with zero raw IP.
    approved = approve_handoff(lab_dir, "cell-alpha", pending["handoff_id"], approver="PI Alpha")
    assert approved["status"] == "APPROVED"
    assert approved["egress_ledger_entry_hash"]
    assert approved["ledger_entry"]["payload"]["raw_ip_transmitted"] is False
    assert approved["ledger_entry"]["payload"]["sister_verifier"] == "mono (2,-1)"

    # Verify zero raw secret strings exist anywhere inside egress_ledger/.
    ledger_dump = ""
    for fpath in (lab_dir / "egress_ledger").rglob("*"):
        if fpath.is_file():
            ledger_dump += fpath.read_text(encoding="utf-8")
    for sensitive in (
        "GENE-NOVEL-42",
        "CODENAME-ORBIT-9",
        "CMPD-8841",
        "IRB-2026-0412",
        "ATGGCTAGCTAGCTAGCTAGCTAA",
        "/home/researcher/assay_plate7.csv",
    ):
        assert sensitive not in ledger_dump, f"Raw IP leaked into egress_ledger: {sensitive}"

    # Local offline re-hydration restores original terms accurately.
    by_cat = {}
    for r in approved["redactions"]:
        by_cat.setdefault(r["category"], []).append(r["placeholder"])
    term_ph = by_cat["CUSTOM_PROTECTED_TERM"][0]
    chem_ph = by_cat["CHEM_IDENTIFIER"][0]
    seq_ph = by_cat["BIO_SEQUENCE"][1]
    external_reply = (
        f"Recommend assaying {term_ph} against {chem_ph} and validating amplicon {seq_ph} "
        "alongside unknown [LAB_TERM_999]."
    )
    rehydrated = rehydrate_response(lab_dir, "cell-alpha", approved["handoff_id"], external_reply)
    assert rehydrated["network_calls"] == 0
    assert rehydrated["restored_count"] == 3
    assert "GENE-NOVEL-42" in rehydrated["rehydrated_text"]
    assert "CMPD-8841" in rehydrated["rehydrated_text"]
    assert "ATGGCTAGCTAGCTAGCTAGCTAA" in rehydrated["rehydrated_text"]
    assert rehydrated["unresolved_tokens"] == ["[LAB_TERM_999]"]

    # Cross-cell isolation: cell-beta cannot rehydrate cell-alpha's handoff.
    with pytest.raises(FileNotFoundError):
        rehydrate_response(lab_dir, "cell-beta", approved["handoff_id"], external_reply)

    # Deterministic token reuse across handoffs in the same cell.
    second = prepare_handoff(
        lab_dir,
        "cell-alpha",
        "Follow-up on GENE-NOVEL-42 and CMPD-8841.",
        target_provider="openai",
        approve=False,
    )
    second_phs = {r["category"]: r["placeholder"] for r in second["redactions"]}
    assert second_phs["CUSTOM_PROTECTED_TERM"] == term_ph
    assert second_phs["CHEM_IDENTIFIER"] == chem_ph

    # Fail-closed approval gate: refuse approval if sanitized text contains residual sensitive IP.
    second_path = Path(second["handoff_path"])
    mutated_doc = json.loads(second_path.read_text(encoding="utf-8"))
    mutated_doc["sanitized_text"] = "Unredacted leak: GENE-NOVEL-42"
    second_path.write_text(json.dumps(mutated_doc, indent=2), encoding="utf-8")
    with pytest.raises(ValueError, match="residual sensitive spans"):
        approve_handoff(lab_dir, "cell-alpha", second["handoff_id"], approver="PI Alpha")

    # Roundtable rejects fewer than 2 distinct cells.
    with pytest.raises(ValueError, match="at least 2 distinct cells"):
        create_roundtable(lab_dir, "bad-rt", ["cell-alpha"], "Invalid single-cell roundtable")

    # Lab Roundtable strips raw IP from all participating cell snippets before merge.
    rt = create_roundtable(
        lab_dir,
        "weekly-sync-01",
        ["cell-alpha", "cell-beta"],
        "Cross-cell assay variance review",
        notes_by_cell={
            "cell-alpha": "Observed IC50 shift for CODENAME-ORBIT-9 with CMPD-8841 on ATGGCTAGCTAGCTAGCTAGCTAA.",
            "cell-beta": "Calibration complete on /home/researcher/stats_table.csv for IRB-2026-0412.",
        },
    )
    rt_md = Path(rt["markdown_path"]).read_text(encoding="utf-8")
    rt_json_text = Path(rt["json_path"]).read_text(encoding="utf-8")
    for raw_ip in (
        "CODENAME-ORBIT-9",
        "CMPD-8841",
        "ATGGCTAGCTAGCTAGCTAGCTAA",
        "/home/researcher/stats_table.csv",
        "IRB-2026-0412",
    ):
        assert raw_ip not in rt_md
        assert raw_ip not in rt_json_text
    assert "\u2014" not in rt_md

    # Egress verification passes cleanly before tampering.
    audit_ok = verify_lab_egress(lab_dir)
    assert audit_ok["valid"] is True
    assert audit_ok["egress_event_count"] == 1
    assert audit_ok["approved_handoffs"] == 1
    assert audit_ok["vault_permissions_ok"] is True

    # Tamper detection on egress_ledger/ledger.jsonl.
    ledger_file = lab_dir / "egress_ledger" / "ledger.jsonl"
    tampered = ledger_file.read_text(encoding="utf-8").replace("PI Alpha", "Tampered Actor")
    ledger_file.write_text(tampered, encoding="utf-8")
    audit_bad = verify_lab_egress(lab_dir)
    assert audit_bad["valid"] is False
    assert any("SHA-384 entry_hash tamper detected" in err for err in audit_bad["errors"])


def test_cli_lab_workflow_end_to_end(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    lab_dir = tmp_path / "cli_lab"
    assert cli_main(["lab", "init", str(lab_dir), "--name", "Independent Research Institute"]) == 0
    capsys.readouterr()

    assert cli_main(["lab", "protect", str(lab_dir), "--term", "GENE-NOVEL-42", "--term", "Project Horizon"]) == 0
    prot_out = json.loads(capsys.readouterr().out)
    assert prot_out["total_terms"] == 2

    assert (
        cli_main(
            [
                "lab",
                "cell",
                "create",
                str(lab_dir),
                "genomics-01",
                "--researcher",
                "Researcher Alpha",
                "--project",
                "CRISPR assay sequence bench",
                "--focus",
                "preclinical genomics",
            ]
        )
        == 0
    )
    capsys.readouterr()

    assert (
        cli_main(
            [
                "lab",
                "cell",
                "create",
                str(lab_dir),
                "stats-02",
                "--researcher",
                "Researcher Beta",
                "--project",
                "Kloster calibration statistics",
            ]
        )
        == 0
    )
    capsys.readouterr()

    assert cli_main(["lab", "cell", "list", str(lab_dir)]) == 0
    list_out = json.loads(capsys.readouterr().out)
    assert list_out["cell_count"] == 2

    assert (
        cli_main(
            [
                "lab",
                "roundtable",
                str(lab_dir),
                "sync-01",
                "--cells",
                "genomics-01,stats-02",
                "--topic",
                "Preclinical assay sync",
                "--note",
                "genomics-01=Screened GENE-NOVEL-42 against CMPD-8841.",
                "--note",
                "stats-02=Verified variance under IRB-2026-0412.",
            ]
        )
        == 0
    )
    rt_out = json.loads(capsys.readouterr().out)
    assert rt_out["roundtable"]["residual_hits"] == 0
    assert rt_out["roundtable"]["total_redactions"] >= 3

    assert (
        cli_main(
            [
                "lab",
                "handoff",
                str(lab_dir),
                "--cell",
                "genomics-01",
                "--target",
                "anthropic",
                "--text",
                "Evaluate GENE-NOVEL-42 with CMPD-8841 on /home/researcher/assay_plate7.csv.",
                "--approve",
                "--approver",
                "Researcher Alpha",
            ]
        )
        == 0
    )
    hnd_out = json.loads(capsys.readouterr().out)
    assert hnd_out["status"] == "APPROVED"
    assert hnd_out["residual_hits"] == 0
    assert "GENE-NOVEL-42" not in hnd_out["sanitized_text"]

    hid = hnd_out["handoff_id"]
    placeholders = [r["placeholder"] for r in hnd_out["redactions"]]
    assert (
        cli_main(
            [
                "lab",
                "rehydrate",
                str(lab_dir),
                "--cell",
                "genomics-01",
                "--handoff-id",
                hid,
                "--text",
                f"External note: {placeholders[0]} and {placeholders[1]} require replicate titration.",
            ]
        )
        == 0
    )
    reh_out = json.loads(capsys.readouterr().out)
    assert reh_out["restored_count"] == 2
    assert "GENE-NOVEL-42" in reh_out["rehydrated_text"]
    assert "CMPD-8841" in reh_out["rehydrated_text"]

    assert cli_main(["lab", "audit", str(lab_dir)]) == 0
    aud_out = json.loads(capsys.readouterr().out)
    assert aud_out["valid"] is True
    assert aud_out["egress_event_count"] == 1

    # Also verify --file mode for handoff + rehydrate.
    draft_file = tmp_path / "draft.txt"
    draft_file.write_text("Assay draft for Project Horizon with IRB-2026-0412.", encoding="utf-8")
    assert (
        cli_main(
            [
                "lab",
                "handoff",
                str(lab_dir),
                "--cell",
                "genomics-01",
                "--target",
                "google",
                "--file",
                str(draft_file),
            ]
        )
        == 0
    )
    hnd_file_out = json.loads(capsys.readouterr().out)
    assert hnd_file_out["status"] == "PENDING_APPROVAL"
    assert "Project Horizon" not in hnd_file_out["sanitized_text"]
    assert "IRB-2026-0412" not in hnd_file_out["sanitized_text"]

    reply_file = tmp_path / "reply.txt"
    reply_file.write_text(f"Confirmed protocol {hnd_file_out['redactions'][1]['placeholder']}.", encoding="utf-8")
    assert (
        cli_main(
            [
                "lab",
                "rehydrate",
                str(lab_dir),
                "--cell",
                "genomics-01",
                "--handoff-id",
                hnd_file_out["handoff_id"],
                "--file",
                str(reply_file),
            ]
        )
        == 0
    )
    reh_file_out = json.loads(capsys.readouterr().out)
    assert "IRB-2026-0412" in reh_file_out["rehydrated_text"]


# ---------------------------------------------------------------------------
# 10. Constitutional & Repository Hygiene Checks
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
