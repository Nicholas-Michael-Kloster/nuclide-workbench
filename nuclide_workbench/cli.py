"""Unified CLI entrypoint for Nuclide Workbench v1.1.0."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import PRODUCT_NAME, __version__, constitutional_snapshot
from .case_ledger import add_artifact, add_event, export_report, init_case, verify_case
from .crypto_audit import scan_crypto_path
from .engines import discover_engines, triage_binary_file
from .firewall_audit import audit_mcp_path, build_kevlar_launch_cmd
from .gui_server import create_server, run_gui_self_test
from .lab_vault import (
    add_protected_terms,
    approve_handoff,
    create_cell,
    create_roundtable,
    init_lab,
    list_cells,
    prepare_handoff,
    rehydrate_response,
    verify_lab_egress,
)
from .license import load_active_license, verify_license_file
from .metacog_gate import (
    evaluate_metacog_gate,
    evaluate_whitebox_logprobs,
    probe_local_llm_whitebox,
)


def _print_json(data: dict[str, Any]) -> None:
    print(json.dumps(data, indent=2, ensure_ascii=False))


def _cmd_status(args: argparse.Namespace) -> int:
    lic = load_active_license()
    engines = discover_engines()
    payload = {
        "product": PRODUCT_NAME,
        "version": __version__,
        "license": lic,
        "engines": engines,
        "installed_engine_count": sum(1 for e in engines.values() if e["installed"]),
        "total_engines": len(engines),
        "constitutional": constitutional_snapshot(),
    }
    if args.json:
        _print_json(payload)
        return 0

    print(f"{PRODUCT_NAME} v{__version__}")
    print(
        f"License: {lic['tier'].upper()} | valid={lic['valid']} | "
        f"reason={lic['reason']} | telemetry={lic['telemetry_enabled']}"
    )
    print(f"Engines ({payload['installed_engine_count']}/{payload['total_engines']} local):")
    for info in engines.values():
        if info["installed"]:
            ver = info["version"]
            ver_tag = f"v{ver}" if ver and ver[0].isdigit() else ver
            state = f"READY {ver_tag}"
        else:
            state = "STANDALONE FALLBACK"
        loc = info["path"] if info["path"] else info["fallback_mode"]
        print(f"  - {info['ascii_name']:<13} [{state:<20}] {loc}")
    print(
        "Constitutional: advisory_only=True | clinical_action_authorized=False | "
        "offline_first=True | telemetry_enabled=False"
    )
    return 0


def _cmd_gui(args: argparse.Namespace) -> int:
    if args.self_test:
        result = run_gui_self_test()
        _print_json(result)
        return 0 if result["passed"] else 1

    server = create_server(host=args.host, port=args.port, case_dir=args.case_dir)
    host, port = server.server_address
    print(f"{PRODUCT_NAME} v{__version__} listening on http://{host}:{port}/ (Ctrl+C to stop)")
    print(f"Active forensic case directory: {server.case_dir}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down Nuclide Workbench server.")
    finally:
        server.server_close()
    return 0


def _cmd_re_triage(args: argparse.Namespace) -> int:
    result = triage_binary_file(args.file)
    if args.json:
        _print_json(result)
        return 0
    hdr = result["header"]
    print(f"File:         {result['file']}")
    print(f"Size:         {result['size_bytes']} bytes")
    print(f"Format:       {hdr.get('format')} ({hdr.get('architecture')}, {hdr.get('bits')}-bit, {hdr.get('endianness')})")
    print(f"SHA-256:      {result['sha256']}")
    print(f"SHA-384:      {result['sha384']}")
    print(f"Entropy:      {result['shannon_entropy_bits']} bits ({result['entropy_assessment']})")
    print(f"Safety:       read_only={result['read_only']} | executed={result['executed']}")
    if result["ablation_engine_available"]:
        print(f"ABLATION CLI: {result['ablation_hint']}")
    return 0


def _cmd_firewall_audit(args: argparse.Namespace) -> int:
    result = audit_mcp_path(args.path)
    if args.json:
        _print_json(result)
    else:
        sev = result["severity_counts"]
        print(f"MCP Firewall Audit: {result['source']}")
        print(
            f"Status: {result['status']} | Servers: {result['servers_audited']} | "
            f"CRITICAL={sev['CRITICAL']} HIGH={sev['HIGH']} MEDIUM={sev['MEDIUM']} LOW={sev['LOW']}"
        )
        for f in result["findings"]:
            print(f"  [{f['severity']}] {f['rule_id']} ({f['server']}): {f['title']} -> {f['remediation']}")
    return 0 if result["status"] == "PASS" else 1


def _cmd_firewall_proxy_cmd(args: argparse.Namespace) -> int:
    server_cmd = list(args.server_cmd)
    if server_cmd and server_cmd[0] == "--":
        server_cmd = server_cmd[1:]
    if not server_cmd:
        raise ValueError("Provide a server command after --")
    cmd = build_kevlar_launch_cmd(server_cmd, mode=args.mode, log_path=args.log)
    print(" ".join(cmd))
    return 0


def _cmd_case(args: argparse.Namespace) -> int:
    action = args.case_action
    if action == "init":
        res = init_case(args.case_dir, title=args.title, case_id=args.case_id, actor=args.actor)
        _print_json(res)
        return 0
    if action == "add":
        if args.artifact:
            res = add_artifact(
                args.case_dir,
                args.artifact,
                category=args.category,
                summary=args.summary,
                actor=args.actor,
            )
            _print_json(res)
            return 0
        if args.event:
            if not args.summary:
                raise ValueError("--summary is required when adding an event")
            payload = json.loads(args.payload_json) if args.payload_json else {}
            res = add_event(
                args.case_dir,
                event_type=args.event,
                summary=args.summary,
                payload=payload,
                actor=args.actor,
            )
            _print_json(res)
            return 0
        raise ValueError("Specify either --artifact <file> or --event <event_type>")
    if action == "verify":
        res = verify_case(args.case_dir)
        _print_json(res)
        return 0 if res["valid"] else 1
    if action == "export":
        res = export_report(args.case_dir, output_path=args.output, fmt=args.format)
        if args.output:
            print(
                json.dumps(
                    {
                        "exported": True,
                        "written_to": res["written_to"],
                        "case_id": res["case_id"],
                        "report_sha384": res["report_sha384"],
                        "chain_valid": res["verification"]["valid"],
                    },
                    indent=2,
                )
            )
        else:
            print(res["rendered"], end="")
        return 0 if res["verification"]["valid"] else 1
    raise ValueError(f"Unsupported case action: {action}")


def _cmd_crypto_scan(args: argparse.Namespace) -> int:
    result = scan_crypto_path(args.path, delegate=not args.standalone)
    if args.format == "cbom":
        out_obj = result["cbom"]
    elif args.format == "sarif":
        out_obj = result["sarif"]
    else:
        out_obj = result

    rendered = json.dumps(out_obj, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        out_path = Path(args.output).expanduser().resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
        print(
            json.dumps(
                {
                    "written_to": str(out_path),
                    "format": args.format,
                    "grade": result["grade"],
                    "cnsa2_readiness_pct": result["cnsa2_readiness_pct"],
                    "finding_count": result["finding_count"],
                },
                indent=2,
            )
        )
    else:
        print(rendered, end="")
    return 0


def _cmd_gate_eval(args: argparse.Namespace) -> int:
    probs = [float(tok.strip()) for tok in args.probs.split(",") if tok.strip()]
    res = evaluate_metacog_gate(
        probs,
        tau=args.tau,
        tau_min=args.tau_min,
        tau_max=args.tau_max,
        max_local_volume=args.max_local_volume,
        min_confidence=args.min_confidence,
    )
    if args.json:
        _print_json(res)
        return 0
    print(f"Decision:     {res['decision']} (tier={res['recommended_tier']}, regime={res['semantic_regime']})")
    print(f"A_tau(p):     {res['a_tau']} (tau={res['tau']}, markov_cap={res['markov_cap']})")
    print(f"K_phi(M2):    {res['k_phi_m2']} | K_phi(M4): {res['k_phi_m4']} | K_band: {res['k_band']}")
    print(f"Entropy H(p): {res['shannon_entropy_bits']} bits | top1={res['top1_prob']} | margin={res['margin']}")
    print(f"Bridge:       {res['bridge']['bridge_engine']} (verified={res['bridge']['bridge_verified']})")
    print(f"Rationale:    {res['rationale']}")
    return 0


def _cmd_gate_logprobs(args: argparse.Namespace) -> int:
    lps = [float(tok.strip()) for tok in args.logprobs.split(",") if tok.strip()]
    ref = [float(tok.strip()) for tok in args.ref.split(",") if tok.strip()] if args.ref else None
    res = evaluate_whitebox_logprobs(
        lps,
        tau=args.tau,
        phi4_min=args.phi4_min,
        dk_max=args.dk_max,
        vocab_size=args.vocab_size,
        reference_probs=ref,
    )
    if args.json:
        _print_json(res)
        return 0
    print(f"Decision:     {res['decision']} (regime={res['semantic_regime']})")
    print(
        f"A_tau(p):     {res['a_tau_bounds']} (tau={res['tau']}, K={res['top_k']}, "
        f"pigeonhole_exact={res['pigeonhole_exact']})"
    )
    print(
        f"Phi_4(p):     [{res['phi4_lower']}, {res['phi4_upper']}] "
        f"(width={res['phi4_bound_width']}, p_tail={res['p_tail']})"
    )
    if res["normalized_brier_dk"] is not None:
        dk = res["normalized_brier_dk"]
        print(f"D_K (Brier):  [{dk['dk_lower']}, {dk['dk_upper']}] (1-Lipschitz l1)")
    print(f"Rationale:    {res['rationale']}")
    return 0


def _cmd_gate_probe(args: argparse.Namespace) -> int:
    res = probe_local_llm_whitebox(
        args.prompt,
        base_url=args.base_url,
        model=args.model,
        top_k=args.top_k,
        tau=args.tau,
        phi4_min=args.phi4_min,
        dk_max=args.dk_max,
        max_tokens=args.max_tokens,
        timeout_sec=args.timeout_sec,
    )
    _print_json(res)
    return 0


def _cmd_license(args: argparse.Namespace) -> int:
    if args.lic_action == "status":
        res = load_active_license()
        _print_json(res)
        return 0 if res["valid"] else 1
    if args.lic_action == "verify":
        pubkey_b64 = args.pubkey_b64
        if args.pubkey_file:
            pubkey_b64 = Path(args.pubkey_file).expanduser().read_text(encoding="utf-8").strip()
        res = verify_license_file(args.file, public_key_b64=pubkey_b64)
        _print_json(res)
        return 0 if res["valid"] else 1
    raise ValueError(f"Unsupported license action: {args.lic_action}")


def _read_text_or_file(text: str | None, file_path: Path | None) -> str:
    if text is not None:
        return text
    if file_path is not None:
        return Path(file_path).expanduser().resolve().read_text(encoding="utf-8")
    raise ValueError("Provide either --text or --file.")


def _cmd_lab(args: argparse.Namespace) -> int:
    action = args.lab_action
    if action == "init":
        res = init_lab(args.lab_dir, name=args.name)
        _print_json(res)
        return 0
    if action == "protect":
        res = add_protected_terms(args.lab_dir, args.term, cell_slug=args.cell)
        _print_json(res)
        return 0
    if action == "cell":
        cell_action = args.cell_action
        if cell_action == "create":
            res = create_cell(
                args.lab_dir,
                args.slug,
                researcher=args.researcher,
                project=args.project,
                focus=args.focus,
            )
            _print_json(res)
            return 0
        if cell_action == "list":
            res = list_cells(args.lab_dir)
            _print_json(res)
            return 0
        raise ValueError(f"Unsupported lab cell action: {cell_action}")
    if action == "roundtable":
        cell_slugs = [c.strip() for c in args.cells.split(",") if c.strip()]
        notes_by_cell: dict[str, str] = {}
        for item in args.note or []:
            if "=" not in item:
                raise ValueError(f"Invalid --note '{item}'. Expected format: cell_slug=summary")
            c_slug, snippet = item.split("=", 1)
            notes_by_cell[c_slug.strip()] = snippet.strip()
        res = create_roundtable(
            args.lab_dir,
            args.slug,
            cell_slugs,
            args.topic,
            notes_by_cell=notes_by_cell or None,
        )
        _print_json(res)
        return 0
    if action == "handoff":
        payload_text = _read_text_or_file(args.text, args.file)
        res = prepare_handoff(
            args.lab_dir,
            args.cell,
            payload_text,
            target_provider=args.target,
            approve=args.approve,
            approver=args.approver,
        )
        _print_json(res)
        return 0 if res.get("residual_hits", 0) == 0 else 1
    if action == "approve":
        res = approve_handoff(
            args.lab_dir,
            args.cell,
            args.handoff_id,
            approver=args.approver,
        )
        _print_json(res)
        return 0
    if action == "rehydrate":
        reply_text = _read_text_or_file(args.text, args.file)
        res = rehydrate_response(args.lab_dir, args.cell, args.handoff_id, reply_text)
        _print_json(res)
        return 0
    if action == "audit":
        res = verify_lab_egress(args.lab_dir)
        _print_json(res)
        return 0 if res["valid"] else 1
    raise ValueError(f"Unsupported lab action: {action}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="nuclide",
        description=f"{PRODUCT_NAME} v{__version__} - Unified offline security CLI and desktop workbench.",
    )
    parser.add_argument("--version", action="version", version=f"nuclide-workbench {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # status
    p_status = sub.add_parser("status", help="Show license tier, local engine health, and invariants.")
    p_status.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_status.set_defaults(func=_cmd_status)

    # gui
    p_gui = sub.add_parser("gui", help="Launch loopback 5-tab desktop workbench.")
    p_gui.add_argument("--host", default="127.0.0.1", help="Loopback bind host (default: 127.0.0.1).")
    p_gui.add_argument("--port", type=int, default=8790, help="Loopback bind port (default: 8790).")
    p_gui.add_argument("--case-dir", type=Path, default=None, help="Active CEROTTO case directory.")
    p_gui.add_argument("--self-test", action="store_true", help="Run loopback route and CSP self-test and exit.")
    p_gui.set_defaults(func=_cmd_gui)

    # re
    p_re = sub.add_parser("re", help="Binary reverse-engineering read-only static triage (ABLATION).")
    re_sub = p_re.add_subparsers(dest="re_action", required=True)
    p_triage = re_sub.add_parser("triage", help="Compute SHA-256/SHA-384, ELF/PE/Mach-O headers, and entropy.")
    p_triage.add_argument("file", type=Path, help="Binary or artifact file to inspect read-only.")
    p_triage.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_triage.set_defaults(func=_cmd_re_triage)

    # firewall
    p_fw = sub.add_parser("firewall", help="MCP firewall auditing and KEVLAR fail-closed proxy commands.")
    fw_sub = p_fw.add_subparsers(dest="fw_action", required=True)
    p_fw_audit = fw_sub.add_parser("audit", help="Audit an MCP config JSON file or directory.")
    p_fw_audit.add_argument("path", type=Path, help="Path to mcp_config.json or directory.")
    p_fw_audit.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_fw_audit.set_defaults(func=_cmd_firewall_audit)

    p_fw_proxy = fw_sub.add_parser("proxy-cmd", help="Print a KEVLAR fail-closed launch command.")
    p_fw_proxy.add_argument("--mode", choices=("strict", "lenient", "audit"), default="strict")
    p_fw_proxy.add_argument("--log", default=None)
    p_fw_proxy.add_argument("server_cmd", nargs=argparse.REMAINDER)
    p_fw_proxy.set_defaults(func=_cmd_firewall_proxy_cmd)

    # case
    p_case = sub.add_parser("case", help="CEROTTO-aligned SHA-384 hash-chained forensic case ledger.")
    case_sub = p_case.add_subparsers(dest="case_action", required=True)

    p_c_init = case_sub.add_parser("init", help="Initialize a new SHA-384 case directory.")
    p_c_init.add_argument("case_dir", type=Path)
    p_c_init.add_argument("--title", default="Nuclide Security Investigation")
    p_c_init.add_argument("--case-id", default=None)
    p_c_init.add_argument("--actor", default="nuclide-workbench")
    p_c_init.set_defaults(func=_cmd_case)

    p_c_add = case_sub.add_parser("add", help="Add a read-only artifact receipt or structured event.")
    p_c_add.add_argument("case_dir", type=Path)
    p_c_add.add_argument("--artifact", type=Path, default=None, help="File to hash and record as evidence.")
    p_c_add.add_argument("--category", default="evidence")
    p_c_add.add_argument("--event", default=None, help="Event type to record (e.g., analyst_note, re_triage).")
    p_c_add.add_argument("--summary", default=None)
    p_c_add.add_argument("--payload-json", default=None)
    p_c_add.add_argument("--actor", default="nuclide-workbench")
    p_c_add.set_defaults(func=_cmd_case)

    p_c_ver = case_sub.add_parser("verify", help="Verify every SHA-384 chain link and artifact receipt.")
    p_c_ver.add_argument("case_dir", type=Path)
    p_c_ver.set_defaults(func=_cmd_case)

    p_c_exp = case_sub.add_parser("export", help="Export a tamper-checked JSON or Markdown case report.")
    p_c_exp.add_argument("case_dir", type=Path)
    p_c_exp.add_argument("--output", "-o", type=Path, default=None)
    p_c_exp.add_argument("--format", choices=("json", "md"), default="json")
    p_c_exp.set_defaults(func=_cmd_case)

    # crypto
    p_crypto = sub.add_parser("crypto", help="CryptoGate CNSA 2.0 static scanner and CBOM/SARIF emitter.")
    c_sub = p_crypto.add_subparsers(dest="crypto_action", required=True)
    p_c_scan = c_sub.add_parser("scan", help="Scan a file or directory for CNSA 2.0 crypto findings.")
    p_c_scan.add_argument("path", type=Path)
    p_c_scan.add_argument("--format", choices=("json", "cbom", "sarif"), default="json")
    p_c_scan.add_argument("--output", "-o", type=Path, default=None)
    p_c_scan.add_argument("--standalone", action="store_true", help="Force built-in standalone scanner.")
    p_c_scan.set_defaults(func=_cmd_crypto_scan)

    # gate
    p_gate = sub.add_parser("gate", help="Operational Metacognition Kloster A_tau(p) / K_phi(p) gate.")
    g_sub = p_gate.add_subparsers(dest="gate_action", required=True)
    p_g_eval = g_sub.add_parser("eval", help="Evaluate probability vector against Kloster gate.")
    p_g_eval.add_argument("--probs", required=True, help="Comma-separated probabilities, e.g. 0.72,0.18,0.10")
    p_g_eval.add_argument("--tau", type=float, default=0.05)
    p_g_eval.add_argument("--tau-min", type=float, default=0.05)
    p_g_eval.add_argument("--tau-max", type=float, default=0.45)
    p_g_eval.add_argument("--max-local-volume", type=int, default=2)
    p_g_eval.add_argument("--min-confidence", type=float, default=0.60)
    p_g_eval.add_argument("--json", action="store_true")
    p_g_eval.set_defaults(func=_cmd_gate_eval)

    p_g_lp = g_sub.add_parser("logprobs", help="Evaluate truncated top-K LLM logprobs with Pigeonhole & Schur-convex bounds.")
    p_g_lp.add_argument("--logprobs", required=True, help="Comma-separated natural logprobs <= 0, e.g. -0.15,-2.5,-4.2")
    p_g_lp.add_argument("--ref", default=None, help="Optional comma-separated static reference probabilities aligned with top-K.")
    p_g_lp.add_argument("--tau", type=float, default=0.16)
    p_g_lp.add_argument("--phi4-min", type=float, default=0.60)
    p_g_lp.add_argument("--dk-max", type=float, default=0.24)
    p_g_lp.add_argument("--vocab-size", type=int, default=248_320)
    p_g_lp.add_argument("--json", action="store_true")
    p_g_lp.set_defaults(func=_cmd_gate_logprobs)

    p_g_probe = g_sub.add_parser("probe", help="Query local loopback LLM (e.g. Qwen4-35B-A3B :8088) with top_logprobs=16.")
    p_g_probe.add_argument("--prompt", required=True)
    p_g_probe.add_argument("--base-url", default="http://127.0.0.1:8088")
    p_g_probe.add_argument("--model", default=None)
    p_g_probe.add_argument("--top-k", type=int, default=16)
    p_g_probe.add_argument("--tau", type=float, default=0.16)
    p_g_probe.add_argument("--phi4-min", type=float, default=0.60)
    p_g_probe.add_argument("--dk-max", type=float, default=0.24)
    p_g_probe.add_argument("--max-tokens", type=int, default=16)
    p_g_probe.add_argument("--timeout-sec", type=float, default=60.0)
    p_g_probe.set_defaults(func=_cmd_gate_probe)

    # license
    p_lic = sub.add_parser("license", help="Offline Ed25519 license status and verification.")
    l_sub = p_lic.add_subparsers(dest="lic_action", required=True)
    p_l_status = l_sub.add_parser("status", help="Show active license state.")
    p_l_status.set_defaults(func=_cmd_license)
    p_l_ver = l_sub.add_parser("verify", help="Verify a .lic file offline.")
    p_l_ver.add_argument("file", type=Path)
    p_l_ver.add_argument("--pubkey-b64", default=None)
    p_l_ver.add_argument("--pubkey-file", type=Path, default=None)
    p_l_ver.set_defaults(func=_cmd_license)

    # lab
    p_lab = sub.add_parser("lab", help="Local-first research lab vault, isolated cells, and cloud handoff gate.")
    lab_sub = p_lab.add_subparsers(dest="lab_action", required=True)

    p_lab_init = lab_sub.add_parser("init", help="Initialize a lab vault and SHA-384 egress ledger.")
    p_lab_init.add_argument("lab_dir", type=Path)
    p_lab_init.add_argument("--name", default="Independent Research Lab")
    p_lab_init.set_defaults(func=_cmd_lab)

    p_lab_prot = lab_sub.add_parser("protect", help="Add lab-wide or cell-local protected IP terms (mode 0600).")
    p_lab_prot.add_argument("lab_dir", type=Path)
    p_lab_prot.add_argument("--term", action="append", required=True, help="Protected term to add (repeatable).")
    p_lab_prot.add_argument("--cell", default=None, help="Optional cell slug for cell-local scope.")
    p_lab_prot.set_defaults(func=_cmd_lab)

    p_lab_cell = lab_sub.add_parser("cell", help="Create or list isolated researcher Honeycomb Cells.")
    lab_cell_sub = p_lab_cell.add_subparsers(dest="cell_action", required=True)

    p_lc_create = lab_cell_sub.add_parser("create", help="Create an isolated researcher cell.")
    p_lc_create.add_argument("lab_dir", type=Path)
    p_lc_create.add_argument("slug", help="Unique cell identifier.")
    p_lc_create.add_argument("--researcher", required=True)
    p_lc_create.add_argument("--project", required=True)
    p_lc_create.add_argument("--focus", default="")
    p_lc_create.set_defaults(func=_cmd_lab)

    p_lc_list = lab_cell_sub.add_parser("list", help="List isolated cells in the lab.")
    p_lc_list.add_argument("lab_dir", type=Path)
    p_lc_list.set_defaults(func=_cmd_lab)

    p_lab_rt = lab_sub.add_parser("roundtable", help="Create a Mono-sanitized cross-cell Lab Roundtable.")
    p_lab_rt.add_argument("lab_dir", type=Path)
    p_lab_rt.add_argument("slug", help="Unique roundtable identifier.")
    p_lab_rt.add_argument("--cells", required=True, help="Comma-separated cell slugs (minimum 2).")
    p_lab_rt.add_argument("--topic", required=True)
    p_lab_rt.add_argument("--note", action="append", default=[], help="Optional cell summary as cell_slug=text.")
    p_lab_rt.set_defaults(func=_cmd_lab)

    p_lab_hnd = lab_sub.add_parser("handoff", help="Scan, tokenize, and optionally approve a selective cloud handoff.")
    p_lab_hnd.add_argument("lab_dir", type=Path)
    p_lab_hnd.add_argument("--cell", required=True, help="Source cell slug.")
    p_lab_hnd.add_argument("--target", choices=("anthropic", "google", "openai", "manual"), default="manual")
    hnd_src = p_lab_hnd.add_mutually_exclusive_group(required=True)
    hnd_src.add_argument("--text", default=None, help="Raw local text to scan and redact.")
    hnd_src.add_argument("--file", type=Path, default=None, help="Local UTF-8 file to scan and redact.")
    p_lab_hnd.add_argument("--approve", action="store_true", help="Approve and log SHA-384 egress receipt.")
    p_lab_hnd.add_argument("--approver", default="researcher", help="Human approver label.")
    p_lab_hnd.set_defaults(func=_cmd_lab)

    p_lab_app = lab_sub.add_parser("approve", help="Approve a pending handoff and write its SHA-384 egress receipt.")
    p_lab_app.add_argument("lab_dir", type=Path)
    p_lab_app.add_argument("--cell", required=True)
    p_lab_app.add_argument("--handoff-id", required=True)
    p_lab_app.add_argument("--approver", default="researcher")
    p_lab_app.set_defaults(func=_cmd_lab)

    p_lab_reh = lab_sub.add_parser("rehydrate", help="Restore placeholders in an external AI reply locally offline.")
    p_lab_reh.add_argument("lab_dir", type=Path)
    p_lab_reh.add_argument("--cell", required=True)
    p_lab_reh.add_argument("--handoff-id", required=True)
    reh_src = p_lab_reh.add_mutually_exclusive_group(required=True)
    reh_src.add_argument("--text", default=None, help="External AI response text.")
    reh_src.add_argument("--file", type=Path, default=None, help="Local file containing external AI response.")
    p_lab_reh.set_defaults(func=_cmd_lab)

    p_lab_aud = lab_sub.add_parser("audit", help="Verify SHA-384 egress ledger chain and 0600 vault permissions.")
    p_lab_aud.add_argument("lab_dir", type=Path)
    p_lab_aud.set_defaults(func=_cmd_lab)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
