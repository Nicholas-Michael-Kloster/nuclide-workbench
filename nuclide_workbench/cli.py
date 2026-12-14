"""Unified CLI entrypoint for Nuclide Workbench v1.0.0."""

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
from .license import load_active_license, verify_license_file
from .metacog_gate import evaluate_metacog_gate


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
    p_gui = sub.add_parser("gui", help="Launch loopback unified 4-tab desktop workbench.")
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
