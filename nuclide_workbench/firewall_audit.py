"""Zero-dependency MCP Firewall Security Auditor and KEVLAR proxy launch bridge.

Audits Antigravity, Claude Desktop, Cursor, or generic MCP JSON configuration
files for plaintext credentials, unguarded shell commands, unrestricted
filesystem exposure, unpinned npx/uvx supply-chain execution, missing host
allowlists, and unwrapped stdio servers, and generates fail-closed KEVLAR
proxy commands.
"""

from __future__ import annotations

import json
import re
import shlex
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Final

from . import constitutional_snapshot
from .engines import resolve_engine_path

SHELL_BINARIES: Final[frozenset[str]] = frozenset(
    {"sh", "bash", "zsh", "dash", "ksh", "fish", "cmd", "cmd.exe", "powershell", "pwsh"}
)
SUPPLY_CHAIN_RUNNERS: Final[frozenset[str]] = frozenset(
    {"npx", "uvx", "pipx", "bunx", "pnpx", "dlx"}
)
SENSITIVE_ENV_KEYWORDS: Final[tuple[str, ...]] = (
    "API_KEY",
    "APIKEY",
    "ACCESS_KEY",
    "SECRET",
    "TOKEN",
    "PASSWD",
    "PASSWORD",
    "PRIVATE_KEY",
    "AUTH",
    "BEARER",
)
SHELL_META_RE = re.compile(r"(?:&&|\|\||[;|`]|\$\()")
VERSION_PIN_RE = re.compile(r"@(?:\d+\.\d+(?:\.\d+)?(?:[-+][A-Za-z0-9._-]+)?|[0-9a-f]{40})$")
ENV_REF_RE = re.compile(r"^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$")

# Assembled prefix matchers for common provider tokens without embedding literal token samples.
_TOKEN_PREFIXES: Final[tuple[tuple[str, int], ...]] = (
    ("sk-", 16),
    ("sk-proj-", 20),
    ("sk-ant-", 20),
    ("gh" + "p_", 24),
    ("gh" + "o_", 24),
    ("gh" + "u_", 24),
    ("gh" + "s_", 24),
    ("AK" + "IA", 16),
    ("AIza", 24),
    ("xoxb-", 20),
    ("xoxp-", 20),
)

BROAD_FS_PATHS: Final[frozenset[str]] = frozenset(
    {"/", "~", "~/", "/etc", "/root", "/var", "/usr", "/home", "C:\\", "C:/", "/Users"}
)


@dataclass(frozen=True)
class FirewallFinding:
    rule_id: str
    severity: str
    server: str
    source: str
    title: str
    detail: str
    evidence: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _redact(value: str) -> str:
    clean = value.strip()
    if len(clean) <= 8:
        return "***"
    return f"{clean[:4]}***{clean[-2:]}"


def _looks_like_placeholder(value: str) -> bool:
    v = value.strip()
    if not v:
        return True
    if ENV_REF_RE.match(v):
        return True
    lower = v.lower()
    if any(
        marker in lower
        for marker in ("<your", "your_", "replace_me", "changeme", "placeholder", "example", "todo", "xxx")
    ):
        return True
    if v.startswith("<") and v.endswith(">"):
        return True
    return False


def _looks_like_secret_value(value: str) -> bool:
    if _looks_like_placeholder(value):
        return False
    v = value.strip()
    for prefix, min_len in _TOKEN_PREFIXES:
        if v.startswith(prefix) and len(v) >= min_len:
            return True
    if v.lower().startswith("bearer ") and len(v) >= 20:
        return True
    return False


def _extract_servers(config: dict[str, Any]) -> dict[str, dict[str, Any]]:
    for key in ("mcpServers", "mcp_servers", "servers"):
        block = config.get(key)
        if isinstance(block, dict):
            return {
                str(name): spec
                for name, spec in block.items()
                if isinstance(spec, dict)
            }
    nested = config.get("mcp")
    if isinstance(nested, dict):
        for key in ("servers", "mcpServers"):
            block = nested.get(key)
            if isinstance(block, dict):
                return {
                    str(name): spec
                    for name, spec in block.items()
                    if isinstance(spec, dict)
                }
    return {}


def _is_broad_fs_arg(arg: str) -> bool:
    norm = arg.strip().rstrip("/") or "/"
    if arg.strip() in BROAD_FS_PATHS or norm in BROAD_FS_PATHS:
        return True
    # Match direct user home directory roots like /home/alice or /Users/alice
    if re.fullmatch(r"/(?:home|Users)/[^/]+", norm):
        return True
    return False


def build_kevlar_launch_cmd(
    server_cmd: list[str],
    *,
    mode: str = "strict",
    log_path: str | None = None,
) -> list[str]:
    """Construct the fail-closed KEVLAR stdio proxy launch command."""
    if mode not in ("strict", "lenient", "audit"):
        raise ValueError(f"Unsupported KEVLAR mode: {mode}")
    if not server_cmd:
        raise ValueError("server_cmd must not be empty")

    kevlar_dir = resolve_engine_path("kevlar")
    if kevlar_dir is not None and (kevlar_dir / "kevlar.py").is_file():
        base = [sys.executable, str(kevlar_dir / "kevlar.py")]
    else:
        base = ["kevlar"]

    cmd = [*base, "--mode", mode]
    if log_path:
        cmd.extend(["--log", str(log_path)])
    cmd.append("--")
    cmd.extend(server_cmd)
    return cmd


def launch_kevlar_proxy(
    server_cmd: list[str],
    *,
    mode: str = "strict",
    log_path: str | None = None,
) -> int:
    """Execute the KEVLAR fail-closed MCP proxy wrapping server_cmd."""
    kevlar_dir = resolve_engine_path("kevlar")
    if kevlar_dir is None:
        raise FileNotFoundError(
            "KEVLAR engine not found. Set NUCLIDE_KEVLAR_PATH or install KEVLAR."
        )
    cmd = build_kevlar_launch_cmd(server_cmd, mode=mode, log_path=log_path)
    completed = subprocess.run(cmd, check=False)
    return int(completed.returncode)


def audit_mcp_config_data(
    config: dict[str, Any],
    *,
    source: str = "<inline>",
) -> dict[str, Any]:
    """Audit an already-parsed MCP config dictionary and return structured findings."""
    findings: list[FirewallFinding] = []
    servers = _extract_servers(config)
    kevlar_path = resolve_engine_path("kevlar")
    kevlar_commands: dict[str, str] = {}

    for name, spec in sorted(servers.items()):
        command_raw = str(spec.get("command", "") or "").strip()
        cmd_base = Path(command_raw).name.lower() if command_raw else ""
        args_raw = spec.get("args", [])
        args = [str(a) for a in args_raw] if isinstance(args_raw, list) else []
        env = spec.get("env", {}) if isinstance(spec.get("env"), dict) else {}
        headers = spec.get("headers", {}) if isinstance(spec.get("headers"), dict) else {}
        url = str(spec.get("url") or spec.get("serverUrl") or spec.get("endpoint") or "").strip()

        # FW-001: Plaintext secrets/tokens in env, headers, or args.
        for env_key, env_val in sorted(env.items()):
            val_str = str(env_val)
            key_upper = str(env_key).upper()
            is_sensitive_key = any(kw in key_upper for kw in SENSITIVE_ENV_KEYWORDS)
            if (is_sensitive_key and not _looks_like_placeholder(val_str) and len(val_str.strip()) >= 8) or _looks_like_secret_value(val_str):
                findings.append(
                    FirewallFinding(
                        rule_id="FW-001",
                        severity="CRITICAL",
                        server=name,
                        source=source,
                        title="Plaintext credential in MCP env",
                        detail=f"Environment variable '{env_key}' contains a hardcoded credential value.",
                        evidence=f"{env_key}={_redact(val_str)}",
                        remediation="Move secrets to an OS keyring or ${ENV_VAR} reference outside mcp_config.json.",
                    )
                )

        for hdr_key, hdr_val in sorted(headers.items()):
            val_str = str(hdr_val)
            key_upper = str(hdr_key).upper()
            if ("AUTH" in key_upper or "TOKEN" in key_upper or "KEY" in key_upper) and not _looks_like_placeholder(val_str):
                findings.append(
                    FirewallFinding(
                        rule_id="FW-001",
                        severity="CRITICAL",
                        server=name,
                        source=source,
                        title="Plaintext credential in MCP HTTP header",
                        detail=f"Header '{hdr_key}' contains a hardcoded authorization token or key.",
                        evidence=f"{hdr_key}: {_redact(val_str)}",
                        remediation="Inject authorization headers dynamically from a secure credential helper.",
                    )
                )

        for idx, arg in enumerate(args):
            if _looks_like_secret_value(arg):
                findings.append(
                    FirewallFinding(
                        rule_id="FW-001",
                        severity="CRITICAL",
                        server=name,
                        source=source,
                        title="Plaintext credential in MCP command args",
                        detail=f"Argument index {idx} appears to contain a hardcoded token or API key.",
                        evidence=f"args[{idx}]={_redact(arg)}",
                        remediation="Never pass credentials on command lines (visible via /proc and ps); use scoped env injection.",
                    )
                )

        # FW-002: Unguarded shell or inline code execution.
        if cmd_base in SHELL_BINARIES:
            findings.append(
                FirewallFinding(
                    rule_id="FW-002",
                    severity="CRITICAL",
                    server=name,
                    source=source,
                    title="Unguarded shell interpreter MCP command",
                    detail=f"Server invokes shell binary '{command_raw}' directly.",
                    evidence=f"{command_raw} {' '.join(args[:4])}".strip(),
                    remediation="Invoke the target MCP server binary directly without a shell wrapper and place it behind KEVLAR strict mode.",
                )
            )
        elif cmd_base in ("python", "python3", "node", "ruby", "perl") and any(
            flag in args for flag in ("-c", "-e")
        ):
            findings.append(
                FirewallFinding(
                    rule_id="FW-002",
                    severity="HIGH",
                    server=name,
                    source=source,
                    title="Inline script execution in MCP server command",
                    detail=f"Server executes inline code via '{cmd_base}' eval flag.",
                    evidence=f"{command_raw} {' '.join(args[:3])}".strip(),
                    remediation="Pin an audited script file on disk with integrity checks instead of inline code evaluation.",
                )
            )
        elif any(SHELL_META_RE.search(a) for a in args):
            findings.append(
                FirewallFinding(
                    rule_id="FW-002",
                    severity="HIGH",
                    server=name,
                    source=source,
                    title="Shell metacharacters in MCP arguments",
                    detail="Arguments contain shell chaining or command substitution metacharacters.",
                    evidence=" ".join(a for a in args if SHELL_META_RE.search(a))[:120],
                    remediation="Remove shell chaining operators from MCP args and enforce strict argument arrays.",
                )
            )

        # FW-003: Unrestricted filesystem root/home exposure.
        joined_lower = f"{name} {command_raw} {' '.join(args)}".lower()
        is_fs_server = any(k in joined_lower for k in ("filesystem", "file-system", "fs-server", "files"))
        for arg in args:
            if _is_broad_fs_arg(arg) and (is_fs_server or arg in ("/", "~", "~/", "/etc", "/root", "C:\\")):
                findings.append(
                    FirewallFinding(
                        rule_id="FW-003",
                        severity="HIGH",
                        server=name,
                        source=source,
                        title="Overly broad filesystem scope",
                        detail=f"Server exposes broad directory '{arg}' instead of a narrow workspace subdirectory.",
                        evidence=f"arg={arg}",
                        remediation="Restrict filesystem MCP mounts to a dedicated project directory with least privilege.",
                    )
                )

        # FW-004: Unpinned supply-chain runners (npx/uvx/pipx/bunx).
        if cmd_base in SUPPLY_CHAIN_RUNNERS:
            pkg_args = [a for a in args if not a.startswith("-")]
            unpinned = [
                p for p in pkg_args[:2]
                if (
                    p.endswith("@latest")
                    or p.startswith("http://")
                    or p.startswith("https://")
                    or (not VERSION_PIN_RE.search(p) and not Path(p).is_absolute())
                )
            ]
            if unpinned or "-y" in args or "--yes" in args:
                findings.append(
                    FirewallFinding(
                        rule_id="FW-004",
                        severity="HIGH",
                        server=name,
                        source=source,
                        title="Unpinned ephemeral package execution",
                        detail=(
                            f"Runner '{cmd_base}' executes unpinned or auto-confirmed remote packages "
                            f"({', '.join(unpinned) if unpinned else 'auto-yes flag'})."
                        ),
                        evidence=f"{command_raw} {' '.join(args[:4])}".strip(),
                        remediation="Pin an exact package@x.y.z version or pre-install into an offline lockfile-verified venv/node_modules.",
                    )
                )

        # FW-005: Remote transport without TLS or missing host allowlist.
        if url:
            lower_url = url.lower()
            is_loopback = any(
                lower_url.startswith(prefix)
                for prefix in ("http://127.0.0.1", "http://localhost", "http://[::1]")
            )
            if lower_url.startswith("http://") and not is_loopback:
                findings.append(
                    FirewallFinding(
                        rule_id="FW-005",
                        severity="HIGH",
                        server=name,
                        source=source,
                        title="Cleartext remote HTTP MCP transport",
                        detail=f"Remote MCP endpoint '{url}' uses unencrypted HTTP.",
                        evidence=url,
                        remediation="Enforce HTTPS (TLS 1.3) or bind strictly to loopback 127.0.0.1.",
                    )
                )
            allowlist = (
                spec.get("allowedHosts")
                or spec.get("allowed_hosts")
                or spec.get("allowlist")
                or spec.get("hostAllowlist")
            )
            if not is_loopback and not allowlist:
                findings.append(
                    FirewallFinding(
                        rule_id="FW-005",
                        severity="MEDIUM",
                        server=name,
                        source=source,
                        title="Missing host allowlist for remote MCP endpoint",
                        detail=f"Remote MCP server '{name}' does not declare an explicit host allowlist.",
                        evidence=url,
                        remediation="Declare an explicit allowedHosts policy or route egress through a fail-closed proxy.",
                    )
                )
        elif any("0.0.0.0" in a for a in args):
            findings.append(
                FirewallFinding(
                    rule_id="FW-005",
                    severity="HIGH",
                    server=name,
                    source=source,
                    title="Wildcard 0.0.0.0 network bind",
                    detail="Server binds to all network interfaces instead of loopback.",
                    evidence="0.0.0.0",
                    remediation="Bind local MCP servers strictly to 127.0.0.1.",
                )
            )

        # FW-006: Stdio server not wrapped in KEVLAR fail-closed proxy.
        if command_raw:
            full_cmd = [command_raw, *args]
            wrapped_in_kevlar = "kevlar" in cmd_base or any("kevlar.py" in a for a in args)
            if not wrapped_in_kevlar:
                proxy_cmd = build_kevlar_launch_cmd(full_cmd, mode="strict")
                proxy_str = " ".join(shlex.quote(tok) for tok in proxy_cmd)
                portable_cmd = " ".join(shlex.quote(tok) for tok in ["nuclide", "firewall", "wrap", "--mode", "strict", "--", *full_cmd])
                kevlar_commands[name] = proxy_str
                findings.append(
                    FirewallFinding(
                        rule_id="FW-006",
                        severity="MEDIUM",
                        server=name,
                        source=source,
                        title="MCP stdio server not wrapped by KEVLAR CDR proxy",
                        detail=f"Server '{name}' runs directly without fail-closed JSON-RPC inspection.",
                        evidence=command_raw,
                        remediation=f"Wrap stdio transport with KEVLAR: {portable_cmd}",
                    )
                )

        # FW-007: Wildcard auto-approve / permission bypass.
        auto_approve = spec.get("autoApprove") or spec.get("alwaysAllow") or []
        skip_perms = bool(spec.get("dangerouslySkipPermissions", False))
        if (isinstance(auto_approve, list) and "*" in auto_approve) or skip_perms or any(
            flag in args for flag in ("--yolo", "--allow-all", "--dangerously-skip-permissions")
        ):
            findings.append(
                FirewallFinding(
                    rule_id="FW-007",
                    severity="HIGH",
                    server=name,
                    source=source,
                    title="Wildcard tool auto-approval or permission bypass",
                    detail=f"Server '{name}' grants blanket tool approval without per-tool allowlisting.",
                    evidence="autoApprove=['*'] / skip-permissions",
                    remediation="Enumerate explicit read-only tool names in autoApprove and require confirmation for state-changing tools.",
                )
            )

    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1

    passed = severity_counts["CRITICAL"] == 0 and severity_counts["HIGH"] == 0
    return {
        "source": source,
        "servers_audited": len(servers),
        "server_names": sorted(servers.keys()),
        "finding_count": len(findings),
        "severity_counts": severity_counts,
        "status": "PASS" if passed else "FAIL",
        "findings": [f.to_dict() for f in findings],
        "kevlar_engine_available": kevlar_path is not None,
        "kevlar_path": str(kevlar_path) if kevlar_path else None,
        "kevlar_wrap_commands": kevlar_commands,
        "constitutional": constitutional_snapshot(),
    }


def audit_mcp_path(target_path: str | Path) -> dict[str, Any]:
    """Audit a single MCP config JSON file or recursively audit a directory of configs."""
    path = Path(target_path).expanduser()
    if not path.exists():
        raise FileNotFoundError(f"MCP audit target not found: {path}")

    if path.is_file():
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError(f"Expected JSON object in {path}")
        return audit_mcp_config_data(data, source=str(path.resolve()))

    if path.is_dir():
        all_findings: list[dict[str, Any]] = []
        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        files_audited: list[str] = []
        servers_total = 0
        server_names: list[str] = []
        kevlar_commands: dict[str, str] = {}

        for json_file in sorted(path.rglob("*.json")):
            if any(part.startswith(".") and part not in (".gemini", ".cursor") for part in json_file.parts):
                continue
            try:
                parsed = json.loads(json_file.read_text(encoding="utf-8"))
            except Exception:
                continue
            if not isinstance(parsed, dict) or not _extract_servers(parsed):
                continue
            sub = audit_mcp_config_data(parsed, source=str(json_file.resolve()))
            files_audited.append(str(json_file.resolve()))
            servers_total += sub["servers_audited"]
            server_names.extend(sub["server_names"])
            all_findings.extend(sub["findings"])
            for sev, cnt in sub["severity_counts"].items():
                severity_counts[sev] = severity_counts.get(sev, 0) + cnt
            kevlar_commands.update(sub["kevlar_wrap_commands"])

        kevlar_path = resolve_engine_path("kevlar")
        passed = severity_counts["CRITICAL"] == 0 and severity_counts["HIGH"] == 0
        return {
            "source": str(path.resolve()),
            "files_audited": files_audited,
            "servers_audited": servers_total,
            "server_names": sorted(set(server_names)),
            "finding_count": len(all_findings),
            "severity_counts": severity_counts,
            "status": "PASS" if passed else "FAIL",
            "findings": all_findings,
            "kevlar_engine_available": kevlar_path is not None,
            "kevlar_path": str(kevlar_path) if kevlar_path else None,
            "kevlar_wrap_commands": kevlar_commands,
            "constitutional": constitutional_snapshot(),
        }

    raise ValueError(f"Unsupported target path: {path}")
