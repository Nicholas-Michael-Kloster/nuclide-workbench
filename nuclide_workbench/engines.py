"""Sibling Nuclide engine discovery and read-only binary RE triage.

Auto-discovers locally installed Nuclide sibling engines (ABLATION, KEVLAR,
CEROTTO, CryptoGate, Zoe Metacog Gate, and Zoe AZA) via environment variables
or standard workstation paths, and falls back gracefully when air-gapped or
running standalone. Binary triage is strictly read-only and never executes files.
"""

from __future__ import annotations

import hashlib
import math
import os
import re
import struct
import subprocess
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Final

from . import constitutional_snapshot

_VERSION_RE = re.compile(r'^\s*version\s*=\s*["\']([^"\']+)["\']', re.MULTILINE)
_C_VERSION_RE = re.compile(r'^\s*#define\s+VERSION\s+"([^"]+)"', re.MULTILINE)
_README_VER_RE = re.compile(r"\bv(\d+\.\d+\.\d+)\b")

ENGINE_SPECS: Final[tuple[dict[str, Any], ...]] = (
    {
        "id": "ablation",
        "name": "ABL\u2200TION",
        "ascii_name": "ABLATION",
        "env_var": "NUCLIDE_ABLATION_PATH",
        "default_path": "/home/cowboy/research/ablation",
        "role": "Binary reverse-engineering, 37+ ISA lifting, and formal verification",
        "markers": ("pyproject.toml", "ablation/__init__.py"),
        "fallback_mode": "Built-in read-only ELF/PE/Mach-O header, hash, and entropy triage",
        "isa_summary": (
            "37+ ISAs across 21 CPU families (x86/x64, ARM/AArch64, MIPS, PowerPC, "
            "RISC-V, LoongArch64, PA-RISC, Alpha, ARC, S/390, SPARC, 8051) and "
            "6 automotive/industrial ECUs (TriCore, C166, M68K, SH-2A, C28x, V850)"
        ),
    },
    {
        "id": "kevlar",
        "name": "KEVLAR",
        "ascii_name": "KEVLAR",
        "env_var": "NUCLIDE_KEVLAR_PATH",
        "default_path": "/home/cowboy/kevlar",
        "role": "Fail-closed MCP stdio CDR proxy firewall",
        "markers": ("kevlar.py", "policy.py"),
        "fallback_mode": "Built-in static MCP config auditor and policy check suite",
    },
    {
        "id": "cerotto",
        "name": "CEROTTO",
        "ascii_name": "CEROTTO",
        "env_var": "NUCLIDE_CEROTTO_PATH",
        "default_path": "/home/cowboy/research/cerotto",
        "role": "C11 forensic incident-response core and SQLite case store",
        "markers": ("Makefile", "src"),
        "binary_rel": "build/cerotto",
        "fallback_mode": "Built-in SHA-384 hash-chained forensic case ledger",
    },
    {
        "id": "cryptogate",
        "name": "CryptoGate",
        "ascii_name": "CryptoGate",
        "env_var": "NUCLIDE_CRYPTOGATE_PATH",
        "default_path": "/home/cowboy/research/nuclide-cryptogate",
        "role": "CNSA 2.0 PQC readiness, CycloneDX 1.5 CBOM, and SARIF 2.1.0 scanner",
        "markers": ("pyproject.toml", "src/nuclide_cryptogate/scanner.py"),
        "fallback_mode": "Built-in CNSA 2.0 static crypto scanner, CBOM, and SARIF emitter",
    },
    {
        "id": "metacog_gate",
        "name": "Metacog Gate",
        "ascii_name": "Metacog Gate",
        "env_var": "NUCLIDE_METACOG_GATE_PATH",
        "default_path": "/home/cowboy/zoe-metacog-gate",
        "role": "Operational Metacognition Kloster A_tau(p) / K_phi(p) local-first gate",
        "markers": ("pyproject.toml", "zoe_gate/kloster_calculus.py"),
        "fallback_mode": "Built-in exact sorted-knot A_tau(p) and K_phi(p) evaluator",
    },
    {
        "id": "zoe_aza",
        "name": "Zoe AZA",
        "ascii_name": "Zoe AZA",
        "env_var": "NUCLIDE_ZOE_AZA_PATH",
        "default_path": "/home/cowboy/zoe-aza",
        "role": "Local Flow Studio and NextOS cockpit companion",
        "markers": ("README.md", "aza-terminal"),
        "fallback_mode": "Optional companion (workbench runs fully standalone without it)",
    },
)

ELF_MACHINES: Final[dict[int, str]] = {
    0x00: "None",
    0x02: "SPARC",
    0x03: "x86 (IA-32)",
    0x04: "M68K",
    0x08: "MIPS",
    0x0F: "PA-RISC",
    0x14: "PowerPC (32-bit)",
    0x15: "PowerPC64",
    0x16: "S/390",
    0x28: "ARM (32-bit)",
    0x2A: "SuperH",
    0x2B: "SPARCv9",
    0x2C: "TriCore",
    0x32: "IA-64",
    0x3E: "x86_64 (AMD64)",
    0x57: "NEC V850",
    0xB7: "AArch64 (ARM64)",
    0xF3: "RISC-V",
    0x102: "LoongArch",
}

ELF_TYPES: Final[dict[int, str]] = {
    0: "ET_NONE",
    1: "ET_REL (Relocatable)",
    2: "ET_EXEC (Executable)",
    3: "ET_DYN (Shared / PIE)",
    4: "ET_CORE (Core Dump)",
}

PE_MACHINES: Final[dict[int, str]] = {
    0x014C: "x86 (i386)",
    0x01C0: "ARM",
    0x01C4: "ARMv7 Thumb-2",
    0x8664: "x86_64 (AMD64)",
    0xAA64: "AArch64 (ARM64)",
    0x5032: "RISC-V 32",
    0x5064: "RISC-V 64",
}

MACHO_CPUS: Final[dict[int, str]] = {
    7: "x86",
    0x01000007: "x86_64",
    12: "ARM",
    0x0100000C: "ARM64",
    18: "PowerPC",
    0x01000012: "PowerPC64",
}


@dataclass(frozen=True)
class EngineInfo:
    id: str
    name: str
    ascii_name: str
    installed: bool
    status: str
    path: str | None
    version: str
    git_head: str | None
    role: str
    fallback_mode: str
    native_binary_ready: bool | None = None
    isa_summary: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _read_version(engine_dir: Path) -> str:
    pyproject = engine_dir / "pyproject.toml"
    if pyproject.is_file():
        try:
            text = pyproject.read_text(encoding="utf-8", errors="ignore")
            match = _VERSION_RE.search(text)
            if match:
                return match.group(1)
        except OSError:
            pass
    c_main = engine_dir / "src" / "main.c"
    if c_main.is_file():
        try:
            text = c_main.read_text(encoding="utf-8", errors="ignore")[:4096]
            match = _C_VERSION_RE.search(text)
            if match:
                return match.group(1)
        except OSError:
            pass
    readme = engine_dir / "README.md"
    if readme.is_file():
        try:
            text = readme.read_text(encoding="utf-8", errors="ignore")[:16384]
            match = _README_VER_RE.search(text)
            if match:
                return match.group(1)
        except OSError:
            pass
    return "detected"


def _read_git_head(engine_dir: Path) -> str | None:
    if not (engine_dir / ".git").exists():
        return None
    try:
        proc = subprocess.run(
            ["git", "-C", str(engine_dir), "rev-parse", "--short", "HEAD"],
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
        if proc.returncode == 0:
            head = proc.stdout.strip()
            return head or None
    except Exception:
        pass
    return None


def resolve_engine_path(engine_id: str) -> Path | None:
    """Resolve the filesystem path for a specific sibling engine if installed."""
    for spec in ENGINE_SPECS:
        if spec["id"] != engine_id:
            continue
        env_val = os.environ.get(spec["env_var"], "").strip()
        raw = env_val if env_val else spec["default_path"]
        candidate = Path(raw).expanduser()
        if candidate.is_dir() and all((candidate / m).exists() for m in spec["markers"]):
            return candidate.resolve()
        return None
    return None


def discover_engines(
    overrides: dict[str, str | Path | None] | None = None,
) -> dict[str, dict[str, Any]]:
    """Auto-discover all Nuclide sibling engines without crashing when air-gapped."""
    results: dict[str, dict[str, Any]] = {}
    overrides = overrides or {}

    for spec in ENGINE_SPECS:
        engine_id = spec["id"]
        if engine_id in overrides:
            ov = overrides[engine_id]
            candidate = Path(ov).expanduser() if ov else None
        else:
            env_val = os.environ.get(spec["env_var"], "").strip()
            raw = env_val if env_val else spec["default_path"]
            candidate = Path(raw).expanduser() if raw else None

        installed = bool(
            candidate is not None
            and candidate.is_dir()
            and all((candidate / marker).exists() for marker in spec["markers"])
        )

        native_ready: bool | None = None
        if "binary_rel" in spec:
            native_ready = bool(
                installed and candidate is not None and (candidate / spec["binary_rel"]).is_file()
            )

        if installed and candidate is not None:
            resolved = candidate.resolve()
            info = EngineInfo(
                id=engine_id,
                name=spec["name"],
                ascii_name=spec["ascii_name"],
                installed=True,
                status="ready",
                path=str(resolved),
                version=_read_version(resolved),
                git_head=_read_git_head(resolved),
                role=spec["role"],
                fallback_mode=spec["fallback_mode"],
                native_binary_ready=native_ready,
                isa_summary=spec.get("isa_summary"),
            )
        else:
            info = EngineInfo(
                id=engine_id,
                name=spec["name"],
                ascii_name=spec["ascii_name"],
                installed=False,
                status="standalone_fallback",
                path=None,
                version="standalone",
                git_head=None,
                role=spec["role"],
                fallback_mode=spec["fallback_mode"],
                native_binary_ready=native_ready,
                isa_summary=spec.get("isa_summary"),
            )
        results[engine_id] = info.to_dict()

    return results


def _shannon_entropy(sample: bytes) -> float:
    if not sample:
        return 0.0
    counts = Counter(sample)
    total = len(sample)
    entropy = 0.0
    for count in counts.values():
        p = count / total
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def _parse_elf_header(header: bytes) -> dict[str, Any]:
    details: dict[str, Any] = {"format": "ELF"}
    if len(header) < 52:
        details["parse_note"] = "truncated_elf_header"
        return details

    ei_class = header[4]
    ei_data = header[5]
    bits = 32 if ei_class == 1 else (64 if ei_class == 2 else 0)
    endian_prefix = "<" if ei_data == 1 else (">" if ei_data == 2 else "<")
    endianness = "little" if ei_data == 1 else ("big" if ei_data == 2 else "unknown")

    e_type, e_machine, _e_version = struct.unpack_from(f"{endian_prefix}HHI", header, 16)
    details.update(
        {
            "bits": bits,
            "endianness": endianness,
            "elf_type": ELF_TYPES.get(e_type, f"0x{e_type:x}"),
            "architecture": ELF_MACHINES.get(e_machine, f"unknown(0x{e_machine:x})"),
            "machine_id": e_machine,
        }
    )

    if bits == 64 and len(header) >= 64:
        e_entry, _e_phoff, _e_shoff, _e_flags, _e_ehsize, _e_phent, e_phnum, _e_shent, e_shnum = (
            struct.unpack_from(f"{endian_prefix}QQQIHHHHH", header, 24)
        )
        details["entry_point"] = hex(e_entry)
        details["program_headers"] = e_phnum
        details["section_headers"] = e_shnum
    elif bits == 32 and len(header) >= 52:
        e_entry, _e_phoff, _e_shoff, _e_flags, _e_ehsize, _e_phent, e_phnum, _e_shent, e_shnum = (
            struct.unpack_from(f"{endian_prefix}IIIIHHHHH", header, 24)
        )
        details["entry_point"] = hex(e_entry)
        details["program_headers"] = e_phnum
        details["section_headers"] = e_shnum

    return details


def _parse_pe_header(header: bytes) -> dict[str, Any]:
    details: dict[str, Any] = {"format": "PE"}
    if len(header) < 64:
        details["parse_note"] = "truncated_dos_header"
        return details

    e_lfanew = struct.unpack_from("<I", header, 60)[0]
    if e_lfanew + 24 > len(header) or header[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        details["format"] = "MZ/DOS"
        details["parse_note"] = "pe_signature_outside_header_or_absent"
        return details

    coff_off = e_lfanew + 4
    machine, num_sections, timestamp, _sym_ptr, _sym_cnt, opt_size, chars = struct.unpack_from(
        "<HHIIIHH", header, coff_off
    )
    opt_off = coff_off + 20
    bits = 32
    pe_subtype = "PE32"
    if opt_size >= 2 and opt_off + 2 <= len(header):
        opt_magic = struct.unpack_from("<H", header, opt_off)[0]
        if opt_magic == 0x20B:
            bits = 64
            pe_subtype = "PE32+"
        elif opt_magic == 0x10B:
            bits = 32
            pe_subtype = "PE32"

    details.update(
        {
            "subtype": pe_subtype,
            "bits": bits,
            "endianness": "little",
            "architecture": PE_MACHINES.get(machine, f"unknown(0x{machine:x})"),
            "machine_id": machine,
            "section_headers": num_sections,
            "coff_timestamp": timestamp,
            "is_dll": bool(chars & 0x2000),
            "is_executable": bool(chars & 0x0002),
        }
    )
    return details


def _parse_macho_header(header: bytes) -> dict[str, Any]:
    magic = header[:4]
    if magic in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):
        endian_prefix = "<"
        endianness = "little"
        bits = 64 if magic == b"\xcf\xfa\xed\xfe" else 32
    else:
        endian_prefix = ">"
        endianness = "big"
        bits = 64 if magic == b"\xfe\xed\xfa\xcf" else 32
    details: dict[str, Any] = {
        "format": "Mach-O",
        "bits": bits,
        "endianness": endianness,
    }
    if len(header) >= 16:
        cputype, _cpusubtype, filetype = struct.unpack_from(f"{endian_prefix}III", header, 4)
        details["architecture"] = MACHO_CPUS.get(cputype, f"unknown(0x{cputype:x})")
        details["macho_filetype"] = filetype
    return details


def _detect_format(header: bytes) -> dict[str, Any]:
    if not header:
        return {"format": "Empty", "architecture": "none", "bits": 0, "endianness": "none"}
    if header.startswith(b"\x7fELF"):
        return _parse_elf_header(header)
    if header.startswith(b"MZ"):
        return _parse_pe_header(header)
    if header[:4] in (
        b"\xfe\xed\xfa\xce",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xcf\xfa\xed\xfe",
    ):
        return _parse_macho_header(header)
    if header.startswith(b"\xca\xfe\xba\xbe"):
        # Distinguish Mach-O Universal Fat vs Java Class by arch count heuristic.
        if len(header) >= 8:
            val = struct.unpack_from(">I", header, 4)[0]
            if 1 <= val <= 16:
                return {
                    "format": "Mach-O Universal (Fat)",
                    "architecture": f"multi-arch({val})",
                    "bits": 64,
                    "endianness": "big",
                }
        return {"format": "Java Class", "architecture": "JVM", "bits": 32, "endianness": "big"}
    if header.startswith(b"\x00asm"):
        return {"format": "WebAssembly", "architecture": "WASM", "bits": 32, "endianness": "little"}
    if header.startswith(b"dex\n"):
        return {"format": "Android DEX", "architecture": "Dalvik/ART", "bits": 32, "endianness": "little"}
    if header.startswith(b"PK\x03\x04"):
        return {"format": "ZIP/APK/JAR Archive", "architecture": "archive", "bits": 0, "endianness": "little"}
    if header.startswith(b"%PDF-"):
        return {"format": "PDF Document", "architecture": "document", "bits": 0, "endianness": "none"}
    if header.startswith(b"#!"):
        first_line = header.splitlines()[0].decode("ascii", errors="replace")[:80]
        return {"format": "Script", "architecture": first_line, "bits": 0, "endianness": "none"}
    return {"format": "Raw / Unknown", "architecture": "unknown", "bits": 0, "endianness": "unknown"}


def triage_binary_file(file_path: str | Path) -> dict[str, Any]:
    """Strictly read-only static binary header, digest, and entropy triage.

    Never executes the inspected file. Safe for untrusted artifacts.
    """
    path = Path(file_path).expanduser()
    if not path.exists():
        raise FileNotFoundError(f"Target file not found: {path}")
    if not path.is_file():
        raise ValueError(f"Target path is not a regular file: {path}")

    resolved = path.resolve()
    sha256_hasher = hashlib.sha256()
    sha384_hasher = hashlib.sha384()
    header_bytes = b""
    entropy_sample = bytearray()
    entropy_cap = 1024 * 1024  # 1 MiB sample cap for fast deterministic entropy
    total_size = 0

    with resolved.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            if not header_bytes:
                header_bytes = chunk[:4096]
            elif len(header_bytes) < 4096:
                header_bytes += chunk[: 4096 - len(header_bytes)]
            if len(entropy_sample) < entropy_cap:
                need = entropy_cap - len(entropy_sample)
                entropy_sample.extend(chunk[:need])
            sha256_hasher.update(chunk)
            sha384_hasher.update(chunk)
            total_size += len(chunk)

    fmt_info = _detect_format(header_bytes)
    entropy = _shannon_entropy(bytes(entropy_sample))
    if entropy >= 7.2:
        entropy_band = "high (possible packing, compression, or encryption)"
    elif entropy >= 5.5:
        entropy_band = "moderate (compiled code or structured binary)"
    else:
        entropy_band = "low (plaintext, sparse tables, or zero-padded sections)"

    ablation_path = resolve_engine_path("ablation")
    return {
        "file": str(resolved),
        "filename": resolved.name,
        "size_bytes": total_size,
        "sha256": sha256_hasher.hexdigest(),
        "sha384": sha384_hasher.hexdigest(),
        "magic_hex": header_bytes[:16].hex(),
        "header": fmt_info,
        "shannon_entropy_bits": entropy,
        "entropy_assessment": entropy_band,
        "read_only": True,
        "executed": False,
        "ablation_engine_available": ablation_path is not None,
        "ablation_path": str(ablation_path) if ablation_path else None,
        "ablation_hint": f"ablation inspect {resolved}",
        "constitutional": constitutional_snapshot(),
    }
