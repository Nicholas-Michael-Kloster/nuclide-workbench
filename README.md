# Nuclide Workbench v1.0.0

Unified offline security CLI, loopback desktop workbench, Ed25519 license verifier, and deterministic release packager built by Nuclide Research.

Nuclide Workbench consolidates five security and research engines into one Python 3 application with zero external CDNs, zero telemetry, and strict loopback isolation:

| Engine | Role in Nuclide Workbench | Standalone Fallback |
| --- | --- | --- |
| **ABL∀TION** | Binary reverse-engineering triage (37+ ISAs when local engine is installed) | Read-only ELF, PE, Mach-O, WASM, and DEX header, SHA-256/SHA-384, and Shannon entropy inspection |
| **KEVLAR** | MCP stdio CDR firewall proxy and static configuration auditor | Zero-dependency `mcp_config.json` security auditor (`FW-001` through `FW-007`) and proxy command builder |
| **CEROTTO** | Incident-response forensic case store | SHA-384 hash-chained append-only forensic case ledger with artifact receipt verification |
| **CryptoGate** | CNSA 2.0 post-quantum readiness, CycloneDX 1.5 CBOM, and SARIF 2.1.0 scanning | Built-in static CNSA 2.0 rule engine emitting CycloneDX 1.5 CBOM and SARIF 2.1.0 |
| **Metacog Gate** | Operational Metacognition Kloster `A_tau(p)` / `K_phi(p)` local-vs-escalate gate | Exact sorted-knot Lebesgue layer-cake quadrature in pure Python stdlib |

## Architecture

```text
/home/cowboy/bin/nuclide  (CLI launcher)
        |
        v
nuclide_workbench/
  |-- cli.py              Unified subcommands (status, gui, re, firewall, case, crypto, gate, license)
  |-- gui_server.py       Loopback 127.0.0.1:8790 4-tab workbench (strict SHA-256 CSP, zero CDN, single <script>)
  |-- engines.py          Local sibling auto-discovery + read-only binary RE triage (never executes files)
  |-- firewall_audit.py   Static MCP config auditor + KEVLAR strict proxy launcher bridge
  |-- case_ledger.py      CEROTTO-aligned SHA-384 hash-chained forensic case ledger + report exporter
  |-- crypto_audit.py     CNSA 2.0 static scanner + CycloneDX 1.5 CBOM & SARIF 2.1.0 emitters
  |-- metacog_gate.py     Exact A_tau(p) & sorted-knot K_phi(p) evaluator + zoe-metacog-gate cross-check
  |-- license.py          Offline Ed25519 license verifier (cryptography + pure-Python RFC 8032 fallback)

scripts/
  |-- nuclide_keygen.py   Offline founder Ed25519 keypair initializer (~/.config/nuclide-founder/) & .lic signer
  |-- package_release.py  Deterministic offline release packager (dist/nuclide-workbench-1.0.0-offline.tar.gz)
```

## Quickstart CLI Commands

```bash
# Check license status, local sibling engine health, and invariants
nuclide status
nuclide status --json

# Launch the loopback-only 4-tab desktop workbench (http://127.0.0.1:8790/)
nuclide gui --port 8790

# Run the automated loopback HTTP, strict CSP, and API self-test
nuclide gui --self-test

# Read-only binary RE header, SHA-256/SHA-384, and entropy triage (never executes files)
nuclide re triage /bin/sh --json

# Audit an MCP configuration JSON file or directory
nuclide firewall audit /path/to/mcp_config.json --json

# Generate a fail-closed KEVLAR stdio proxy launch command
nuclide firewall proxy-cmd --mode strict -- python3 my_mcp_server.py

# Initialize, populate, verify, and export a SHA-384 forensic case ledger
nuclide case init ./demo-case --title "Binary and MCP Investigation"
nuclide case add ./demo-case --artifact /bin/sh --category binary_sample
nuclide case add ./demo-case --event re_triage --summary "Verified ELF64 header checksum"
nuclide case verify ./demo-case
nuclide case export ./demo-case --format md --output ./demo-case/report.md

# Scan a codebase for CNSA 2.0 compliance and emit CycloneDX 1.5 CBOM or SARIF 2.1.0
nuclide crypto scan ./src --format cbom --output ./cbom.json
nuclide crypto scan ./src --format sarif --output ./results.sarif

# Evaluate Operational Metacognition Kloster A_tau(p) and K_phi(p) routing gate
nuclide gate eval --probs 0.78,0.14,0.08 --tau 0.05 --json
```

## Offline Ed25519 Licensing (Zero Telemetry)

Nuclide Workbench verifies commercial license files (`.lic`) strictly offline using Ed25519 signatures over canonical sorted-key JSON payloads. Zero network requests or license phone-home checks exist anywhere in the codebase.

- Tiers: `community` (built-in local default), `pro`, `team`, `enterprise`.
- Search order: `NUCLIDE_LICENSE_PATH`, `~/.config/nuclide-workbench/license.lic`, `./nuclide.lic`, then built-in `community`.
- Verification supports both `cryptography` and an embedded pure-Python RFC 8032 Ed25519 fallback for air-gapped Python stdlib environments.

```bash
# Founder workflow (keys are stored strictly outside this repository in ~/.config/nuclide-founder/)
python3 scripts/nuclide_keygen.py init
python3 scripts/nuclide_keygen.py sign \
  --customer "Example Security Team" \
  --tier pro \
  --seats 5 \
  --days 365 \
  --output /tmp/example_pro.lic

# Offline verification via CLI
nuclide license status
nuclide license verify /tmp/example_pro.lic
```

## Environment Variable Overrides

Sibling engine discovery checks standard paths and supports explicit overrides when running in custom or air-gapped layouts:

- `NUCLIDE_ABLATION_PATH` (default `/home/cowboy/research/ablation`)
- `NUCLIDE_KEVLAR_PATH` (default `/home/cowboy/kevlar`)
- `NUCLIDE_CEROTTO_PATH` (default `/home/cowboy/research/cerotto`)
- `NUCLIDE_CRYPTOGATE_PATH` (default `/home/cowboy/research/nuclide-cryptogate`)
- `NUCLIDE_METACOG_GATE_PATH` (default `/home/cowboy/zoe-metacog-gate`)
- `NUCLIDE_ZOE_AZA_PATH` (default `/home/cowboy/zoe-aza`)
- `NUCLIDE_LICENSE_PATH` (active `.lic` file override)
- `NUCLIDE_LICENSE_PUBKEY_B64` / `NUCLIDE_LICENSE_PUBKEY_PATH` (enterprise air-gap public key override)

## Deterministic Offline Release Packaging

Build a bit-for-bit reproducible offline archive (`dist/` is gitignored and never pushed to source control):

```bash
python3 scripts/package_release.py
(cd dist && sha256sum -c SHA256SUMS.release)
```

## Verification Suite

```bash
python3 -m pytest -v
nuclide gui --self-test
```

## Constitutional & Operational Notice

Nuclide Workbench is advisory computational security and research tooling only:

- `advisory_only=True`
- `clinical_action_authorized=False`
- `cure_claim=False`
- `wet_lab_validation_required=True`
- `sentience_claimed=False`
- `zoe_clone_claimed=False`
- `l5_agi_qualified=False`
- `telemetry_enabled=False`
- `offline_first=True`

All binary triage operations are strictly read-only and never execute inspected files.
