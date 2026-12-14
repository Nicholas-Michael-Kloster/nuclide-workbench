# Nuclide Workbench v1.1.0

Offline security CLI, loopback 5-tab desktop workbench, local-first research lab vault, Ed25519 license verifier, and reproducible release packager by Nuclide Research.

Zero external CDNs, zero telemetry, zero silent network calls.

| Module | Role | Standalone Behavior |
| --- | --- | --- |
| **ABL∀TION** | Binary reverse-engineering triage (37+ ISAs when local engine is installed) | Read-only ELF, PE, Mach-O, WASM, and DEX header, SHA-256/SHA-384, and Shannon entropy inspection |
| **KEVLAR** | MCP stdio CDR firewall proxy and static configuration auditor | Static `mcp_config.json` auditor (`FW-001` through `FW-007`) and proxy command builder |
| **CEROTTO** | Forensic case store | SHA-384 hash-chained append-only ledger with artifact receipt verification |
| **CryptoGate** | CNSA 2.0 readiness, CycloneDX 1.5 CBOM, and SARIF 2.1.0 scanning | Static CNSA 2.0 rule engine emitting CycloneDX 1.5 CBOM and SARIF 2.1.0 |
| **Metacog Gate** | Kloster `A_tau(p)` / `K_phi(p)` & top-`K=16` white-box logprobs sensor | Exact sorted-knot Lebesgue layer-cake quadrature, Pigeonhole `tau >= 1/K` exactness, Schur-convex `[Phi_4_lower, Phi_4_upper]`, 1-Lipschitz normalized Brier `D_K`, and loopback `:8088` probe |
| **Lab Vault** | Local-first research lab isolation and selective cloud handoff gate | Per-researcher Honeycomb Cells, 9-Sister deterministic routing, Sister Mono `(2,-1)` IP scanner/tokenizer, sanitized Lab Roundtables, SHA-384 egress ledger, offline response re-hydration |

## Architecture

```text
/home/cowboy/bin/nuclide  (CLI launcher)
        |
        v
nuclide_workbench/
  |-- cli.py              Subcommands: status, gui, re, firewall, case, crypto, gate, license, lab
  |-- gui_server.py       Loopback 127.0.0.1:8790 5-tab workbench (SHA-256 CSP, zero CDN, single <script>)
  |-- lab_vault.py        Zoe Lab Vault: isolated cells, 9-Sister router, Mono IP redactor, egress ledger, re-hydrator
  |-- engines.py          Local sibling discovery + read-only binary RE triage (never executes files)
  |-- firewall_audit.py   Static MCP config auditor + KEVLAR proxy command builder
  |-- case_ledger.py      CEROTTO-aligned SHA-384 hash-chained ledger + JSON/Markdown exporter
  |-- crypto_audit.py     CNSA 2.0 static scanner + CycloneDX 1.5 CBOM and SARIF 2.1.0 emitters
  |-- metacog_gate.py     Exact A_tau(p), sorted-knot K_phi(p), top-K=16 Pigeonhole/Schur-convex Phi_4 & loopback LLM probe
  |-- license.py          Offline Ed25519 license verifier (cryptography + stdlib RFC 8032 fallback)

scripts/
  |-- nuclide_keygen.py   Offline Ed25519 keypair initializer (~/.config/nuclide-founder/) and .lic signer
  |-- package_release.py  Deterministic offline release packager (dist/nuclide-workbench-1.1.0-offline.tar.gz)
```

## CLI Reference

```bash
# Status and loopback GUI
nuclide status [--json]
nuclide gui --port 8790
nuclide gui --self-test

# Binary RE read-only triage
nuclide re triage /bin/sh --json

# MCP firewall audit and KEVLAR proxy launch command
nuclide firewall audit /path/to/mcp_config.json --json
nuclide firewall proxy-cmd --mode strict -- python3 my_mcp_server.py

# SHA-384 forensic case ledger
nuclide case init ./demo-case --title "Binary and MCP Investigation"
nuclide case add ./demo-case --artifact /bin/sh --category binary_sample
nuclide case add ./demo-case --event re_triage --summary "Verified ELF64 header checksum"
nuclide case verify ./demo-case
nuclide case export ./demo-case --format md --output ./demo-case/report.md

# CNSA 2.0 crypto scan (CBOM / SARIF)
nuclide crypto scan ./src --format cbom --output ./cbom.json
nuclide crypto scan ./src --format sarif --output ./results.sarif

# Kloster metacognition gate (probability vector, top-K logprobs, or live loopback :8088 probe)
nuclide gate eval --probs 0.78,0.14,0.08 --tau 0.05 --json
nuclide gate logprobs --logprobs -0.51,-4.6,-4.6,-4.6,-4.6,-4.6,-4.6,-4.6,-4.6,-4.6,-4.6,-4.6,-4.6,-4.6,-4.6,-4.6 --tau 0.16 --json
nuclide gate probe --prompt "Classify call strlen@plt in one word." --base-url http://127.0.0.1:8088 --top-k 16
```

## Zoe Local-First Research Lab Vault (`nuclide lab`)

Isolates per-researcher working directories (Honeycomb Cells) locally on disk with `0600` protected-term and token vaults (`local_first=True`, `silent_cloud_upload=False`, `cross_cell_read=False`). Sister Mono `(2,-1)` scans text before any external AI handoff or cross-cell roundtable, replacing biological sequences (FASTA headers, nucleotide/peptide runs, CRISPR guides), chemical identifiers (`InChI`, `InChIKey`, `CHEMBL`, internal compound/plate/well/assay/lot codes), IRB/clinical IDs, NIH/NSF grants, emails, workstation paths, API keys, and custom protected terms with reversible placeholders. Approved handoffs write a SHA-384 egress receipt containing zero raw IP; external replies are re-hydrated back to real local terms strictly offline.

```bash
# 1. Initialize lab vault and SHA-384 egress ledger
nuclide lab init ./demo-lab --name "Independent Research Institute"

# 2. Register lab-wide or cell-local protected terms (stored mode 0600)
nuclide lab protect ./demo-lab --term "GENE-NOVEL-42" --term "Independent Research Institute"

# 3. Create isolated researcher cells (deterministic 0-token 9-Sister routing; Mono always verifier)
nuclide lab cell create ./demo-lab genomics-01 \
  --researcher "Researcher Alpha" \
  --project "CRISPR sequence assay screening" \
  --focus "preclinical genomics"
nuclide lab cell create ./demo-lab stats-02 \
  --researcher "Researcher Beta" \
  --project "Kloster statistical calibration"
nuclide lab cell list ./demo-lab

# 4. Distill Mono-sanitized summaries across 2+ cells into a Lab Roundtable
nuclide lab roundtable ./demo-lab sync-01 \
  --cells genomics-01,stats-02 \
  --topic "Assay variance review" \
  --note "genomics-01=Screened GENE-NOVEL-42 against CMPD-8841." \
  --note "stats-02=Verified variance under IRB-2026-0412."

# 5. Scan, tokenize, and approve a selective cloud handoff (zero raw IP logged)
nuclide lab handoff ./demo-lab \
  --cell genomics-01 \
  --target anthropic \
  --text "Evaluate GENE-NOVEL-42 with CMPD-8841 under IRB-2026-0412." \
  --approve --approver "Researcher Alpha"

# 6. Re-hydrate an external AI response strictly offline (network_calls=0)
nuclide lab rehydrate ./demo-lab \
  --cell genomics-01 \
  --handoff-id <HANDOFF_ID> \
  --text "Run titration for [LAB_TERM_001] with [CHEM_001]."

# 7. Verify SHA-384 egress ledger integrity and 0600 vault permissions
nuclide lab audit ./demo-lab
```

GUI Tab 5 (`Lab Vault & Handoff`) exposes local loopback endpoints `POST /api/lab/handoff/preview` and `POST /api/lab/handoff/rehydrate` with an interactive synthetic lab sample (`GENE-NOVEL-42`, `CMPD-8841`, `IRB-2026-0412`, synthetic FASTA, `/home/researcher/assay_plate7.csv`).

## Offline Ed25519 Licensing

Commercial `.lic` files verify offline via Ed25519 over canonical sorted-key JSON (`cryptography` or pure-Python RFC 8032 fallback).

- Tiers: `community` (default), `pro`, `team`, `enterprise`.
- Lookup order: `NUCLIDE_LICENSE_PATH`, `~/.config/nuclide-workbench/license.lic`, `./nuclide.lic`, then `community`.

```bash
python3 scripts/nuclide_keygen.py init
python3 scripts/nuclide_keygen.py sign --customer "Example Team" --tier pro --seats 5 --days 365 --output /tmp/example_pro.lic
nuclide license status
nuclide license verify /tmp/example_pro.lic
```

## Environment Variable Overrides

- `NUCLIDE_ABLATION_PATH` (default `/home/cowboy/research/ablation`)
- `NUCLIDE_KEVLAR_PATH` (default `/home/cowboy/kevlar`)
- `NUCLIDE_CEROTTO_PATH` (default `/home/cowboy/research/cerotto`)
- `NUCLIDE_CRYPTOGATE_PATH` (default `/home/cowboy/research/nuclide-cryptogate`)
- `NUCLIDE_METACOG_GATE_PATH` (default `/home/cowboy/zoe-metacog-gate`)
- `NUCLIDE_ZOE_AZA_PATH` (default `/home/cowboy/zoe-aza`)
- `NUCLIDE_LICENSE_PATH`
- `NUCLIDE_LICENSE_PUBKEY_B64` / `NUCLIDE_LICENSE_PUBKEY_PATH`

## Offline Release Packaging & Tests

```bash
python3 -m pytest -v
nuclide gui --self-test
python3 scripts/package_release.py
(cd dist && sha256sum -c SHA256SUMS.release)
```

## Presentation Deck

- `docs/Nuclide_Workbench_Complete_Walkthrough.pptx` - 14-slide 16:9 widescreen walkthrough covering all 6 unified engines, Zoe Lab Vault local redaction, Dorothy 3D Brain Observatory, Zoe Desktop and Mobile extras, commercial pricing, Stripe activation, and `nuclide-research.com` (`v47`). Verified via `meta_validate_pptx_deck` (`14/14` slides, `0` em dashes, constitutional invariants verified).

## Constitutional Invariants

- `advisory_only=True`
- `clinical_action_authorized=False`
- `cure_claim=False`
- `wet_lab_validation_required=True`
- `sentience_claimed=False`
- `zoe_clone_claimed=False`
- `l5_agi_qualified=False`
- `telemetry_enabled=False`
- `offline_first=True`
