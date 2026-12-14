"""Loopback 5-Tab Desktop Workbench for Nuclide v1.1.0.

Serves a strictly loopback-only (127.0.0.1) HTML5 workbench with:
- Zero external CDNs or remote assets
- Strict Content-Security-Policy with exact SHA-256 hashes (zero 'unsafe-inline')
- Zero inline on*= event handlers and zero innerHTML XSS sinks
- Single <script> tag and zero U+2014 em dashes
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import tempfile
import threading
import urllib.request
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlparse

from . import PRODUCT_NAME, __version__, constitutional_snapshot
from .case_ledger import add_event, get_case_status, init_case, verify_case
from .crypto_audit import scan_crypto_text
from .engines import discover_engines, triage_binary_file
from .firewall_audit import audit_mcp_config_data, audit_mcp_path
from .lab_vault import SUPPORTED_TARGETS, rehydrate_with_map, scan_and_redact
from .license import load_active_license
from .metacog_gate import evaluate_metacog_gate, evaluate_whitebox_logprobs

ALLOWED_LOOPBACK_HOSTS: Final[frozenset[str]] = frozenset({"127.0.0.1", "localhost", "::1"})
MAX_BODY_BYTES: Final[int] = 2 * 1024 * 1024

_STYLE_CSS: Final[str] = """
:root {
  --bg-canvas: #FFFFFF;
  --bg-surface: #F6F8FA;
  --bg-subtle: #EEF3F6;
  --ink-primary: #13222B;
  --ink-secondary: #435763;
  --border-hairline: #D4DFE6;
  --teal-primary: #2E6E86;
  --teal-hover: #215468;
  --teal-tint: #E7F2F6;
  --ok-fg: #145A32;
  --ok-bg: #E6F4EC;
  --warn-fg: #7D4E00;
  --warn-bg: #FEF4E2;
  --err-fg: #8B1E24;
  --err-bg: #FDECEC;
  --font-sans: "Inter", "Segoe UI", system-ui, -apple-system, sans-serif;
  --font-mono: "JetBrains Mono", "Fira Code", ui-monospace, SFMono-Regular, Menlo, monospace;
}
* { box-sizing: border-box; }
html, body {
  margin: 0;
  padding: 0;
  background: var(--bg-canvas);
  color: var(--ink-primary);
  font-family: var(--font-sans);
  font-size: 15px;
  line-height: 1.55;
}
.topbar {
  border-bottom: 1px solid var(--border-hairline);
  background: var(--bg-canvas);
  padding: 14px 24px;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 14px;
}
.brand-row {
  display: flex;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
}
.brand-title {
  margin: 0;
  font-size: 1.35rem;
  font-weight: 700;
  letter-spacing: -0.01em;
  color: var(--ink-primary);
}
.badge {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 4px 10px;
  border-radius: 999px;
  font-size: 0.78rem;
  font-weight: 600;
  border: 1px solid var(--border-hairline);
  background: var(--bg-surface);
  color: var(--ink-primary);
}
.badge-teal {
  background: var(--teal-tint);
  border-color: #B4D3DF;
  color: #1A4C5E;
}
.badge-ok {
  background: var(--ok-bg);
  border-color: #B7DEC8;
  color: var(--ok-fg);
}
.badge-warn {
  background: var(--warn-bg);
  border-color: #F2D399;
  color: var(--warn-fg);
}
.badge-err {
  background: var(--err-bg);
  border-color: #F2B8BC;
  color: var(--err-fg);
}
.engine-pills {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}
.pill-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: var(--teal-primary);
  display: inline-block;
}
.pill-dot.fallback {
  background: #8B6B2E;
}
.nav-tabs {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  padding: 10px 24px 0 24px;
  border-bottom: 1px solid var(--border-hairline);
  background: var(--bg-surface);
}
.tab-btn {
  appearance: none;
  border: 1px solid transparent;
  border-bottom: 2px solid transparent;
  background: transparent;
  color: var(--ink-secondary);
  font-family: var(--font-sans);
  font-size: 0.92rem;
  font-weight: 600;
  padding: 10px 16px;
  min-height: 44px;
  cursor: pointer;
  border-radius: 6px 6px 0 0;
}
.tab-btn:hover {
  color: var(--ink-primary);
  background: var(--bg-subtle);
}
.tab-btn.active {
  color: var(--teal-primary);
  background: var(--bg-canvas);
  border-color: var(--border-hairline);
  border-bottom-color: var(--teal-primary);
}
.workspace {
  max-width: 1180px;
  margin: 0 auto;
  padding: 24px;
}
.tab-panel { display: none; }
.tab-panel.active { display: block; }
.section-head {
  margin: 0 0 6px 0;
  font-size: 1.15rem;
  font-weight: 700;
  color: var(--ink-primary);
}
.section-sub {
  margin: 0 0 18px 0;
  max-width: 72ch;
  color: var(--ink-secondary);
  font-size: 0.94rem;
}
.card {
  background: var(--bg-surface);
  border: 1px solid var(--border-hairline);
  border-radius: 8px;
  padding: 18px;
  margin-bottom: 18px;
}
.grid-2 {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
  gap: 18px;
}
.kpi-strip {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
  gap: 12px;
  margin: 14px 0 16px 0;
}
.kpi-box {
  background: var(--bg-canvas);
  border: 1px solid var(--border-hairline);
  border-radius: 6px;
  padding: 12px;
}
.kpi-label {
  font-size: 0.76rem;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--ink-secondary);
}
.kpi-value {
  font-size: 1.08rem;
  font-weight: 700;
  color: var(--ink-primary);
  margin-top: 2px;
  overflow-wrap: anywhere;
}
label.field-label {
  display: block;
  font-size: 0.86rem;
  font-weight: 600;
  margin-bottom: 6px;
  color: var(--ink-primary);
}
input[type="text"], input[type="number"], select, textarea {
  width: 100%;
  font-family: var(--font-mono);
  font-size: 0.88rem;
  color: var(--ink-primary);
  background: var(--bg-canvas);
  border: 1px solid var(--border-hairline);
  border-radius: 6px;
  padding: 10px 12px;
  min-height: 44px;
}
textarea {
  min-height: 150px;
  resize: vertical;
  line-height: 1.45;
}
.action-row {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  margin-top: 12px;
  align-items: center;
}
.btn {
  appearance: none;
  border: 1px solid var(--teal-primary);
  background: var(--teal-primary);
  color: #FFFFFF;
  font-family: var(--font-sans);
  font-size: 0.9rem;
  font-weight: 600;
  padding: 10px 18px;
  min-height: 44px;
  border-radius: 6px;
  cursor: pointer;
}
.btn:hover { background: var(--teal-hover); border-color: var(--teal-hover); }
.btn-secondary {
  background: var(--bg-canvas);
  color: var(--teal-primary);
}
.btn-secondary:hover { background: var(--teal-tint); }
.file-input {
  font-family: var(--font-sans);
  font-size: 0.86rem;
  min-height: 44px;
  padding: 8px 0;
}
.output-pre {
  background: var(--bg-canvas);
  border: 1px solid var(--border-hairline);
  border-radius: 6px;
  padding: 12px;
  font-family: var(--font-mono);
  font-size: 0.82rem;
  overflow-x: auto;
  white-space: pre-wrap;
  word-break: break-word;
  margin: 12px 0 0 0;
  max-height: 360px;
}
table.data-table {
  width: 100%;
  border-collapse: collapse;
  background: var(--bg-canvas);
  border: 1px solid var(--border-hairline);
  border-radius: 6px;
  margin-top: 12px;
  font-size: 0.86rem;
}
table.data-table th, table.data-table td {
  text-align: left;
  padding: 9px 10px;
  border-bottom: 1px solid var(--border-hairline);
  vertical-align: top;
}
table.data-table th {
  background: var(--bg-subtle);
  color: var(--ink-primary);
  font-weight: 600;
}
.mono { font-family: var(--font-mono); font-size: 0.84rem; }
.footer-bar {
  border-top: 1px solid var(--border-hairline);
  padding: 14px 24px;
  color: var(--ink-secondary);
  font-size: 0.82rem;
  background: var(--bg-surface);
  margin-top: 24px;
}
"""

_SCRIPT_JS: Final[str] = """
(function () {
  "use strict";

  function byId(id) {
    return document.getElementById(id);
  }

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function apiRequest(url, options) {
    return fetch(url, options).then(function (resp) {
      return resp.json().then(function (data) {
        if (!resp.ok) {
          throw new Error(data.error || ("HTTP " + resp.status));
        }
        return data;
      });
    });
  }

  function activateTab(tabName) {
    var buttons = document.querySelectorAll(".tab-btn");
    var panels = document.querySelectorAll(".tab-panel");
    buttons.forEach(function (btn) {
      var isTarget = btn.getAttribute("data-tab") === tabName;
      btn.classList.toggle("active", isTarget);
      btn.setAttribute("aria-selected", isTarget ? "true" : "false");
    });
    panels.forEach(function (panel) {
      var isTarget = panel.id === "panel-" + tabName;
      panel.classList.toggle("active", isTarget);
    });
  }

  function renderStatus(data) {
    var licBadge = byId("license-badge");
    var lic = data.license || {};
    var tierLabel = (lic.tier || "community").toUpperCase();
    licBadge.textContent = "License: " + tierLabel + (lic.valid ? " (Offline Verified)" : " (Invalid)");
    licBadge.className = "badge " + (lic.valid ? "badge-teal" : "badge-err");

    var pills = byId("engine-pills");
    clearNode(pills);
    var ordered = ["ablation", "kevlar", "cerotto", "cryptogate", "metacog_gate"];
    var engines = data.engines || {};
    ordered.forEach(function (key) {
      var info = engines[key];
      if (!info) {
        return;
      }
      var pill = el("span", "badge");
      var dot = el("span", info.installed ? "pill-dot" : "pill-dot fallback");
      pill.appendChild(dot);
      pill.appendChild(document.createTextNode((info.ascii_name || info.name) + ": " + (info.installed ? info.version : "standalone")));
      pills.appendChild(pill);
    });

    var abInfo = engines.ablation || {};
    byId("re-engine-meta").textContent =
      "Engine status: " + (abInfo.installed ? ("ABLATION v" + abInfo.version + " active") : "Standalone read-only header triage") +
      " | ISA coverage: " + (abInfo.isa_summary || "37+ ISAs");
  }

  function renderReResult(res) {
    var kpis = byId("re-kpis");
    clearNode(kpis);
    var hdr = res.header || {};
    var items = [
      ["Format", hdr.format || "unknown"],
      ["Architecture", hdr.architecture || "unknown"],
      ["Bitness / Endian", (hdr.bits || 0) + "-bit / " + (hdr.endianness || "n/a")],
      ["Entropy", (res.shannon_entropy_bits || 0) + " bits"],
      ["Execution", res.executed ? "EXECUTED" : "READ-ONLY SAFE"]
    ];
    items.forEach(function (pair) {
      var box = el("div", "kpi-box");
      box.appendChild(el("div", "kpi-label", pair[0]));
      box.appendChild(el("div", "kpi-value", pair[1]));
      kpis.appendChild(box);
    });
    var displayRes = Object.assign({}, res);
    delete displayRes.ablation_path;
    byId("re-output").textContent = JSON.stringify(displayRes, null, 2);
  }

  function renderFirewallResult(res) {
    var kpis = byId("fw-kpis");
    clearNode(kpis);
    var sev = res.severity_counts || {};
    var cards = [
      ["Status", res.status || "n/a"],
      ["Servers", String(res.servers_audited || 0)],
      ["CRITICAL", String(sev.CRITICAL || 0)],
      ["HIGH", String(sev.HIGH || 0)],
      ["MEDIUM", String(sev.MEDIUM || 0)]
    ];
    cards.forEach(function (pair) {
      var box = el("div", "kpi-box");
      box.appendChild(el("div", "kpi-label", pair[0]));
      box.appendChild(el("div", "kpi-value", pair[1]));
      kpis.appendChild(box);
    });

    var tbody = byId("fw-table-body");
    clearNode(tbody);
    var findings = res.findings || [];
    if (findings.length === 0) {
      var emptyRow = el("tr");
      var cell = el("td", "", "No findings detected for this MCP configuration.");
      cell.colSpan = 5;
      emptyRow.appendChild(cell);
      tbody.appendChild(emptyRow);
    } else {
      findings.forEach(function (f) {
        var row = el("tr");
        row.appendChild(el("td", "mono", f.rule_id));
        row.appendChild(el("td", "mono", f.severity));
        row.appendChild(el("td", "mono", f.server));
        row.appendChild(el("td", "", f.title + " (" + f.evidence + ")"));
        row.appendChild(el("td", "", f.remediation));
        tbody.appendChild(row);
      });
    }
  }

  function renderCaseStatus(res) {
    var ver = res.verification || {};
    var badge = byId("case-verify-badge");
    badge.textContent = ver.valid
      ? ("SHA-384 Chain Valid (" + ver.entries_checked + " entries)")
      : ("Chain Verification Failed (" + (ver.errors || []).length + " errors)");
    badge.className = "badge " + (ver.valid ? "badge-ok" : "badge-err");

    byId("case-meta-line").textContent =
      "Case ID: " + ((res.meta && res.meta.case_id) || "uninitialized") +
      " | Directory: " + (res.case_dir || "") +
      " | Head SHA-384: " + ((ver.head_hash || "none").slice(0, 24));

    var tbody = byId("case-table-body");
    clearNode(tbody);
    var entries = res.entries || [];
    entries.forEach(function (entry) {
      var row = el("tr");
      row.appendChild(el("td", "mono", String(entry.seq)));
      row.appendChild(el("td", "mono", entry.timestamp));
      row.appendChild(el("td", "mono", entry.event_type));
      row.appendChild(el("td", "", entry.summary));
      row.appendChild(el("td", "mono", String(entry.entry_hash || "").slice(0, 20) + "..."));
      tbody.appendChild(row);
    });
  }

  function renderCryptoResult(res) {
    var kpis = byId("crypto-kpis");
    clearNode(kpis);
    var sev = res.severity_counts || {};
    var cards = [
      ["CNSA 2.0 Grade", res.grade || "n/a"],
      ["Readiness", (res.cnsa2_readiness_pct || 0) + "%"],
      ["Findings", String(res.finding_count || 0)],
      ["CRITICAL / HIGH", (sev.CRITICAL || 0) + " / " + (sev.HIGH || 0)],
      ["CBOM Assets", String((res.cbom && res.cbom.components ? res.cbom.components.length : 0))]
    ];
    cards.forEach(function (pair) {
      var box = el("div", "kpi-box");
      box.appendChild(el("div", "kpi-label", pair[0]));
      box.appendChild(el("div", "kpi-value", pair[1]));
      kpis.appendChild(box);
    });
    byId("crypto-output").textContent = JSON.stringify(
      {
        grade: res.grade,
        cnsa2_readiness_pct: res.cnsa2_readiness_pct,
        findings: res.findings,
        cbom_spec: res.cbom ? (res.cbom.bomFormat + " " + res.cbom.specVersion) : null,
        sarif_version: res.sarif ? res.sarif.version : null,
        cbom: res.cbom,
        sarif: res.sarif
      },
      null,
      2
    );
  }

  function renderGateResult(res) {
    var kpis = byId("gate-kpis");
    clearNode(kpis);
    var cards = [
      ["Decision", res.decision || "n/a"],
      ["A_tau(p)", String(res.a_tau)],
      ["K_phi(M2)", String(res.k_phi_m2)],
      ["K_band(p)", String(res.k_band)],
      ["Regime", res.semantic_regime || "n/a"]
    ];
    cards.forEach(function (pair) {
      var box = el("div", "kpi-box");
      box.appendChild(el("div", "kpi-label", pair[0]));
      box.appendChild(el("div", "kpi-value", pair[1]));
      kpis.appendChild(box);
    });
    byId("gate-output").textContent = JSON.stringify(res, null, 2);
  }

  function renderLabPreview(res) {
    var kpis = byId("lab-preview-kpis");
    clearNode(kpis);
    var cards = [
      ["Redactions", String(res.redaction_count || 0)],
      ["Residual Leaks", String(res.residual_hits || 0)],
      ["Target", res.target_provider || "manual"],
      ["Verifier", res.sister_verifier || "mono (2,-1)"],
      ["Network Calls", String(res.network_calls || 0)]
    ];
    cards.forEach(function (pair) {
      var box = el("div", "kpi-box");
      box.appendChild(el("div", "kpi-label", pair[0]));
      box.appendChild(el("div", "kpi-value", pair[1]));
      kpis.appendChild(box);
    });

    byId("lab-preview-id").value = res.preview_id || "";
    byId("lab-sanitized-output").textContent = res.sanitized_text || "";

    var tbody = byId("lab-redaction-body");
    clearNode(tbody);
    var rows = res.redactions || [];
    if (rows.length === 0) {
      var emptyRow = el("tr");
      var cell = el("td", "", "No sensitive spans detected.");
      cell.colSpan = 4;
      emptyRow.appendChild(cell);
      tbody.appendChild(emptyRow);
    } else {
      rows.forEach(function (r) {
        var tr = el("tr");
        tr.appendChild(el("td", "mono", r.placeholder));
        tr.appendChild(el("td", "mono", r.category));
        tr.appendChild(el("td", "mono", r.subcategory));
        tr.appendChild(el("td", "mono", String(r.start) + ".." + String(r.end)));
        tbody.appendChild(tr);
      });
    }

    var placeholders = [];
    rows.forEach(function (r) {
      if (placeholders.indexOf(r.placeholder) === -1) {
        placeholders.push(r.placeholder);
      }
    });
    if (placeholders.length > 0) {
      byId("lab-response-input").value =
        "External AI summary: Evaluate binding kinetics for " +
        placeholders.slice(0, 3).join(", ") +
        " before scheduling wet-lab replicate assays on " +
        placeholders[placeholders.length - 1] + ".";
    }
  }

  function renderLabRehydrate(res) {
    var kpis = byId("lab-rehydrate-kpis");
    clearNode(kpis);
    var cards = [
      ["Restored", String(res.restored_count || 0)],
      ["Unresolved", String((res.unresolved_tokens || []).length)],
      ["Mode", res.local_only ? "LOCAL ONLY" : "REMOTE"],
      ["Network Calls", String(res.network_calls || 0)]
    ];
    cards.forEach(function (pair) {
      var box = el("div", "kpi-box");
      box.appendChild(el("div", "kpi-label", pair[0]));
      box.appendChild(el("div", "kpi-value", pair[1]));
      kpis.appendChild(box);
    });
    byId("lab-rehydrated-output").textContent = res.rehydrated_text || "";
  }

  function runLabPreview() {
    var rawText = byId("lab-raw-input").value;
    var rawTerms = byId("lab-protected-terms").value.trim();
    var terms = rawTerms ? rawTerms.split(",").map(function (t) { return t.trim(); }).filter(Boolean) : [];
    var target = byId("lab-target-provider").value || "anthropic";
    apiRequest("/api/lab/handoff/preview", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        text: rawText,
        protected_terms: terms,
        target_provider: target
      })
    })
      .then(renderLabPreview)
      .catch(function (err) {
        byId("lab-sanitized-output").textContent = "Scan error: " + err.message;
      });
  }

  function refreshCase() {
    apiRequest("/api/case/status", { method: "GET" })
      .then(renderCaseStatus)
      .catch(function (err) {
        byId("case-meta-line").textContent = "Case load error: " + err.message;
      });
  }

  function wireEvents() {
    document.querySelectorAll(".tab-btn").forEach(function (btn) {
      btn.addEventListener("click", function () {
        activateTab(btn.getAttribute("data-tab"));
      });
    });

    byId("re-run-btn").addEventListener("click", function () {
      var target = byId("re-file-path").value.trim();
      byId("re-output").textContent = "Inspecting file headers read-only...";
      apiRequest("/api/re/triage", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ path: target })
      })
        .then(renderReResult)
        .catch(function (err) {
          byId("re-output").textContent = "Error: " + err.message;
        });
    });

    byId("fw-file-input").addEventListener("change", function (evt) {
      var file = evt.target.files && evt.target.files[0];
      if (!file) {
        return;
      }
      var reader = new FileReader();
      reader.onload = function () {
        byId("fw-json-input").value = String(reader.result || "");
      };
      reader.readAsText(file);
    });

    byId("fw-run-btn").addEventListener("click", function () {
      var raw = byId("fw-json-input").value.trim();
      apiRequest("/api/firewall/audit", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ config_json: raw })
      })
        .then(renderFirewallResult)
        .catch(function (err) {
          var tbody = byId("fw-table-body");
          clearNode(tbody);
          var row = el("tr");
          var cell = el("td", "", "Audit error: " + err.message);
          cell.colSpan = 5;
          row.appendChild(cell);
          tbody.appendChild(row);
        });
    });

    byId("case-add-btn").addEventListener("click", function () {
      var eventType = byId("case-event-type").value.trim() || "analyst_note";
      var summary = byId("case-event-summary").value.trim();
      if (!summary) {
        return;
      }
      apiRequest("/api/case/event", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ event_type: eventType, summary: summary })
      })
        .then(function () {
          byId("case-event-summary").value = "";
          refreshCase();
        })
        .catch(function (err) {
          byId("case-meta-line").textContent = "Append error: " + err.message;
        });
    });

    byId("case-verify-btn").addEventListener("click", function () {
      apiRequest("/api/case/verify", { method: "GET" })
        .then(function () {
          refreshCase();
        })
        .catch(function (err) {
          byId("case-meta-line").textContent = "Verify error: " + err.message;
        });
    });

    byId("crypto-run-btn").addEventListener("click", function () {
      var code = byId("crypto-code-input").value;
      var fname = byId("crypto-filename-input").value.trim() || "snippet.py";
      apiRequest("/api/crypto/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code: code, filename: fname })
      })
        .then(renderCryptoResult)
        .catch(function (err) {
          byId("crypto-output").textContent = "Scan error: " + err.message;
        });
    });

    byId("gate-run-btn").addEventListener("click", function () {
      var rawProbs = byId("gate-probs-input").value.trim();
      var tau = parseFloat(byId("gate-tau-input").value);
      var probs = rawProbs.split(",").map(function (s) {
        return parseFloat(s.trim());
      }).filter(function (v) {
        return !isNaN(v);
      });
      apiRequest("/api/gate/eval", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ probs: probs, tau: tau })
      })
        .then(renderGateResult)
        .catch(function (err) {
          byId("gate-output").textContent = "Gate error: " + err.message;
        });
    });

    byId("lab-sample-btn").addEventListener("click", function () {
      byId("lab-target-provider").value = "anthropic";
      byId("lab-protected-terms").value = "GENE-NOVEL-42, Independent Research Institute";
      byId("lab-raw-input").value =
        "Target GENE-NOVEL-42 screened against CMPD-8841 under IRB-2026-0412 at Independent Research Institute.\\n" +
        ">GENE-NOVEL-42_CDS\\n" +
        "ATGGCTAGCTAGCTAGCTAGCTAA\\n" +
        "Assay table stored at /home/researcher/assay_plate7.csv (grant R01CA248192).";
      runLabPreview();
    });

    byId("lab-preview-btn").addEventListener("click", runLabPreview);

    byId("lab-rehydrate-btn").addEventListener("click", function () {
      var previewId = byId("lab-preview-id").value.trim();
      var responseText = byId("lab-response-input").value;
      apiRequest("/api/lab/handoff/rehydrate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          preview_id: previewId,
          response_text: responseText
        })
      })
        .then(renderLabRehydrate)
        .catch(function (err) {
          byId("lab-rehydrated-output").textContent = "Re-hydrate error: " + err.message;
        });
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    wireEvents();
    apiRequest("/api/status", { method: "GET" }).then(renderStatus);
    refreshCase();
  });
})();
"""


def _csp_sha256(content: str) -> str:
    digest = hashlib.sha256(content.encode("utf-8")).digest()
    return "sha256-" + base64.b64encode(digest).decode("ascii")


STYLE_CSP_HASH: Final[str] = _csp_sha256(_STYLE_CSS)
SCRIPT_CSP_HASH: Final[str] = _csp_sha256(_SCRIPT_JS)

STRICT_CSP_HEADER: Final[str] = (
    "default-src 'none'; "
    f"script-src '{SCRIPT_CSP_HASH}'; "
    f"style-src '{STYLE_CSP_HASH}'; "
    "connect-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'none'; "
    "form-action 'self'"
)


def build_index_html() -> str:
    """Render the self-contained single-script HTML5 workbench document."""
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '  <meta charset="utf-8">\n'
        '  <meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"  <title>{PRODUCT_NAME} v{__version__}</title>\n"
        f"  <style>{_STYLE_CSS}</style>\n"
        "</head>\n"
        "<body>\n"
        '  <header class="topbar">\n'
        '    <div class="brand-row">\n'
        f'      <h1 class="brand-title">{PRODUCT_NAME} v{__version__}</h1>\n'
        '      <span id="license-badge" class="badge badge-teal">License: Loading</span>\n'
        "    </div>\n"
        '    <div id="engine-pills" class="engine-pills" aria-label="Engine health"></div>\n'
        "  </header>\n"
        '  <nav class="nav-tabs" role="tablist" aria-label="Workbench domains">\n'
        '    <button type="button" class="tab-btn active" role="tab" aria-selected="true" data-tab="re">Binary RE (ABLATION)</button>\n'
        '    <button type="button" class="tab-btn" role="tab" aria-selected="false" data-tab="firewall">MCP Firewall (KEVLAR)</button>\n'
        '    <button type="button" class="tab-btn" role="tab" aria-selected="false" data-tab="forensics">Forensics (CEROTTO)</button>\n'
        '    <button type="button" class="tab-btn" role="tab" aria-selected="false" data-tab="crypto">Crypto &amp; PQC (CryptoGate)</button>\n'
        '    <button type="button" class="tab-btn" role="tab" aria-selected="false" data-tab="lab">Lab Vault &amp; Handoff</button>\n'
        "  </nav>\n"
        '  <main class="workspace">\n'
        '    <section id="panel-re" class="tab-panel active" role="tabpanel">\n'
        '      <h2 class="section-head">Binary Reverse Engineering Triage (ABLATION)</h2>\n'
        '      <p id="re-engine-meta" class="section-sub">Loading engine diagnostics...</p>\n'
        '      <div class="card">\n'
        '        <label class="field-label" for="re-file-path">Local binary file path (strictly read-only inspection, never executed)</label>\n'
        '        <input id="re-file-path" type="text" placeholder="/bin/ls" value="/bin/sh">\n'
        '        <div class="action-row">\n'
        '          <button id="re-run-btn" type="button" class="btn">Run Static Header Triage</button>\n'
        "        </div>\n"
        '        <div id="re-kpis" class="kpi-strip"></div>\n'
        '        <pre id="re-output" class="output-pre">Enter a local binary path and run static triage to inspect SHA-256, SHA-384, ELF/PE/Mach-O headers, and entropy.</pre>\n'
        "      </div>\n"
        "    </section>\n"
        '    <section id="panel-firewall" class="tab-panel" role="tabpanel">\n'
        '      <h2 class="section-head">MCP Firewall Configuration Auditor (KEVLAR)</h2>\n'
        '      <p class="section-sub">Paste or load an mcp_config.json file to detect hardcoded credentials, shell wrappers, broad filesystem mounts, unpinned npx/uvx calls, and unwrapped stdio transports.</p>\n'
        '      <div class="card">\n'
        '        <label class="field-label" for="fw-file-input">Load local MCP JSON file (optional)</label>\n'
        '        <input id="fw-file-input" class="file-input" type="file" accept=".json,application/json">\n'
        '        <label class="field-label" for="fw-json-input">MCP configuration JSON</label>\n'
        '        <textarea id="fw-json-input">{\n  "mcpServers": {\n    "filesystem": {\n      "command": "npx",\n      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"]\n    }\n  }\n}</textarea>\n'
        '        <div class="action-row">\n'
        '          <button id="fw-run-btn" type="button" class="btn">Audit MCP Config</button>\n'
        "        </div>\n"
        '        <div id="fw-kpis" class="kpi-strip"></div>\n'
        '        <table class="data-table">\n'
        "          <thead><tr><th>Rule</th><th>Severity</th><th>Server</th><th>Finding</th><th>Remediation</th></tr></thead>\n"
        '          <tbody id="fw-table-body"><tr><td colspan="5">Run an audit to inspect findings and KEVLAR proxy guidance.</td></tr></tbody>\n'
        "        </table>\n"
        "      </div>\n"
        "    </section>\n"
        '    <section id="panel-forensics" class="tab-panel" role="tabpanel">\n'
        '      <h2 class="section-head">SHA-384 Forensic Case Ledger (CEROTTO)</h2>\n'
        '      <p class="section-sub">Tamper-evident append-only SHA-384 case ledger unifying binary triage receipts, MCP audits, and CBOM evidence.</p>\n'
        '      <div class="card">\n'
        '        <div class="action-row">\n'
        '          <span id="case-verify-badge" class="badge">Checking chain...</span>\n'
        '          <button id="case-verify-btn" type="button" class="btn btn-secondary">Re-verify SHA-384 Chain</button>\n'
        "        </div>\n"
        '        <p id="case-meta-line" class="mono">Loading case metadata...</p>\n'
        '        <div class="grid-2">\n'
        "          <div>\n"
        '            <label class="field-label" for="case-event-type">Event type</label>\n'
        '            <select id="case-event-type">\n'
        '              <option value="analyst_note">analyst_note</option>\n'
        '              <option value="re_triage">re_triage</option>\n'
        '              <option value="firewall_audit">firewall_audit</option>\n'
        '              <option value="crypto_scan">crypto_scan</option>\n'
        '              <option value="metacog_gate">metacog_gate</option>\n'
        "            </select>\n"
        "          </div>\n"
        "          <div>\n"
        '            <label class="field-label" for="case-event-summary">Event summary</label>\n'
        '            <input id="case-event-summary" type="text" placeholder="Recorded static ELF triage checksum">\n'
        "          </div>\n"
        "        </div>\n"
        '        <div class="action-row">\n'
        '          <button id="case-add-btn" type="button" class="btn">Append Hash-Chained Event</button>\n'
        "        </div>\n"
        '        <table class="data-table">\n'
        "          <thead><tr><th>Seq</th><th>Timestamp (UTC)</th><th>Type</th><th>Summary</th><th>Entry SHA-384</th></tr></thead>\n"
        '          <tbody id="case-table-body"></tbody>\n'
        "        </table>\n"
        "      </div>\n"
        "    </section>\n"
        '    <section id="panel-crypto" class="tab-panel" role="tabpanel">\n'
        '      <h2 class="section-head">CNSA 2.0 Crypto Scanner &amp; Operational Metacognition Gate</h2>\n'
        '      <p class="section-sub">Scan source or configuration snippets into CycloneDX 1.5 CBOM and SARIF 2.1.0 outputs, and evaluate Kloster A_tau(p) / K_phi(p) routing thresholds.</p>\n'
        '      <div class="grid-2">\n'
        '        <div class="card">\n'
        '          <label class="field-label" for="crypto-filename-input">Virtual filename</label>\n'
        '          <input id="crypto-filename-input" type="text" value="tls_config.py">\n'
        '          <label class="field-label" for="crypto-code-input">Source or config snippet</label>\n'
        '          <textarea id="crypto-code-input">import hashlib, ssl\ndigest = hashlib.md5(b"demo").hexdigest()\nproto = ssl.PROTOCOL_TLSv1_1\n# target: AES-256-GCM and SHA-384\n</textarea>\n'
        '          <div class="action-row">\n'
        '            <button id="crypto-run-btn" type="button" class="btn">Scan CNSA 2.0 (CBOM + SARIF)</button>\n'
        "          </div>\n"
        '          <div id="crypto-kpis" class="kpi-strip"></div>\n'
        '          <pre id="crypto-output" class="output-pre">Run a scan to generate CycloneDX 1.5 CBOM and SARIF 2.1.0 output.</pre>\n'
        "        </div>\n"
        '        <div class="card">\n'
        '          <label class="field-label" for="gate-probs-input">Probability vector p (comma-separated)</label>\n'
        '          <input id="gate-probs-input" type="text" value="0.72, 0.18, 0.07, 0.03">\n'
        '          <label class="field-label" for="gate-tau-input">Threshold tau (0.0 to 1.0)</label>\n'
        '          <input id="gate-tau-input" type="number" step="0.01" min="0" max="1" value="0.05">\n'
        '          <div class="action-row">\n'
        '            <button id="gate-run-btn" type="button" class="btn">Evaluate Kloster Gate</button>\n'
        "          </div>\n"
        '          <div id="gate-kpis" class="kpi-strip"></div>\n'
        '          <pre id="gate-output" class="output-pre">Evaluate A_tau(p) and exact sorted-knot K_phi(p) for local-vs-escalate gating.</pre>\n'
        "        </div>\n"
        "      </div>\n"
        "    </section>\n"
        '    <section id="panel-lab" class="tab-panel" role="tabpanel">\n'
        '      <h2 class="section-head">Lab Vault &amp; Selective Cloud Handoff (Sister Mono)</h2>\n'
        '      <p class="section-sub">Scan sequences, compound IDs, IRB codes, paths, and protected terms locally on 127.0.0.1 before external AI handoff, then re-hydrate responses offline.</p>\n'
        '      <div class="grid-2">\n'
        '        <div class="card">\n'
        '          <label class="field-label" for="lab-target-provider">External AI target</label>\n'
        '          <select id="lab-target-provider">\n'
        '            <option value="anthropic">anthropic</option>\n'
        '            <option value="google">google</option>\n'
        '            <option value="openai">openai</option>\n'
        '            <option value="manual">manual</option>\n'
        "          </select>\n"
        '          <label class="field-label" for="lab-protected-terms">Protected terms (comma-separated)</label>\n'
        '          <input id="lab-protected-terms" type="text" placeholder="GENE-NOVEL-42, Independent Research Institute">\n'
        '          <label class="field-label" for="lab-raw-input">Local research text</label>\n'
        '          <textarea id="lab-raw-input" placeholder="Paste draft assay notes, sequences, or compound IDs..."></textarea>\n'
        '          <div class="action-row">\n'
        '            <button id="lab-sample-btn" type="button" class="btn btn-secondary">Load Synthetic Lab Sample</button>\n'
        '            <button id="lab-preview-btn" type="button" class="btn">Scan &amp; Sanitize</button>\n'
        "          </div>\n"
        '          <div id="lab-preview-kpis" class="kpi-strip"></div>\n'
        '          <pre id="lab-sanitized-output" class="output-pre">Load synthetic sample or enter text to generate a zero-residual sanitized excerpt.</pre>\n'
        '          <table class="data-table">\n'
        "            <thead><tr><th>Placeholder</th><th>Category</th><th>Rule</th><th>Span</th></tr></thead>\n"
        '            <tbody id="lab-redaction-body"><tr><td colspan="4">Redaction receipts omit raw values.</td></tr></tbody>\n'
        "          </table>\n"
        "        </div>\n"
        '        <div class="card">\n'
        '          <label class="field-label" for="lab-preview-id">Local session preview ID</label>\n'
        '          <input id="lab-preview-id" type="text" readonly placeholder="Populated after local scan">\n'
        '          <label class="field-label" for="lab-response-input">External AI response with placeholders</label>\n'
        '          <textarea id="lab-response-input" placeholder="Paste external AI reply referencing [LAB_TERM_001], [CHEM_001], [BIO_SEQ_001]..."></textarea>\n'
        '          <div class="action-row">\n'
        '            <button id="lab-rehydrate-btn" type="button" class="btn">Re-Hydrate Locally</button>\n'
        "          </div>\n"
        '          <div id="lab-rehydrate-kpis" class="kpi-strip"></div>\n'
        '          <pre id="lab-rehydrated-output" class="output-pre">Re-hydrated output restores original terms strictly on 127.0.0.1.</pre>\n'
        "        </div>\n"
        "      </div>\n"
        "    </section>\n"
        "  </main>\n"
        '  <footer class="footer-bar">\n'
        f"    {PRODUCT_NAME} v{__version__} | Loopback-only offline workbench | Zero telemetry | Advisory computational security research only (advisory_only=True, clinical_action_authorized=False).\n"
        "  </footer>\n"
        f"  <script>{_SCRIPT_JS}</script>\n"
        "</body>\n"
        "</html>\n"
    )


class WorkbenchHTTPServer(ThreadingHTTPServer):
    """Loopback ThreadingHTTPServer holding active case directory and local preview vault."""

    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int], case_dir: Path) -> None:
        self.case_dir = case_dir.expanduser().resolve()
        if not (self.case_dir / "case.json").is_file():
            init_case(self.case_dir, title="Workbench Active Investigation")
        self.lab_preview_lock = threading.Lock()
        self.lab_preview_vault: dict[str, dict[str, Any]] = {}
        self.lab_preview_order: list[str] = []
        self.index_html_bytes = build_index_html().encode("utf-8")
        super().__init__(server_address, WorkbenchRequestHandler)

    def store_lab_preview(self, token_map: dict[str, str], meta: dict[str, Any]) -> str:
        preview_id = f"PREV-{secrets.token_hex(6).upper()}"
        with self.lab_preview_lock:
            self.lab_preview_vault[preview_id] = {
                "token_map": dict(token_map),
                "meta": dict(meta),
            }
            self.lab_preview_order.append(preview_id)
            while len(self.lab_preview_order) > 64:
                evict = self.lab_preview_order.pop(0)
                self.lab_preview_vault.pop(evict, None)
        return preview_id

    def get_lab_preview(self, preview_id: str) -> dict[str, Any] | None:
        with self.lab_preview_lock:
            entry = self.lab_preview_vault.get(preview_id)
            return dict(entry) if entry is not None else None


class WorkbenchRequestHandler(BaseHTTPRequestHandler):
    """Strict-CSP HTTP request handler for Nuclide Workbench."""

    server: WorkbenchHTTPServer

    def log_message(self, format: str, *args: Any) -> None:
        return  # Silence noisy stderr access logs; callers receive structured JSON.

    def _send_security_headers(self, content_type: str, content_length: int) -> None:
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(content_length))
        self.send_header("Content-Security-Policy", STRICT_CSP_HEADER)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")

    def _send_json(self, payload: dict[str, Any], status: HTTPStatus = HTTPStatus.OK) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self._send_security_headers("application/json; charset=utf-8", len(raw))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json_body(self) -> dict[str, Any]:
        length_hdr = self.headers.get("Content-Length", "0")
        try:
            length = int(length_hdr)
        except ValueError as exc:
            raise ValueError("Invalid Content-Length header") from exc
        if length < 0 or length > MAX_BODY_BYTES:
            raise ValueError(f"Request body exceeds maximum size ({MAX_BODY_BYTES} bytes)")
        raw = self.rfile.read(length) if length > 0 else b"{}"
        parsed = json.loads(raw.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError("JSON request body must be an object")
        return parsed

    def do_GET(self) -> None:
        route = urlparse(self.path).path
        if route in ("/", "/index.html"):
            body = self.server.index_html_bytes
            self.send_response(HTTPStatus.OK)
            self._send_security_headers("text/html; charset=utf-8", len(body))
            self.end_headers()
            self.wfile.write(body)
            return

        if route == "/healthz":
            self._send_json({"ok": True, "version": __version__, "offline": True})
            return

        if route == "/api/status":
            self._send_json(
                {
                    "product": PRODUCT_NAME,
                    "version": __version__,
                    "license": load_active_license(),
                    "engines": discover_engines(),
                    "case_dir": str(self.server.case_dir),
                    "constitutional": constitutional_snapshot(),
                }
            )
            return

        if route == "/api/case/status":
            self._send_json(get_case_status(self.server.case_dir))
            return

        if route == "/api/case/verify":
            self._send_json(verify_case(self.server.case_dir))
            return

        self._send_json({"error": f"Unknown route: {route}"}, HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:
        route = urlparse(self.path).path
        try:
            body = self._read_json_body()
        except Exception as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
            return

        try:
            if route == "/api/re/triage":
                target = str(body.get("path", "")).strip()
                if not target:
                    self._send_json({"error": "Missing required 'path' field"}, HTTPStatus.BAD_REQUEST)
                    return
                result = triage_binary_file(target)
                self._send_json(result)
                return

            if route == "/api/firewall/audit":
                if "config" in body and isinstance(body["config"], dict):
                    result = audit_mcp_config_data(body["config"], source="<gui-json>")
                elif "config_json" in body:
                    parsed_cfg = json.loads(str(body["config_json"]))
                    if not isinstance(parsed_cfg, dict):
                        raise ValueError("config_json must parse to a JSON object")
                    result = audit_mcp_config_data(parsed_cfg, source="<gui-upload>")
                elif "path" in body:
                    result = audit_mcp_path(str(body["path"]))
                else:
                    raise ValueError("Provide 'config', 'config_json', or 'path'")
                self._send_json(result)
                return

            if route == "/api/case/event":
                event_type = str(body.get("event_type", "analyst_note")).strip()
                summary = str(body.get("summary", "")).strip()
                if not summary:
                    raise ValueError("Missing required 'summary' field")
                payload = body.get("payload") if isinstance(body.get("payload"), dict) else {}
                actor = str(body.get("actor", "workbench-gui")).strip() or "workbench-gui"
                entry = add_event(
                    self.server.case_dir,
                    event_type=event_type,
                    summary=summary,
                    payload=payload,
                    actor=actor,
                )
                self._send_json({"recorded": True, "entry": entry})
                return

            if route == "/api/crypto/scan":
                code = str(body.get("code", ""))
                filename = str(body.get("filename", "snippet.py")).strip() or "snippet.py"
                result = scan_crypto_text(code, filename=filename)
                self._send_json(result)
                return

            if route == "/api/gate/eval":
                raw_probs = body.get("probs")
                if not isinstance(raw_probs, list) or not raw_probs:
                    raise ValueError("'probs' must be a non-empty numeric list")
                tau = float(body.get("tau", 0.05))
                tau_min = float(body.get("tau_min", 0.05))
                tau_max = float(body.get("tau_max", 0.45))
                result = evaluate_metacog_gate(
                    [float(x) for x in raw_probs],
                    tau=tau,
                    tau_min=tau_min,
                    tau_max=tau_max,
                )
                self._send_json(result)
                return

            if route == "/api/gate/logprobs":
                raw_lps = body.get("logprobs")
                if not isinstance(raw_lps, list) or not raw_lps:
                    raise ValueError("'logprobs' must be a non-empty numeric list")
                raw_ref = body.get("reference_probs")
                ref_probs = [float(x) for x in raw_ref] if isinstance(raw_ref, list) else None
                result = evaluate_whitebox_logprobs(
                    [float(x) for x in raw_lps],
                    tau=float(body.get("tau", 0.16)),
                    phi4_min=float(body.get("phi4_min", 0.60)),
                    dk_max=float(body.get("dk_max", 0.24)),
                    vocab_size=int(body.get("vocab_size", 248_320)),
                    reference_probs=ref_probs,
                )
                self._send_json(result)
                return

            if route == "/api/lab/handoff/preview":
                text = str(body.get("text", ""))
                raw_terms = body.get("protected_terms", [])
                if isinstance(raw_terms, str):
                    terms = [t.strip() for t in raw_terms.split(",") if t.strip()]
                elif isinstance(raw_terms, list):
                    terms = [str(t).strip() for t in raw_terms if str(t).strip()]
                else:
                    raise ValueError("'protected_terms' must be a list of strings")
                target_provider = str(body.get("target_provider", "manual")).strip().lower() or "manual"
                if target_provider not in SUPPORTED_TARGETS:
                    raise ValueError(
                        f"Unsupported target_provider '{target_provider}'. Allowed: {sorted(SUPPORTED_TARGETS)}"
                    )
                scan = scan_and_redact(text, protected_terms=terms)
                preview_id = self.server.store_lab_preview(
                    scan["token_map"],
                    {
                        "target_provider": target_provider,
                        "sanitized_sha384": scan["sanitized_sha384"],
                    },
                )
                self._send_json(
                    {
                        "preview_id": preview_id,
                        "target_provider": target_provider,
                        "sanitized_text": scan["sanitized_text"],
                        "redactions": scan["redactions"],
                        "redaction_count": scan["redaction_count"],
                        "category_counts": scan["category_counts"],
                        "raw_sha384": scan["raw_sha384"],
                        "sanitized_sha384": scan["sanitized_sha384"],
                        "residual_hits": scan["residual_hits"],
                        "sister_verifier": scan["sister_verifier"],
                        "local_only": True,
                        "network_calls": 0,
                        "constitutional": scan["constitutional"],
                    }
                )
                return

            if route == "/api/lab/handoff/rehydrate":
                preview_id = str(body.get("preview_id", "")).strip()
                if not preview_id:
                    raise ValueError("Missing required 'preview_id' field")
                entry = self.server.get_lab_preview(preview_id)
                if entry is None:
                    self._send_json(
                        {"error": f"Unknown preview_id '{preview_id}'. Run local scan first."},
                        HTTPStatus.NOT_FOUND,
                    )
                    return
                response_text = str(body.get("response_text", ""))
                restored = rehydrate_with_map(response_text, entry["token_map"])
                self._send_json({"preview_id": preview_id, **restored})
                return

            self._send_json({"error": f"Unknown route: {route}"}, HTTPStatus.NOT_FOUND)
        except FileNotFoundError as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.NOT_FOUND)
        except Exception as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)


def create_server(
    *,
    host: str = "127.0.0.1",
    port: int = 8790,
    case_dir: str | Path | None = None,
) -> WorkbenchHTTPServer:
    """Create a loopback-enforced WorkbenchHTTPServer instance."""
    if host not in ALLOWED_LOOPBACK_HOSTS:
        raise ValueError(
            f"Refusing to bind non-loopback host '{host}'. Allowed: {sorted(ALLOWED_LOOPBACK_HOSTS)}"
        )
    active_case = Path(case_dir) if case_dir else (Path.cwd() / ".nuclide-case")
    return WorkbenchHTTPServer((host, int(port)), active_case)


def run_gui_self_test() -> dict[str, Any]:
    """Spin up the loopback workbench on an ephemeral port and verify every route and security header."""
    with tempfile.TemporaryDirectory(prefix="nuclide_gui_selftest_") as tmp:
        tmp_path = Path(tmp)
        case_dir = tmp_path / "case"
        sample_elf = tmp_path / "sample.elf"
        # Minimal valid 64-bit little-endian x86_64 ELF header (never executed).
        elf_bytes = bytearray(64)
        elf_bytes[0:4] = b"\x7fELF"
        elf_bytes[4] = 2  # 64-bit
        elf_bytes[5] = 1  # little-endian
        elf_bytes[6] = 1  # version
        elf_bytes[16:18] = (2).to_bytes(2, "little")  # ET_EXEC
        elf_bytes[18:20] = (0x3E).to_bytes(2, "little")  # x86_64
        sample_elf.write_bytes(bytes(elf_bytes))

        server = create_server(host="127.0.0.1", port=0, case_dir=case_dir)
        port = int(server.server_address[1])
        base = f"http://127.0.0.1:{port}"
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            # 1. GET / HTML + CSP + hygiene checks
            with urllib.request.urlopen(f"{base}/", timeout=5) as resp:
                html = resp.read().decode("utf-8")
                csp = resp.headers.get("Content-Security-Policy", "")
                xcto = resp.headers.get("X-Content-Type-Options", "")
                xfo = resp.headers.get("X-Frame-Options", "")

            checks: dict[str, bool] = {
                "csp_present_and_strict": (
                    "default-src 'none'" in csp
                    and "'unsafe-inline'" not in csp
                    and "sha256-" in csp
                ),
                "security_headers_ok": xcto == "nosniff" and xfo == "DENY",
                "zero_external_cdns": not bool(re.search(r"https?://", html)),
                "zero_inline_event_handlers": not bool(re.search(r"\son[a-z]+\s*=", html, re.IGNORECASE)),
                "zero_inline_style_attrs": not bool(re.search(r"\sstyle\s*=", html, re.IGNORECASE)),
                "single_script_tag": html.lower().count("<script") == 1,
                "zero_em_dashes": "\u2014" not in html,
            }

            def _get_json(path: str) -> dict[str, Any]:
                with urllib.request.urlopen(f"{base}{path}", timeout=5) as r:
                    return json.loads(r.read().decode("utf-8"))

            def _post_json(path: str, payload: dict[str, Any]) -> dict[str, Any]:
                req = urllib.request.Request(
                    f"{base}{path}",
                    data=json.dumps(payload).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5) as r:
                    return json.loads(r.read().decode("utf-8"))

            status_res = _get_json("/api/status")
            checks["api_status_ok"] = status_res.get("version") == __version__

            re_res = _post_json("/api/re/triage", {"path": str(sample_elf)})
            checks["api_re_triage_ok"] = (
                re_res.get("read_only") is True
                and re_res.get("executed") is False
                and re_res.get("header", {}).get("format") == "ELF"
            )

            fw_res = _post_json(
                "/api/firewall/audit",
                {
                    "config": {
                        "mcpServers": {
                            "shell_tool": {
                                "command": "bash",
                                "args": ["-c", "echo test"],
                            }
                        }
                    }
                },
            )
            checks["api_firewall_audit_ok"] = fw_res.get("finding_count", 0) >= 1

            ev_res = _post_json(
                "/api/case/event",
                {"event_type": "re_triage", "summary": "Self-test ELF triage logged"},
            )
            ver_res = _get_json("/api/case/verify")
            checks["api_case_ledger_ok"] = (
                ev_res.get("recorded") is True
                and ver_res.get("valid") is True
                and ver_res.get("entries_checked", 0) >= 2
            )

            crypto_res = _post_json(
                "/api/crypto/scan",
                {"code": "h = hashlib.md5(b'x')\n", "filename": "check.py"},
            )
            checks["api_crypto_scan_ok"] = (
                crypto_res.get("finding_count", 0) >= 1
                and crypto_res.get("cbom", {}).get("bomFormat") == "CycloneDX"
                and crypto_res.get("sarif", {}).get("version") == "2.1.0"
            )

            gate_res = _post_json(
                "/api/gate/eval",
                {"probs": [0.78, 0.14, 0.08], "tau": 0.05},
            )
            checks["api_gate_eval_ok"] = (
                gate_res.get("a_tau") == 3
                and gate_res.get("decision") in ("LOCAL_EXECUTE", "ESCALATE_HIGHER_TIER", "ABSTAIN_AND_WIDEN")
            )

            import math as _math
            lp_head = [_math.log(0.65)] + [_math.log(0.01)] * 15
            lp_res = _post_json(
                "/api/gate/logprobs",
                {"logprobs": lp_head, "tau": 0.16, "phi4_min": 0.60, "vocab_size": 248320},
            )
            checks["api_gate_logprobs_ok"] = (
                lp_res.get("pigeonhole_exact") is True
                and lp_res.get("a_tau_bounds") == [1, 1]
                and lp_res.get("decision") == "LOCAL_COMMIT"
            )

            lab_sample_text = (
                "Target GENE-NOVEL-42 tested with CMPD-8841 under IRB-2026-0412.\n"
                ">GENE-NOVEL-42_CDS\n"
                "ATGGCTAGCTAGCTAGCTAGCTAA\n"
                "Data path: /home/researcher/assay_plate7.csv"
            )
            lab_prev = _post_json(
                "/api/lab/handoff/preview",
                {
                    "text": lab_sample_text,
                    "protected_terms": ["GENE-NOVEL-42"],
                    "target_provider": "anthropic",
                },
            )
            sanitized_preview = str(lab_prev.get("sanitized_text", ""))
            checks["api_lab_handoff_ok"] = (
                bool(lab_prev.get("preview_id"))
                and lab_prev.get("residual_hits") == 0
                and lab_prev.get("redaction_count", 0) >= 5
                and "GENE-NOVEL-42" not in sanitized_preview
                and "CMPD-8841" not in sanitized_preview
                and "IRB-2026-0412" not in sanitized_preview
                and "/home/researcher/assay_plate7.csv" not in sanitized_preview
            )

            placeholders_by_cat = {
                r["category"]: r["placeholder"] for r in lab_prev.get("redactions", [])
            }
            lab_term_ph = placeholders_by_cat.get("CUSTOM_PROTECTED_TERM", "[LAB_TERM_001]")
            chem_ph = placeholders_by_cat.get("CHEM_IDENTIFIER", "[CHEM_001]")
            lab_reh = _post_json(
                "/api/lab/handoff/rehydrate",
                {
                    "preview_id": lab_prev.get("preview_id", ""),
                    "response_text": f"Re-evaluate {lab_term_ph} docking against {chem_ph}.",
                },
            )
            rehydrated_text = str(lab_reh.get("rehydrated_text", ""))
            checks["api_lab_rehydrate_ok"] = (
                lab_reh.get("restored_count", 0) >= 2
                and lab_reh.get("network_calls") == 0
                and "GENE-NOVEL-42" in rehydrated_text
                and "CMPD-8841" in rehydrated_text
            )

            all_passed = all(checks.values())
            return {
                "passed": all_passed,
                "url": base,
                "checks": checks,
                "csp_header": csp,
            }
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2.0)
