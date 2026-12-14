"""Operational Metacognition Kloster Gate (A_tau(p), K_phi(p), local-vs-escalate).

Implements exact strict superlevel-set volume A_tau(p) and exact sorted-knot
Lebesgue layer-cake quadrature K_phi(p) = int_0^1 phi'(tau) A_tau(p) d(tau)
using Python 3 stdlib only, and cross-verifies against local zoe-metacog-gate
when installed.
"""

from __future__ import annotations

import json
import math
import sys
from typing import Any, Callable, Sequence
from urllib import request as urlrequest
from urllib.parse import urlparse

from . import constitutional_snapshot
from .engines import resolve_engine_path

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def normalize_distribution(probs: Sequence[float]) -> list[float]:
    """Validate and normalize a non-empty non-negative probability vector."""
    if not probs:
        raise ValueError("Probability vector must not be empty")
    values = [float(x) for x in probs]
    if any(math.isnan(x) or math.isinf(x) or x < 0.0 for x in values):
        raise ValueError("Probabilities must be finite and non-negative")
    total = sum(values)
    if total <= 0.0:
        raise ValueError("Probability sum must be strictly positive")
    return [x / total for x in values]


def accessible_volume(probs: Sequence[float], tau: float) -> int:
    """Strict superlevel-set volume A_tau(p) = |{x in X : p(x) > tau}|."""
    if tau < 0.0 or tau > 1.0:
        raise ValueError(f"tau must lie in [0, 1], got {tau}")
    return sum(1 for x in probs if x > tau)


def markov_cap(tau: float) -> int | None:
    """Markov upper bound floor(1 / tau) for A_tau(p) when tau > 0."""
    if tau <= 0.0:
        return None
    return int(math.floor(1.0 / tau))


def sorted_knot_layer_cake(
    probs: Sequence[float],
    phi: Callable[[float], float],
) -> float:
    """Exact sorted-knot Lebesgue layer-cake quadrature for K_phi(p).

    Computes int_0^1 phi'(tau) A_tau(p) d(tau) exactly across the sorted unique
    probability knots 0 = u_0 < u_1 < ... < u_m <= 1, where A_tau(p) is constant
    on every open interval (u_{j-1}, u_j).
    """
    positives = sorted(p for p in probs if p > 0.0)
    if not positives:
        return 0.0
    knots = sorted(set(positives))
    total = 0.0
    prev_u = 0.0
    idx = 0
    n = len(positives)
    for u in knots:
        while idx < n and positives[idx] < u:
            idx += 1
        a_interval = n - idx  # count of x with p(x) >= u, equals A_tau(p) on (prev_u, u)
        total += a_interval * (phi(u) - phi(prev_u))
        prev_u = u
    return float(total)


def ruler_uniform(t: float) -> float:
    return t


def ruler_quadratic(t: float) -> float:
    return t * t


def ruler_quartic(t: float) -> float:
    t2 = t * t
    return t2 * t2


def make_bandpass_ruler(tau_min: float, tau_max: float) -> Callable[[float], float]:
    """Normalized bandpass primitive phi_band(t) integrating strictly over [tau_min, tau_max]."""
    if not (0.0 <= tau_min < tau_max <= 1.0):
        raise ValueError(f"Require 0 <= tau_min < tau_max <= 1, got [{tau_min}, {tau_max}]")
    width = tau_max - tau_min

    def _phi(t: float) -> float:
        if t <= tau_min:
            return 0.0
        if t >= tau_max:
            return 1.0
        return (t - tau_min) / width

    return _phi


def shannon_entropy_bits(probs: Sequence[float]) -> float:
    """Shannon entropy H(p) in bits."""
    return -sum(p * math.log2(p) for p in probs if p > 0.0)


def _cross_verify_zoe_gate(
    norm_probs: list[float],
    tau: float,
) -> dict[str, Any]:
    gate_dir = resolve_engine_path("metacog_gate")
    if gate_dir is None:
        return {
            "bridge_engine": "standalone-kloster",
            "zoe_gate_available": False,
            "bridge_verified": False,
        }
    added = False
    if str(gate_dir) not in sys.path:
        sys.path.insert(0, str(gate_dir))
        added = True
    try:
        from zoe_gate import kloster_calculus as kc  # type: ignore[import-not-found]

        bridge_a = int(kc.accessible_volume(norm_probs, tau))
        bridge_k2 = float(kc.sorted_knot_quadrature(norm_probs, lambda t: t * t))
        return {
            "bridge_engine": "zoe-metacog-gate",
            "zoe_gate_available": True,
            "bridge_verified": True,
            "bridge_a_tau": bridge_a,
            "bridge_k_m2": round(bridge_k2, 10),
        }
    except Exception:
        return {
            "bridge_engine": "standalone-kloster",
            "zoe_gate_available": True,
            "bridge_verified": False,
        }
    finally:
        if added and str(gate_dir) in sys.path:
            sys.path.remove(str(gate_dir))


def pigeonhole_top_k_exact(k: int, tau: float) -> bool:
    """True when Pigeonhole guarantees zero hidden tail token can exceed tau (tau >= 1/K).

    For sorted top-K probabilities on the simplex, 1 >= sum_{i=1}^K p_i >= K * p_K, so
    every hidden tail token satisfies p_j <= p_K <= 1/K <= tau. At K=16, tau=0.16:
    p_17 <= p_16 <= 1/16 = 0.0625 < 0.16 unconditionally.
    """
    if isinstance(k, bool) or not isinstance(k, int) or k < 1:
        return False
    if tau <= 0.0 or tau >= 1.0:
        return False
    return float(tau) >= (1.0 / float(k)) - 1e-15


def top_k_accessible_volume_bounds(
    top_k_probs: Sequence[float],
    tau: float = 0.16,
) -> dict[str, Any]:
    """Exact strict superlevel-set bounds [a_min, a_max] for A_tau(p) from truncated top-K logprobs."""
    if not (0.0 < tau < 1.0):
        raise ValueError(f"tau must lie strictly in (0, 1), got {tau}")
    vals = sorted((max(0.0, float(x)) for x in top_k_probs), reverse=True)
    k = len(vals)
    if k == 0:
        cap = markov_cap(tau) or 0
        return {
            "a_min": 0,
            "a_max": cap,
            "p_tail": 1.0,
            "p_k": 0.0,
            "k": 0,
            "tau": float(tau),
            "pigeonhole_exact": False,
            "exact": False,
        }
    head_sum = math.fsum(vals)
    if head_sum > 1.0 + 1e-12:
        vals = [x / head_sum for x in vals]
        head_sum = 1.0
    p_tail = max(0.0, 1.0 - head_sum)
    p_k = vals[-1]
    a_min = accessible_volume(vals, tau)
    pg_exact = pigeonhole_top_k_exact(k, tau)
    if pg_exact or min(p_k, p_tail) <= tau:
        a_max = a_min
    else:
        extra = int(math.ceil(p_tail / max(tau, 1e-12))) - 1
        while extra > 0 and extra * tau >= p_tail:
            extra -= 1
        a_max = a_min + max(0, extra)
    return {
        "a_min": a_min,
        "a_max": a_max,
        "p_tail": round(p_tail, 10),
        "p_k": round(p_k, 10),
        "k": k,
        "tau": float(tau),
        "pigeonhole_exact": pg_exact,
        "exact": a_min == a_max,
    }


def topk_tail_safe_phi4_bounds(
    top_k_probs: Sequence[float],
    *,
    vocab_size: int = 248_320,
    order_k: int = 4,
) -> dict[str, float]:
    """Exact Schur-convex closed-form [phi4_lower, phi4_upper] bounds on ||p||_q from top-K probabilities."""
    if isinstance(order_k, bool) or not isinstance(order_k, int) or order_k < 2:
        raise ValueError("order_k must be an integer >= 2")
    vals = sorted((max(0.0, float(x)) for x in top_k_probs), reverse=True)
    if not vals:
        raise ValueError("top_k_probs must be non-empty")
    head_sum = math.fsum(vals)
    if head_sum > 1.0 + 1e-12:
        vals = [x / head_sum for x in vals]
        head_sum = 1.0
    p_tail = max(0.0, 1.0 - head_sum)
    p_k = vals[-1]
    sk = math.fsum(x ** order_k for x in vals)
    rem_n = max(1, int(vocab_size) - len(vals))
    min_tail = (p_tail ** order_k) / float(rem_n ** (order_k - 1)) if p_tail > 0.0 else 0.0
    cap = min(p_k, p_tail)
    if cap <= 1e-15 or p_tail <= 1e-15:
        max_tail = 0.0
    else:
        slots = int(math.floor(p_tail / cap))
        rem = max(0.0, p_tail - slots * cap)
        max_tail = slots * (cap ** order_k) + (rem ** order_k)
    inv_k = 1.0 / float(order_k)
    lo = (sk + min_tail) ** inv_k
    hi = (sk + max_tail) ** inv_k
    return {
        "phi4_lower": round(lo, 8),
        "phi4_upper": round(hi, 8),
        "bound_width": round(max(0.0, hi - lo), 8),
        "p_tail": round(p_tail, 10),
        "p_k": round(p_k, 10),
        "vocab_size": float(vocab_size),
    }


def normalized_brier_divergence_bounds(
    top_k_probs: Sequence[float],
    reference_probs: Sequence[float],
    *,
    vocab_size: int = 248_320,
) -> dict[str, Any]:
    """1-Lipschitz (in l_1) normalized Brier divergence D_K(p, r) = 0.5 * ||p - r||_2^2 with tail bounds.

    When reference r is supported inside the observed top-K indices (r_j = 0 for all j > K),
    the hidden tail term reduces to 0.5 * sum_{j>K} p_j^2, bounded exactly by Schur-convexity.
    """
    p_head = [max(0.0, float(x)) for x in top_k_probs]
    r_head = [max(0.0, float(x)) for x in reference_probs]
    if not p_head or len(p_head) != len(r_head):
        raise ValueError("top_k_probs and reference_probs must be non-empty and equal length")
    p_sum = math.fsum(p_head)
    if p_sum > 1.0 + 1e-12:
        p_head = [x / p_sum for x in p_head]
        p_sum = 1.0
    p_tail = max(0.0, 1.0 - p_sum)
    ref_tail = max(0.0, 1.0 - math.fsum(r_head))
    ref_supported_on_topk = ref_tail <= 1e-9

    head_sq = math.fsum((p - r) ** 2 for p, r in zip(p_head, r_head))
    p_k = min(p_head)
    rem_n = max(1, int(vocab_size) - len(p_head))
    min_tail_sq = (p_tail ** 2) / float(rem_n) if p_tail > 0.0 else 0.0
    cap = min(p_k, p_tail)
    if cap <= 1e-15 or p_tail <= 1e-15:
        max_tail_sq = 0.0
    else:
        slots = int(math.floor(p_tail / cap))
        rem = max(0.0, p_tail - slots * cap)
        max_tail_sq = slots * (cap ** 2) + (rem ** 2)

    if ref_supported_on_topk:
        dk_lo = 0.5 * (head_sq + min_tail_sq)
        dk_hi = 0.5 * (head_sq + max_tail_sq)
    else:
        dk_lo = 0.5 * head_sq
        dk_hi = 0.5 * (head_sq + max_tail_sq + (ref_tail ** 2))
    return {
        "dk_lower": round(dk_lo, 8),
        "dk_upper": round(dk_hi, 8),
        "bound_width": round(max(0.0, dk_hi - dk_lo), 8),
        "p_tail": round(p_tail, 10),
        "ref_tail": round(ref_tail, 10),
        "ref_supported_on_topk": ref_supported_on_topk,
        "lipschitz_l1_constant": 1.0,
    }


def evaluate_whitebox_logprobs(
    top_logprobs: Sequence[float],
    *,
    tau: float = 0.16,
    phi4_min: float = 0.60,
    dk_max: float = 0.24,
    vocab_size: int = 248_320,
    reference_probs: Sequence[float] | None = None,
) -> dict[str, Any]:
    """Closed-loop zero-cost control signal from sorted top-K LLM logprobs.

    Reconstructs p_i = exp(l_i), p_tail = max(0, 1 - sum_{i=1}^K p_i), evaluates:
      - A_tau(p) = |{i : p_i > tau}| with Pigeonhole exactness when tau >= 1/K
      - Phi_4(p) = ||p||_4 = (K_{t^4}(p))^(1/4) with Schur-convex [phi4_lower, phi4_upper]
      - Normalized 1-Lipschitz Brier divergence D_K = 0.5 * ||p - r||_2^2 (when reference given)
    Deterministic gate:
      - A_tau == 0 -> ABSTAIN_AND_WIDEN
      - A_tau == 1 (exact), phi4_lower >= phi4_min, and dk_upper <= dk_max -> LOCAL_COMMIT ($0)
      - otherwise -> ESCALATE_MIN_CUT (Edmonds-Karp residual slice escalation)
    """
    if not top_logprobs:
        raise ValueError("top_logprobs must not be empty")
    raw_lps = [float(lp) for lp in top_logprobs]
    if any(math.isnan(lp) or math.isinf(lp) or lp > 1e-6 for lp in raw_lps):
        raise ValueError("logprobs must be finite numbers <= 0")
    head = sorted((math.exp(max(-60.0, min(0.0, lp))) for lp in raw_lps), reverse=True)
    head_sum = math.fsum(head)
    if head_sum > 1.0 + 1e-12:
        head = [p / head_sum for p in head]
        head_sum = 1.0
    p_tail = max(0.0, 1.0 - head_sum)

    ab = top_k_accessible_volume_bounds(head, tau)
    pb = topk_tail_safe_phi4_bounds(head, vocab_size=vocab_size, order_k=4)
    k_m4_head = sorted_knot_layer_cake(head, ruler_quartic)
    dk_info = (
        normalized_brier_divergence_bounds(head, reference_probs, vocab_size=vocab_size)
        if reference_probs is not None
        else None
    )
    dk_upper = float(dk_info["dk_upper"]) if dk_info is not None else 0.0

    a_min = int(ab["a_min"])
    a_max = int(ab["a_max"])
    phi4_lo = float(pb["phi4_lower"])
    phi4_hi = float(pb["phi4_upper"])

    if a_max == 0:
        decision = "ABSTAIN_AND_WIDEN"
        regime = "diffuse_below_tau"
        rationale = (
            f"Zero tokens exceed tau={tau:.2f} (A_tau=0, Phi_4 in [{phi4_lo:.4f}, {phi4_hi:.4f}]); "
            "abstain and widen exploration."
        )
    elif a_min == 1 and a_max == 1 and phi4_lo >= float(phi4_min) and dk_upper <= float(dk_max):
        decision = "LOCAL_COMMIT"
        regime = "sharp_unique"
        rationale = (
            f"Exact A_tau=1 (pigeonhole_exact={ab['pigeonhole_exact']}), "
            f"Phi_4_lower={phi4_lo:.4f} >= {phi4_min:.2f}, D_K_upper={dk_upper:.4f} <= {dk_max:.2f}; "
            "commit locally at $0 paid API cost."
        )
    else:
        decision = "ESCALATE_MIN_CUT"
        regime = "ambiguous_crux"
        rationale = (
            f"Gate triggered escalation (A_tau in [{a_min}, {a_max}], "
            f"Phi_4 in [{phi4_lo:.4f}, {phi4_hi:.4f}], D_K_upper={dk_upper:.4f}); "
            "partition residual CFG via Edmonds-Karp min-cut."
        )

    return {
        "contract": "nuclide-whitebox-logprob-gate/v1",
        "top_k": len(head),
        "vocab_size": int(vocab_size),
        "tau": float(tau),
        "phi4_min_threshold": float(phi4_min),
        "dk_max_threshold": float(dk_max),
        "head_probs": [round(p, 6) for p in head],
        "p_tail": round(p_tail, 8),
        "a_tau_bounds": [a_min, a_max],
        "pigeonhole_exact": bool(ab["pigeonhole_exact"]),
        "a_tau_exact": bool(ab["exact"]),
        "k_phi_m4_head": round(k_m4_head, 8),
        "phi4_lower": phi4_lo,
        "phi4_upper": phi4_hi,
        "phi4_bound_width": float(pb["bound_width"]),
        "normalized_brier_dk": dk_info,
        "semantic_regime": regime,
        "decision": decision,
        "rationale": rationale,
        "constitutional": constitutional_snapshot(),
    }


def _assert_loopback(url: str) -> str:
    parsed = urlparse(url.strip())
    host = (parsed.hostname or "").lower()
    if parsed.scheme not in ("http", "https") or host not in LOOPBACK_HOSTS:
        raise ValueError(f"probe_local_llm_whitebox only permits loopback URLs (got {url!r})")
    return url.strip().rstrip("/")


def probe_local_llm_whitebox(
    prompt: str,
    *,
    base_url: str = "http://127.0.0.1:8088",
    model: str | None = None,
    top_k: int = 16,
    tau: float = 0.16,
    phi4_min: float = 0.60,
    dk_max: float = 0.24,
    max_tokens: int = 16,
    timeout_sec: float = 60.0,
) -> dict[str, Any]:
    """Query a local loopback OpenAI-compatible LLM server with top_logprobs=K and evaluate the gate ($0)."""
    clean_base = _assert_loopback(base_url)
    v1 = clean_base if clean_base.endswith("/v1") else f"{clean_base}/v1"

    vocab_size = 248_320
    resolved_model = model
    try:
        with urlrequest.urlopen(f"{v1}/models", timeout=min(5.0, timeout_sec)) as r:
            mdata = json.loads(r.read().decode("utf-8"))
        entries = mdata.get("data") or mdata.get("models") or []
        if entries and isinstance(entries[0], dict):
            if not resolved_model:
                resolved_model = str(entries[0].get("id") or entries[0].get("name") or "local")
            meta = entries[0].get("meta") or {}
            if isinstance(meta, dict) and int(meta.get("n_vocab", 0) or 0) > 0:
                vocab_size = int(meta["n_vocab"])
    except Exception:
        resolved_model = resolved_model or "Qwen/Qwen4-35B-A3B"

    payload = {
        "model": resolved_model or "Qwen/Qwen4-35B-A3B",
        "messages": [{"role": "user", "content": prompt}],
        "temperature": 0.0,
        "max_tokens": int(max_tokens),
        "logprobs": True,
        "top_logprobs": int(top_k),
        "chat_template_kwargs": {"enable_thinking": False},
    }
    req = urlrequest.Request(
        f"{v1}/chat/completions",
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        headers={"Content-Type": "application/json", "Accept": "application/json"},
    )
    with urlrequest.urlopen(req, timeout=timeout_sec) as resp:
        raw = json.loads(resp.read().decode("utf-8"))

    choices = raw.get("choices") or []
    choice0 = choices[0] if choices else {}
    msg0 = choice0.get("message") or {}
    text = str(msg0.get("content") or msg0.get("reasoning_content") or "").strip()
    content = list(((choice0.get("logprobs") or {}).get("content")) or [])
    step_evals: list[dict[str, Any]] = []
    for item in content:
        top_list = item.get("top_logprobs") or []
        lps = [float(c["logprob"]) for c in top_list if isinstance(c, dict) and isinstance(c.get("logprob"), (int, float))]
        if lps:
            step_evals.append(
                evaluate_whitebox_logprobs(
                    lps,
                    tau=tau,
                    phi4_min=phi4_min,
                    dk_max=dk_max,
                    vocab_size=vocab_size,
                )
            )
    if not step_evals:
        raise RuntimeError(f"Local endpoint {v1} did not return top_logprobs content")

    worst = min(step_evals, key=lambda s: (0 if s["decision"] != "LOCAL_COMMIT" else 1, s["phi4_lower"]))
    all_commit = all(s["decision"] == "LOCAL_COMMIT" for s in step_evals)
    return {
        "contract": "nuclide-live-whitebox-probe/v1",
        "endpoint": v1,
        "model": resolved_model,
        "vocab_size": vocab_size,
        "top_k_requested": int(top_k),
        "steps_measured": len(step_evals),
        "response_preview": text[:200],
        "pigeonhole_exact_all_steps": all(s["pigeonhole_exact"] for s in step_evals),
        "min_phi4_lower": min(s["phi4_lower"] for s in step_evals),
        "max_phi4_upper": max(s["phi4_upper"] for s in step_evals),
        "max_a_tau": max(s["a_tau_bounds"][1] for s in step_evals),
        "min_a_tau": min(s["a_tau_bounds"][0] for s in step_evals),
        "max_p_tail": max(s["p_tail"] for s in step_evals),
        "decision": "LOCAL_COMMIT" if all_commit else worst["decision"],
        "worst_step": worst,
        "cloud_tokens_used": 0,
        "constitutional": constitutional_snapshot(),
    }


def evaluate_metacog_gate(
    probs: Sequence[float],
    *,
    tau: float = 0.05,
    tau_min: float = 0.05,
    tau_max: float = 0.45,
    max_local_volume: int = 2,
    min_confidence: float = 0.60,
    min_margin: float = 0.15,
) -> dict[str, Any]:
    """Evaluate Kloster A_tau(p), K_phi(p) layer-cake functionals, and routing decision."""
    if not (0.0 <= tau <= 1.0):
        raise ValueError(f"tau must be within [0, 1], got {tau}")
    if max_local_volume < 1:
        raise ValueError("max_local_volume must be >= 1")

    norm = normalize_distribution(probs)
    desc = sorted(norm, reverse=True)
    top1 = desc[0]
    top2 = desc[1] if len(desc) > 1 else 0.0
    margin = top1 - top2

    a_tau = accessible_volume(norm, tau)
    a_craft = accessible_volume(norm, tau_min)
    cap = markov_cap(tau)

    k_uniform = sorted_knot_layer_cake(norm, ruler_uniform)
    k_m2 = sorted_knot_layer_cake(norm, ruler_quadratic)
    k_m4 = sorted_knot_layer_cake(norm, ruler_quartic)
    k_band = sorted_knot_layer_cake(norm, make_bandpass_ruler(tau_min, tau_max))
    entropy_bits = shannon_entropy_bits(norm)

    if a_craft == 0 or a_tau == 0:
        regime = "abstain_or_diffuse"
        decision = "ABSTAIN_AND_WIDEN"
        recommended_tier = "widen_exploration"
        rationale = (
            f"Zero options exceed threshold tau={tau:.3f} (A_tau=0); "
            "abstain and widen exploration rather than emitting low-confidence output."
        )
    elif a_tau <= max_local_volume and top1 >= min_confidence and margin >= min_margin:
        regime = "decisive" if a_tau == 1 else "focused_local"
        decision = "LOCAL_EXECUTE"
        recommended_tier = "local_tier"
        rationale = (
            f"A_tau={a_tau} <= {max_local_volume}, top1={top1:.4f} >= {min_confidence:.2f}, "
            f"and margin={margin:.4f} >= {min_margin:.2f}; safe for $0 local execution."
        )
    else:
        regime = "high_ambiguity" if a_tau > max_local_volume else "narrow_margin_deliberation"
        decision = "ESCALATE_HIGHER_TIER"
        recommended_tier = "escalate_pro_or_review"
        rationale = (
            f"Ambiguity or narrow margin detected (A_tau={a_tau}, top1={top1:.4f}, "
            f"margin={margin:.4f}); escalate to higher reasoning tier or analyst review."
        )

    bridge = _cross_verify_zoe_gate(norm, tau)
    if bridge.get("bridge_verified"):
        bridge["exact_match"] = (
            bridge["bridge_a_tau"] == a_tau
            and abs(bridge["bridge_k_m2"] - round(k_m2, 10)) <= 1e-9
        )

    return {
        "normalized_probs": [round(x, 6) for x in norm],
        "support_size": len(norm),
        "tau": tau,
        "tau_min": tau_min,
        "tau_max": tau_max,
        "a_tau": a_tau,
        "a_craft_floor": a_craft,
        "markov_cap": cap,
        "k_phi_uniform": round(k_uniform, 8),
        "k_phi_m2": round(k_m2, 8),
        "k_phi_m4": round(k_m4, 8),
        "m2_sqrt": round(math.sqrt(k_m2), 8),
        "m4_fourth_root": round(k_m4 ** 0.25, 8) if k_m4 > 0.0 else 0.0,
        "k_band": round(k_band, 8),
        "shannon_entropy_bits": round(entropy_bits, 6),
        "top1_prob": round(top1, 6),
        "top2_prob": round(top2, 6),
        "margin": round(margin, 6),
        "semantic_regime": regime,
        "decision": decision,
        "recommended_tier": recommended_tier,
        "rationale": rationale,
        "bridge": bridge,
        "equations": {
            "a_tau": "A_tau(p) = |{x in X : p(x) > tau}| = sum_{x in X} 1[p(x) > tau]",
            "k_phi": "K_phi(p) = int_0^1 phi'(tau) A_tau(p) d(tau)",
        },
        "constitutional": constitutional_snapshot(),
    }
