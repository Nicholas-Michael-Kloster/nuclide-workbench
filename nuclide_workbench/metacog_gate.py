"""Operational Metacognition Kloster Gate (A_tau(p), K_phi(p), local-vs-escalate).

Implements exact strict superlevel-set volume A_tau(p) and exact sorted-knot
Lebesgue layer-cake quadrature K_phi(p) = int_0^1 phi'(tau) A_tau(p) d(tau)
using Python 3 stdlib only, and cross-verifies against local zoe-metacog-gate
when installed.
"""

from __future__ import annotations

import math
import sys
from typing import Any, Callable, Sequence

from . import constitutional_snapshot
from .engines import resolve_engine_path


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
