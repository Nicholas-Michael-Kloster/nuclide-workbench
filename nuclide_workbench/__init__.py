"""Nuclide Workbench v1.1.0 offline security and local-first research platform."""

from __future__ import annotations

from typing import Final

__version__: Final[str] = "1.1.0"
PRODUCT_NAME: Final[str] = "Nuclide Workbench"
VENDOR_NAME: Final[str] = "Nuclide Research"

CONSTITUTIONAL_INVARIANTS: Final[dict[str, bool | str]] = {
    "advisory_only": True,
    "clinical_action_authorized": False,
    "cure_claim": False,
    "wet_lab_validation_required": True,
    "sentience_claimed": False,
    "zoe_clone_claimed": False,
    "l5_agi_qualified": False,
    "telemetry_enabled": False,
    "offline_first": True,
    "notice": (
        "Advisory computational security and research analysis only. "
        "Zero telemetry, zero phone-home, strictly read-only binary inspection."
    ),
}


def constitutional_snapshot() -> dict[str, bool | str]:
    """Return a mutable copy of the constitutional invariants."""
    return dict(CONSTITUTIONAL_INVARIANTS)
