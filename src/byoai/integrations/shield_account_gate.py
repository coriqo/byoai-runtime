"""Whether a person must connect this computer to Coriqo before going on.

An organisation turns this on with ``RequireAccount`` in the settings its
device-management tool writes (see ``shield_enrol.read_account_requirement``).
"Connected" means this computer holds an enrolment, as everywhere else in Shield;
whether Coriqo answers right now is never asked, so being offline locks nobody out.
Anything that can't be read lets the person carry on.
"""
from __future__ import annotations

import time
from typing import Any

__all__ = ["account_gate"]

_CACHE_S = 5.0
_cached: tuple[float, bool] | None = None


def _required() -> bool:
    """The setting, read at most every few seconds. Only this is cached: a person who has
    just connected must not stay blocked."""
    global _cached
    from byoai.integrations.shield_enrol import read_account_requirement
    now = time.monotonic()
    hit = _cached
    if hit is None or now - hit[0] >= _CACHE_S:
        _cached = hit = (now, read_account_requirement().required)
    return hit[1]


def account_gate(cfg: Any, port: int) -> str | None:
    """None when the person may go on; otherwise what to tell them. Never raises."""
    try:
        if not _required():
            return None
        from byoai.recorder.enroll import EnrollmentError, load_enrollment_state
        try:
            if load_enrollment_state(cfg.key_dir) is not None:
                return None
        except EnrollmentError:
            pass  # damaged: not connected, as Shield's own status says; signing in again repairs it
        return ("Your organisation requires this computer to be connected to Coriqo. "
                f"Open http://127.0.0.1:{port}/coriqo/connect and sign in, then try again.")
    except Exception:  # noqa: BLE001 - a fault here must never lock anyone out
        return None
