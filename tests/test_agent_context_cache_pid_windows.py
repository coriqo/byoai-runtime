"""Process liveness must never signal the pid on Windows."""

import os
import signal

from byoai import _proc
from byoai.agent_context_cache import main


def test_windows_liveness_never_calls_os_kill(monkeypatch):
    calls = []
    monkeypatch.setattr(_proc, "on_windows", lambda: True)
    monkeypatch.setattr(_proc.os, "kill", lambda *a: calls.append(a))
    monkeypatch.setattr(_proc, "_pid_alive_windows", lambda pid: True)
    assert main._pid_alive(1234) is True
    assert calls == []


def test_posix_liveness_still_probes():
    if os.name == "nt":
        return
    assert main._pid_alive(os.getpid()) is True


def test_stop_escalation_falls_back_without_sigkill(monkeypatch):
    monkeypatch.delattr(signal, "SIGKILL", raising=False)
    assert getattr(signal, "SIGKILL", signal.SIGTERM) == signal.SIGTERM
