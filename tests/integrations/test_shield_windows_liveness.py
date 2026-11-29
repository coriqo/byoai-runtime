"""Proxy liveness must never signal the pid on Windows (U4.4)."""
import json
import os

from byoai import _proc
from byoai.integrations import shield


def test_pid_check_never_calls_kill_on_windows(monkeypatch):
    def boom(*_a):
        raise AssertionError("os.kill would terminate the process on Windows")
    monkeypatch.setattr(_proc, "on_windows", lambda: True)
    monkeypatch.setattr(_proc.os, "kill", boom)
    monkeypatch.setattr(_proc, "_pid_alive_windows", lambda pid: False)
    assert shield._pid_running(12345) is False


def test_dead_pid_marker_is_not_alive_even_if_port_is_taken(tmp_path, monkeypatch):
    ledger = tmp_path / "captures.jsonl"
    shield.proxy_alive_path(ledger).write_text(json.dumps({"pid": 12345, "port": 8080}))
    monkeypatch.setattr(shield, "_pid_running", lambda pid: False)
    monkeypatch.setattr(shield, "_port_open", lambda port: True)
    assert shield.read_proxy_alive(ledger) is None


def test_posix_marker_without_port_still_uses_pid(tmp_path):
    ledger = tmp_path / "captures.jsonl"
    shield.proxy_alive_path(ledger).write_text(json.dumps({"pid": os.getpid(), "port": None}))
    assert shield.read_proxy_alive(ledger)["pid"] == os.getpid()
