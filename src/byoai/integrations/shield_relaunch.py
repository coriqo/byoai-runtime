"""`byoai-shield relaunch`: after a silent upgrade on Windows, start Shield again for everyone signed in.

An upgrade pushed by Intune or a GPO runs as SYSTEM and has to end each person's Shield to
replace it. Their system proxy still points at the capture that was ended, so without this
they would have no internet until they signed in again.

As SYSTEM it starts this same program once in each signed-in session, as that person and with
their own rights (``WTSQueryUserToken``, ``CreateProcessAsUser``). That one (``--here``) starts
what they had: Shield, the capture when their proxy still points at it, and the tray app.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ACTIVE, DISCONNECTED = 0, 4  # WTS_CONNECTSTATE_CLASS: signed in, and signed in but switched away


def main(argv: list[str]) -> int:
    if sys.platform != "win32" or not getattr(sys, "frozen", False):
        print("relaunch is for the Windows standalone build; its installers run it.", file=sys.stderr)
        return 1
    if argv == ["--here"]:
        start_here(Path(sys.executable))
        return 0
    if argv:
        print("usage: byoai-shield relaunch", file=sys.stderr)
        return 1
    started = 0
    for session in signed_in_sessions():
        try:
            run_in_session(session, f'"{sys.executable}" relaunch --here')
            started += 1
        except OSError as exc:  # nobody signed in there after all, or not run as SYSTEM
            print(f"Session {session}: not started ({exc.winerror})", file=sys.stderr)  # pyright: ignore[reportAttributeAccessIssue]
    print(f"Started Shield again in {started} session(s).")
    return 0


def to_start(program: Path, *, capture_wanted: bool, capture_running: bool) -> list[list[str]]:
    out = [[str(program)]]
    if capture_wanted and not capture_running:
        out.append([str(program), "capture"])
    tray = program.with_name("CoriqoShieldTray.exe")
    if tray.exists():
        out.append([str(tray)])
    return out


def start_here(program: Path) -> None:
    """In the person's own session, as them."""
    from byoai.integrations.shield import read_proxy_alive
    from byoai.integrations.shield_capture import ledger_and_policy
    from byoai.integrations.shield_winproxy import saved_path
    # The saved settings exist exactly while this person's proxy is set to the capture.
    commands = to_start(program, capture_wanted=saved_path().exists(),
                        capture_running=read_proxy_alive(ledger_and_policy()[0]) is not None)
    env = {**os.environ, "PYINSTALLER_RESET_ENVIRONMENT": "1"}
    flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    for command in commands:
        try:
            subprocess.Popen(command, env=env, creationflags=flags, close_fds=True, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError as exc:
            print(f"Could not start {Path(command[0]).name}: {type(exc).__name__}", file=sys.stderr)


def signed_in_sessions() -> list[int]:
    import ctypes
    from ctypes import wintypes

    class Info(ctypes.Structure):
        _fields_ = [("id", wintypes.DWORD), ("name", wintypes.LPWSTR), ("state", ctypes.c_int)]

    wts = ctypes.WinDLL("wtsapi32", use_last_error=True)  # type: ignore[attr-defined]
    wts.WTSEnumerateSessionsW.argtypes = (wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD,
                                          ctypes.POINTER(ctypes.POINTER(Info)), ctypes.POINTER(wintypes.DWORD))
    wts.WTSEnumerateSessionsW.restype = wintypes.BOOL
    wts.WTSFreeMemory.argtypes = (ctypes.c_void_p,)
    rows, count = ctypes.POINTER(Info)(), wintypes.DWORD()
    if not wts.WTSEnumerateSessionsW(None, 0, 1, ctypes.byref(rows), ctypes.byref(count)):
        return []
    try:
        # Session 0 is services, never a person.
        return [rows[i].id for i in range(count.value) if rows[i].id and rows[i].state in (ACTIVE, DISCONNECTED)]
    finally:
        wts.WTSFreeMemory(rows)


def run_in_session(session: int, command: str) -> None:
    """Start ``command`` on that session's desktop with its person's own token and environment."""
    import ctypes
    from ctypes import wintypes

    class Startup(ctypes.Structure):
        _fields_ = [("cb", wintypes.DWORD), ("reserved", wintypes.LPWSTR), ("desktop", wintypes.LPWSTR),
                    ("title", wintypes.LPWSTR), *[(f"n{i}", wintypes.DWORD) for i in range(8)],
                    ("show", wintypes.WORD), ("cb2", wintypes.WORD), ("reserved2", ctypes.c_void_p),
                    ("stdin", wintypes.HANDLE), ("stdout", wintypes.HANDLE), ("stderr", wintypes.HANDLE)]

    class Process(ctypes.Structure):
        _fields_ = [("process", wintypes.HANDLE), ("thread", wintypes.HANDLE),
                    ("pid", wintypes.DWORD), ("tid", wintypes.DWORD)]

    def dll(name: str):
        return ctypes.WinDLL(name, use_last_error=True)  # type: ignore[attr-defined]

    def failed() -> OSError:
        return ctypes.WinError(ctypes.get_last_error())  # type: ignore[attr-defined]  # pyright: ignore[reportAttributeAccessIssue]

    wts, advapi, userenv, k32 = dll("wtsapi32"), dll("advapi32"), dll("userenv"), dll("kernel32")
    wts.WTSQueryUserToken.argtypes = (wintypes.ULONG, ctypes.POINTER(wintypes.HANDLE))
    wts.WTSQueryUserToken.restype = wintypes.BOOL
    userenv.CreateEnvironmentBlock.argtypes = (ctypes.POINTER(ctypes.c_void_p), wintypes.HANDLE, wintypes.BOOL)
    userenv.CreateEnvironmentBlock.restype = wintypes.BOOL
    userenv.DestroyEnvironmentBlock.argtypes = (ctypes.c_void_p,)
    advapi.CreateProcessAsUserW.argtypes = (
        wintypes.HANDLE, wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.c_void_p, ctypes.c_void_p, wintypes.BOOL,
        wintypes.DWORD, ctypes.c_void_p, wintypes.LPCWSTR, ctypes.POINTER(Startup), ctypes.POINTER(Process))
    advapi.CreateProcessAsUserW.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = (wintypes.HANDLE,)

    token, env = wintypes.HANDLE(), ctypes.c_void_p()
    if not wts.WTSQueryUserToken(session, ctypes.byref(token)):
        raise failed()
    try:
        # Their environment, not SYSTEM's: the home folder in it decides whose Shield this is.
        if not userenv.CreateEnvironmentBlock(ctypes.byref(env), token, False):
            raise failed()
        start, made = Startup(cb=ctypes.sizeof(Startup), desktop="winsta0\\default"), Process()
        line = ctypes.create_unicode_buffer(command)  # CreateProcess may write to it
        if not advapi.CreateProcessAsUserW(token, sys.executable, line, None, None, False,
                                           0x00000400 | 0x08000000,  # UNICODE_ENVIRONMENT | NO_WINDOW
                                           env, str(Path(sys.executable).parent), ctypes.byref(start), ctypes.byref(made)):
            raise failed()
        k32.CloseHandle(made.thread)
        k32.CloseHandle(made.process)
    finally:
        if env:
            userenv.DestroyEnvironmentBlock(env)
        k32.CloseHandle(token)
