"""The `byoai-shield` command: starts Shield, or says how to install what it lacks.

Shield signs its record with `cryptography`, which a plain install of
byoai-runtime does not bring in. Importing `byoai.integrations.shield` without
it raises a normal ModuleNotFoundError (right for a library); this launcher is
the one place that turns it into an instruction instead of a traceback.
"""
from __future__ import annotations

import io
import sys
from pathlib import Path

#: Shield's data folder; ``shield.DATA_DIR`` is this. Defined here because this
#: module must import without ``cryptography``.
SHIELD_DIR = Path.home() / ".byoai" / "shield"

INSTALL_HINT = (
    "Shield signs its record with the 'cryptography' package, which is not installed.\n"
    'Install it with:  pip install "byoai-runtime[shield]"'
)


def is_native_host_call(argv: list[str]) -> bool:
    """Chrome starts a native messaging host with the caller's origin as an argument (Firefox
    with its manifest's path and the add-on ID).
    The standalone build is one program, so this is how it knows to act as the host."""
    if any(a.startswith("chrome-extension://") for a in argv[1:]):
        return True
    # Firefox passes the host manifest's path and the add-on ID instead of an origin.
    from byoai.integrations.shield_native import firefox_caller
    return bool(firefox_caller(argv[1:]))


def log_output_without_console(data_dir: Path = SHIELD_DIR) -> None:
    """With no console (the Windows standalone build, so starting at logon opens no
    window; pythonw; a service) print() would raise: send output to shield.log.
    UTF-8, because Windows' default cp1252 can't write every character Shield prints."""
    for stream in (sys.stdout, sys.stderr):
        # A pipe or NUL someone gave us is cp1252 on Windows too: one arrow in a status line would
        # end Shield there, after it took its port.
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8", errors="replace")
    if sys.stdout is not None and sys.stderr is not None:
        return
    data_dir.mkdir(parents=True, exist_ok=True)
    log = open(data_dir / "shield.log", "a", buffering=1, encoding="utf-8", errors="replace")  # noqa: SIM115
    sys.stdout = sys.stdout or log
    sys.stderr = sys.stderr or log


def main() -> None:
    if sys.argv[1:2] == ["hook"]:
        # Claude Code runs this on every prompt and tool call: first, and with light imports.
        from byoai.integrations.shield_claude_hook import main as hook
        hook(sys.argv[2:])
    if is_native_host_call(sys.argv):
        from byoai.integrations.shield_native import main as host
        host()
        return
    log_output_without_console()
    if sys.argv[1:2] == ["relaunch"]:  # the Windows installers, after a silent upgrade
        from byoai.integrations.shield_relaunch import main as relaunch
        raise SystemExit(relaunch(sys.argv[2:]))
    try:
        from byoai.integrations.shield import main as run
    except ModuleNotFoundError as exc:
        if (exc.name or "").split(".")[0] != "cryptography":
            raise                       # anything else is a real bug: keep the traceback
        print(INSTALL_HINT, file=sys.stderr)
        raise SystemExit(1) from None
    run()


if __name__ == "__main__":
    main()
