"""`byoai-shield capture`: run Shield's capture proxy inside the Shield program.

The proxy is the mitmproxy addon in :mod:`byoai.integrations.shield_proxy`,
run in process (no separate ``mitmdump``), against the same ledger and policy
as Shield itself. Only the AI hosts in its host table are decrypted; every
other connection is tunnelled through untouched, so Shield never sees a bank
or a mail server.

On Windows it also points this user at the proxy while it runs
(:mod:`byoai.integrations.shield_winproxy`): the system proxy for desktop apps,
and ``HTTPS_PROXY`` / ``NODE_EXTRA_CA_CERTS`` for command-line agents such as
Claude Code, which ignore the system proxy. Both are put back when it stops.

    byoai-shield capture [--port 8080] [--no-system-proxy]
    byoai-shield capture --stop       stop a running capture and put settings back
    byoai-shield capture --restore    only put settings back (used by the uninstaller)
    byoai-shield capture --install-machine-ca   (installer, as admin) the computer's CA
    byoai-shield capture --remove-machine-ca    (uninstaller, as admin) remove it
"""
from __future__ import annotations

import argparse
import errno
import functools
import re
import sys
from pathlib import Path
from typing import IO

DEFAULT_CAPTURE_PORT = 8080
CA_NAME = "mitmproxy"  # mitmproxy's file prefix: <confdir>/mitmproxy-ca-cert.pem
CA_ORG = "Coriqo Shield"
CA_CN = "Coriqo Shield (this computer only)"


def data_dir() -> Path:
    from byoai.integrations.shield import DATA_DIR
    return DATA_DIR


@functools.cache
def uses_machine_ca() -> bool:
    """Decided once per process, so every step of one capture uses the same CA."""
    from byoai.integrations import shield_machine_ca
    return shield_machine_ca.available()


def user_confdir() -> Path:
    return data_dir() / "mitm"


def confdir() -> Path:
    """The computer's CA when the installer made one (managed installs, trusted by the
    computer, limited to AI hosts: shield_machine_ca); otherwise this user's own CA,
    trusted only for them."""
    if uses_machine_ca():
        from byoai.integrations import shield_machine_ca
        d = shield_machine_ca.machine_dir()
        assert d is not None
        return d
    return user_confdir()


def retire_user_ca() -> bool:
    """With the computer's CA in use, destroy this user's own CA key: the CA may still
    sit in their Root store (removing it there would ask them), but without its key
    nothing can be signed with it. True when there was one."""
    d = user_confdir()
    found = False
    for name in (f"{CA_NAME}-ca.pem", f"{CA_NAME}-ca.p12"):
        f = d / name
        if f.exists():
            f.unlink()
            found = True
    return found


def ca_cert_pem() -> Path:
    return confdir() / f"{CA_NAME}-ca-cert.pem"


def ca_cert_cer() -> Path:
    return confdir() / f"{CA_NAME}-ca-cert.cer"


def host_regex(pattern: str, *, one_label: bool = False) -> str:
    """mitmproxy ``allow_hosts`` regex for one host-table pattern. mitmproxy
    matches it against ``host`` or ``host:port``, so the port is optional."""
    port = r"(?::\d+)?$"
    if pattern.startswith("*."):
        base = re.escape(pattern[2:])
        sub = r"[^.:]+\." if one_label else r"(?:[^.:]+\.)+"
        return "^" + sub + base + port
    return "^" + re.escape(pattern) + port


def allow_hosts() -> list[str]:
    """Regexes for every host Shield reads. Pinned or uncaptured hosts
    (``NOT_COVERED``) are left out: decrypting them would only break them."""
    from byoai.integrations.shield_proxy import HOSTS
    return [host_regex(h["host"], one_label=bool(h.get("one_label"))) for h in HOSTS]


def ensure_ca() -> Path:
    """Create this user's CA (mitmproxy's own store) if it is not there yet.
    Returns the PEM path."""
    from mitmproxy.certs import CertStore  # pyright: ignore[reportMissingImports]  # optional dependency
    confdir().mkdir(parents=True, exist_ok=True)
    if not (confdir() / f"{CA_NAME}-ca.pem").exists():
        # Named for Shield, so the one-time "trust this certificate?" prompt (and the
        # user's certificate store) says what it is, not "mitmproxy".
        CertStore.create_store(confdir(), CA_NAME, 2048, organization=CA_ORG, cn=CA_CN)
    return ca_cert_pem()


def ledger_and_policy() -> tuple[Path, Path]:
    from byoai.integrations.shield import default_paths
    cfg = default_paths(data_dir() / "captures.jsonl")
    assert cfg.policy_path is not None
    return cfg.ledger, cfg.policy_path


def managed_policy_file() -> Path | None:
    """The signed managed policy the proxy reads (None: the default path), the same one ``load_policy`` uses."""
    from byoai.integrations.shield import default_paths
    return default_paths(data_dir() / "captures.jsonl").managed_policy_path


async def _serve(port: int) -> None:
    from mitmproxy.options import Options  # pyright: ignore[reportMissingImports]
    from mitmproxy.tools.dump import DumpMaster  # pyright: ignore[reportMissingImports]

    from byoai.integrations.shield_proxy import ShieldProxy
    ledger, policy = ledger_and_policy()
    opts = Options(listen_host="127.0.0.1", listen_port=port, confdir=str(confdir()),
                   allow_hosts=allow_hosts())
    master = DumpMaster(opts, with_termlog=False, with_dumper=False)
    master.addons.add(ShieldProxy(ledger=ledger, policy_path=policy, managed_policy_path=managed_policy_file()))
    await master.run()


def stop_running() -> bool:
    """End the running capture named by its alive marker. True if one was running."""
    import subprocess

    from byoai.integrations.shield import read_proxy_alive
    ledger, _ = ledger_and_policy()
    alive = read_proxy_alive(ledger)
    if not alive:
        return False
    pid = int(alive["pid"])
    if sys.platform == "win32":
        subprocess.run(["taskkill", "/PID", str(pid), "/F"], capture_output=True, check=False)
    else:
        import os
        import signal
        os.kill(pid, signal.SIGTERM)
    from byoai.integrations.shield import proxy_alive_path
    proxy_alive_path(ledger).unlink(missing_ok=True)  # a forced stop skips the proxy's own cleanup
    return True


def hold_lock(path: Path) -> IO[bytes] | None:
    """This user's one running capture, or Shield: an open, locked file, or None when another holds
    it. The system lets go of it however the process ends. (A taken port says nothing: on a computer
    with several people signed in it may be someone else's.)"""
    path.parent.mkdir(parents=True, exist_ok=True)
    fh = open(path, "ab+")  # noqa: SIM115 - held for as long as the capture runs
    try:
        if sys.platform == "win32":
            import msvcrt
            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        if exc.errno in (errno.EACCES, errno.EAGAIN, errno.EDEADLK, errno.EWOULDBLOCK):
            fh.close()
            return None
        # A disk without locks (some network folders): go on without, as before there was a lock.
    return fh


def run_capture(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="byoai-shield capture")
    ap.add_argument("--port", type=int, default=DEFAULT_CAPTURE_PORT)
    ap.add_argument("--no-system-proxy", action="store_true",
                    help="run the proxy only; do not point this user's apps at it")
    ap.add_argument("--stop", action="store_true", help="stop a running capture, then exit")
    ap.add_argument("--restore", action="store_true",
                    help="put the proxy settings back as they were, then exit")
    ap.add_argument("--install-machine-ca", action="store_true",
                    help="(administrator) create and trust this computer's AI-hosts-only CA")
    ap.add_argument("--remove-machine-ca", action="store_true",
                    help="(administrator) untrust and delete this computer's CA")
    args = ap.parse_args(argv)

    if args.install_machine_ca or args.remove_machine_ca:
        from byoai.integrations import shield_machine_ca as mca
        if sys.platform != "win32":
            print("The computer-wide capture certificate is for Windows only.", file=sys.stderr)
            return 1
        if args.remove_machine_ca:
            print("Computer certificate removed." if mca.remove() else "No computer certificate.")
            return 0
        try:
            print(f"Computer certificate {mca.install()} ({mca.machine_dir()}).")
        except RuntimeError as exc:
            print(str(exc), file=sys.stderr)
            return 1
        return 0

    from byoai.integrations import shield_winproxy as wp
    if args.stop or args.restore:
        if args.stop:
            print("Capture stopped." if stop_running() else "Capture was not running.")
        if sys.platform == "win32":     # only Windows ever changes them
            print("Proxy settings restored." if wp.restore() else "No proxy settings to restore.")
        return 0

    try:
        import mitmproxy  # noqa: F401  # pyright: ignore[reportMissingImports]
    except ModuleNotFoundError:
        print('The capture proxy needs mitmproxy: pip install "byoai-runtime[shield-capture]"',
              file=sys.stderr)
        return 1

    lock = hold_lock(data_dir() / "capture.lock")
    if lock is None:
        # Never go on: on its way out this one would put back the proxy settings the first one needs.
        print("The capture is already running.")
        return 0
    import asyncio
    if uses_machine_ca() and retire_user_ca():
        print("This user's own capture certificate key was removed; the computer's is used.")
    pem = ensure_ca()
    apply = sys.platform == "win32" and not args.no_system_proxy
    if apply:
        if not uses_machine_ca() and not wp.trust_ca(ca_cert_cer()):
            print("This user's Shield certificate is not trusted, so the capture can't read "
                  "AI traffic. Not changing the proxy settings.", file=sys.stderr)
            apply = False
        else:
            wp.apply(port=args.port, ca_pem=pem)
    try:
        asyncio.run(_serve(args.port))
    except KeyboardInterrupt:
        pass
    finally:
        if apply:
            wp.restore()
        lock.close()
    return 0
