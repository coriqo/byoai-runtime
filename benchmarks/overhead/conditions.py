"""The experiment matrix: every condition, defined once."""

from __future__ import annotations

from dataclasses import dataclass, replace


@dataclass(frozen=True)
class Cond:
    id: str
    group: str
    transport: str = "stdio"      # stdio | http
    py: str = "default"           # label of the interpreter under test
    result_bytes: int = 1024      # size of the tool result the server returns
    args_bytes: int = 0           # extra padding in the request's arguments
    rules: int = 1                # allowed-tool entries in the mandate (call hits the last)
    record: bool = True           # ledger on (default) or --no-record
    sync: str | None = None       # None = what ships (NORMAL); FULL / EXTRA = patched, benchmark only
    hb: str | None = None         # BYOAI_RECORDER_HEARTBEAT_SECONDS; None = unset (default 900)
    conc: int = 1                 # requests in flight (closed loop)
    mode: str = "closed"          # closed | open
    rate: int = 0                 # open loop: requests per second
    seconds: float = 0.0          # open loop: duration
    aa: bool = False              # calibration: the "through" arm is the direct path again (A/A test)
    tool: str = "search"          # tool called; delete_account is on the prohibited list

    def calls(self, default_calls: int) -> int:
        return int(self.rate * self.seconds) if self.mode == "open" else default_calls

    def label(self) -> dict[str, object]:
        base = Cond(id="", group="")
        return {k: v for k, v in self.__dict__.items()
                if k not in ("id", "group") and v != getattr(base, k)}


BASE = Cond(id="baseline", group="core")


def build(groups: set[str], *, open_seconds: float = 10.0, hb_seconds: float = 12.0) -> list[Cond]:
    c: list[Cond] = []
    if "core" in groups:
        c += [
            BASE,
            replace(BASE, id="result-100B", result_bytes=100),
            replace(BASE, id="result-10KB", result_bytes=10 * 1024),
            replace(BASE, id="result-100KB", result_bytes=100 * 1024),
            replace(BASE, id="rules-20", rules=20),
            replace(BASE, id="rules-200", rules=200),
            replace(BASE, id="args-10KB", args_bytes=10 * 1024),
            replace(BASE, id="args-100KB", args_bytes=100 * 1024),
            replace(BASE, id="ledger-off", record=False),
            replace(BASE, id="sync-FULL", sync="FULL"),
            replace(BASE, id="sync-EXTRA", sync="EXTRA"),
            replace(BASE, id="hb-off", hb="0"),
            replace(BASE, id="hb-0.25s", hb="0.25"),
        ]
    if "conc" in groups:
        c += [replace(BASE, id="conc-8", group="conc", conc=8),
              replace(BASE, id="conc-32", group="conc", conc=32)]
    if "open" in groups:
        c += [replace(BASE, id=f"open-{r}rps", group="open", mode="open", rate=r,
                      seconds=open_seconds) for r in (200, 500)]
        c += [replace(BASE, id="open-500rps-sync-FULL", group="open", mode="open", rate=500,
                      seconds=open_seconds, sync="FULL"),
              replace(BASE, id="open-500rps-ledger-off", group="open", mode="open", rate=500,
                      seconds=open_seconds, record=False)]
    if "hb" in groups:
        hb = dict(group="hb", mode="open", rate=500, seconds=hb_seconds)
        c += [replace(BASE, id="hb-default-900s-open", **hb),
              replace(BASE, id="hb-off-open", hb="0", **hb),
              replace(BASE, id="hb-5s-open", hb="5", **hb)]
    if "calib" in groups:
        c += [replace(BASE, id="aa-null", group="calib", aa=True),
              replace(BASE, id="deny-path", group="calib", tool="delete_account")]
    if "py" in groups:
        c += [replace(BASE, id="py-3.12", group="py", py="3.12"),
              replace(BASE, id="py-3.13", group="py", py="3.13")]
    if "http" in groups:
        c += [replace(BASE, id="http-c1", group="http", transport="http"),
              replace(BASE, id="http-c8", group="http", transport="http", conc=8)]
    return c
