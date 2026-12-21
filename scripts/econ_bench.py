#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Repeated-payment benchmark of the narrowed economic proof in the test wallet (com.dsm.wallet.test, built with
-PdsmTestApp=test and the SDK feature econ-proof).

Drives N alternating ERA payments through the wallet's own Send screen with scripts/ui_driver.py: A pays B 0.03 on odd
payments, B pays A 0.02 on even ones. After each send it waits for both sides' proof records (each side's next
`[econ-proof] job-end` line, whatever its role: a row the SDK could not class still ends the wait, with its verdict)
before the next. Then it pulls each phone's metrics table (files/econ_metrics.tsv, through `adb exec-out run-as`), and
summarizes payments 2, 10, 100, 200, 282 and 300 (those run), the first payment's initialization, and the trends. A run
that stops early still pulls the tables and writes the summary of the payments it ran, then exits 1.

Each phone's log is read from the phone's own time at the start (`logcat -T`); the shared log buffer is never
cleared, so the real wallet's lines in it are left alone.

Times come from the log's own stamps (`adb logcat -v epoch`): the SDK reads no clock. A span on one phone uses that
phone's stamps; the latency from the payer's tap to the payee's check spans two phones and uses this host's receive
time of each line.

    scripts/econ_bench.py --a SERIAL_A --a-port 9333 --b SERIAL_B --b-port 9334 \\
        --a-sees-b ALIAS_OF_B_ON_A --b-sees-a ALIAS_OF_A_ON_B [-n 300] [--out DIR]

The app must be in the foreground on both phones, the two contacts added both ways, and ERA added on both.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import re
import statistics
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ui_driver import Device, DriverError  # noqa: E402

PACKAGE = "com.dsm.wallet.test"
TOKEN = "ERA"
A_PAYS = "0.03"
B_PAYS = "0.02"
REPORTED = (2, 10, 100, 200, 282, 300)
METRICS = "files/econ_metrics.tsv"
# The payee waits up to 300 reads 2 s apart for the payer's carry, then proves its own; a carry on an A16 may take
# minutes.
JOB_WAIT_S = 1800.0
JOB_END = r"^job-end "


class TestWalletDevice(Device):
    """ui_driver's Device, restricted to the test wallet's own process: only the WebView socket owned by the current
    pid of com.dsm.wallet.test is used, never one of another app (the real wallet runs beside it)."""

    def _webview_sockets(self) -> list[tuple[str, str | None]]:
        pid = self._pid()
        return [(s, o) for s, o in super()._webview_sockets() if pid and o == pid]


# ── the log ──────────────────────────────────────────────────────────────────

# The SDK logs through DSM_RUST with the module path before the marker: "DSM_RUST: dsm_sdk::sdk::econ_proof: [econ-proof] …".
LINE = re.compile(r"^\s*(\d+\.\d+)\s+\d+\s+\d+\s+\w\s+.*?\[econ-proof\]\s*(.*)$")


@dataclass
class Event:
    device_t: float
    host_t: float
    text: str


@dataclass
class Log:
    """One phone's `[econ-proof]` lines, read as they come."""

    dev: TestWalletDevice
    events: list[Event] = field(default_factory=list)
    lock: threading.Lock = field(default_factory=threading.Lock)

    def start(self) -> None:
        pid = self.dev._pid()
        if not pid:
            raise DriverError(f"[{self.dev.name}] {PACKAGE} is not running")
        since = self.dev.adb("shell", "date", "+%s").strip()
        if not since.isdigit():
            raise DriverError(f"[{self.dev.name}] the phone's time: {since!r}")
        args = ["adb", "-t", self.dev.transport, "logcat", "-v", "epoch", "-T", f"{since}.000", f"--pid={pid}"]
        self.proc = subprocess.Popen(args, stdout=subprocess.PIPE, text=True, bufsize=1)
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self) -> None:
        assert self.proc.stdout is not None
        for raw in self.proc.stdout:
            m = LINE.match(raw)
            if not m:
                continue
            with self.lock:
                self.events.append(Event(float(m.group(1)), time.time(), m.group(2).strip()))

    def stop(self) -> None:
        self.proc.terminate()

    def mark(self) -> int:
        with self.lock:
            return len(self.events)

    def since(self, at: int) -> list[Event]:
        with self.lock:
            return list(self.events[at:])

    def wait(self, at: int, pattern: str, timeout: float) -> Event:
        rx = re.compile(pattern)
        deadline = time.time() + timeout
        while time.time() < deadline:
            for e in self.since(at):
                if rx.search(e.text):
                    return e
            time.sleep(0.5)
        raise DriverError(f"[{self.dev.name}] no {pattern!r} within {timeout:.0f}s")


# ── one payment through the Send screen ─────────────────────────────────────


def go_home(d: TestWalletDevice) -> None:
    for _ in range(6):
        if d.sees("GENESIS: INITIALIZED") and d.sees("CONTACTS"):
            return
        d.tap("B", exact=True, timeout=10)
        time.sleep(1.5)
    raise DriverError(f"[{d.name}] not at home: {d.screen_text()[:200]!r}")


def choose_recipient(d: TestWalletDevice, alias: str) -> None:
    """The recipient list is a native <select>, whose options Android draws outside the page, where a CDP press
    cannot reach. It is chosen as scripts/rig_send.py chooses it: the option set on the select and its change event
    sent. Every other step is a press or typing."""
    r = d.eval_js(
        f"""(() => {{
          const sel = document.querySelector('select#recipient'); if (!sel) return 'NOSELECT';
          const opt = [...sel.options].find(o => o.textContent.trim() === {json.dumps(alias)});
          if (!opt) return 'NOOPT:' + [...sel.options].map(o => o.textContent).join(',');
          Object.getOwnPropertyDescriptor(window.HTMLSelectElement.prototype, 'value').set.call(sel, opt.value);
          sel.dispatchEvent(new Event('change', {{ bubbles: true }}));
          return 'OK';
        }})()"""
    )
    if r != "OK":
        raise DriverError(f"[{d.name}] recipient {alias!r}: {r}")


def send(d: TestWalletDevice, alias: str, amount: str) -> float:
    """One payment from the Send screen; returns this host's time of the Confirm press."""
    if d.sees("PROTECT YOUR WALLET"):
        d.tap("LATER", exact=True)
    go_home(d)
    d.tap("WALLET", exact=True)
    time.sleep(2.0)
    d.tap("Send", exact=True)
    time.sleep(1.5)
    choose_recipient(d, alias)
    time.sleep(0.8)
    shown = d.eval_js("(document.querySelector('.sb-tokensel__button .sb-tokensel__ticker')||{}).textContent||''")
    if (shown or "").strip() != TOKEN:
        d.tap((shown or "").strip() or "Select", exact=True)
        d.tap(TOKEN, exact=True)
    d.type_into("0", amount)
    # The Send tab and the form's submit button share the label; press the submit button itself (as rig_send.py does).
    r = d.eval_js(
        "(() => { const b=document.querySelector('.send-tab button[type=submit].sb-btn--primary'); if(!b) return 'NOBTN';"
        " if(b.disabled) return 'DISABLED'; ['pointerdown','mousedown','pointerup','mouseup','click'].forEach(t=>"
        "b.dispatchEvent(new MouseEvent(t,{bubbles:true,cancelable:true}))); return 'CLICKED'; })()"
    )
    if r != "CLICKED":
        raise DriverError(f"[{d.name}] the send button: {r}")
    d.wait_for("Confirm", exact=True, timeout=20)
    time.sleep(0.35)
    # A synthetic press at the button's point does not reach the dialog's accept button; dispatch the pointer sequence
    # on the button itself (as rig_send.py does).
    tapped = time.time()
    r = d.eval_js(
        "(() => { const b=document.querySelector('button.bilateral-btn-accept'); if(!b) return 'NOCONFIRM';"
        " ['pointerdown','mousedown','pointerup','mouseup','click'].forEach(t=>"
        "b.dispatchEvent(new MouseEvent(t,{bubbles:true,cancelable:true}))); return 'CONFIRMED'; })()"
    )
    if r != "CONFIRMED":
        raise DriverError(f"[{d.name}] the Confirm button: {r}")
    return tapped


# ── the run ─────────────────────────────────────────────────────────────────


@dataclass
class Payment:
    n: int
    payer: str
    tapped_host: float
    payer_events: list[Event]
    payee_events: list[Event]


def find(events: list[Event], pattern: str) -> Event | None:
    rx = re.compile(pattern)
    for e in events:
        if rx.search(e.text):
            return e
    return None


def run_payment(n: int, a: Log, b: Log, a_sees_b: str, b_sees_a: str) -> Payment:
    payer, payee, alias, amount = (a, b, a_sees_b, A_PAYS) if n % 2 else (b, a, b_sees_a, B_PAYS)
    pa, pb = payer.mark(), payee.mark()
    tapped = send(payer.dev, alias, amount)
    payer.wait(pa, r"^mark send-tap", 60)
    payer.wait(pa, JOB_END, JOB_WAIT_S)
    payee.wait(pb, JOB_END, JOB_WAIT_S)
    return Payment(n, payer.dev.name, tapped, payer.since(pa), payee.since(pb))


def span(events: list[Event], start: str, end: str) -> float | None:
    s, e = find(events, start), find(events, end)
    if s and e:
        return round((e.device_t - s.device_t) * 1000.0, 1)
    return None


def stage_spans(events: list[Event]) -> dict[str, float]:
    out: dict[str, float] = {}
    starts: dict[str, float] = {}
    for e in events:
        m = re.match(r"^stage-(start|end) (\w+ position=\d+) (.+)$", e.text)
        if not m:
            continue
        key = m.group(3)
        if m.group(1) == "start":
            starts[key] = e.device_t
        elif key in starts:
            out[key] = round((e.device_t - starts.pop(key)) * 1000.0, 1)
    return out


def timings(p: Payment) -> dict[str, object]:
    pe, qe = p.payer_events, p.payee_events
    tap = find(pe, r"^mark send-tap")
    payer_done = find(pe, JOB_END)
    payee_check = find(qe, r"^check-end payee position=\d+ payer-carry")
    payee_done = find(qe, JOB_END)
    payer_native = find(pe, r"^mark admitted")
    payee_native = find(qe, r"^mark admitted")

    def host_ms(e: Event | None) -> float | None:
        return round((e.host_t - tap.host_t) * 1000.0, 1) if e and tap else None

    ends = [x for x in (payer_done, payee_check, payee_done) if x]
    return {
        "payment": p.n,
        "payer": p.payer,
        "payer_verdict": verdict(payer_done),
        "payee_verdict": verdict(payee_done),
        "tap_to_all_done_ms": host_ms(max(ends, key=lambda x: x.host_t)) if len(ends) == 3 else None,
        "tap_to_payer_native_ms": host_ms(payer_native),
        "tap_to_payee_native_ms": host_ms(payee_native),
        "tap_to_payer_proof_ms": host_ms(payer_done),
        "tap_to_payee_check_ms": host_ms(payee_check),
        "tap_to_payee_proof_ms": host_ms(payee_done),
        "payer_job_ms": span(pe, r"^job-start", r"^job-end"),
        "payee_job_ms": span(qe, r"^job-start", r"^job-end"),
        "payee_fetch_ms": span(qe, r"^fetch-start", r"^fetch-end"),
        "payee_carry_wait_ms": span(qe, r"^carry-wait-start", r"^carry-wait-end"),
        "payee_verify_ms": span(qe, r"^check-start payee .*payer-carry", r"^check-end payee .*payer-carry"),
        "payer_own_check_ms": span(pe, r"^check-start payer", r"^check-end payer"),
        "payee_own_check_ms": span(qe, r"^check-start payee .*own-carry", r"^check-end payee .*own-carry"),
        "payer_stage_ms": stage_spans(pe),
        "payee_stage_ms": stage_spans(qe),
        "engine_init_ms": span(pe, r"^job-start", r"^engines pinned") if p.n == 1 else None,
    }


def verdict(e: Event | None) -> str:
    if not e:
        return "none"
    m = re.search(r"verdict=(\w+)", e.text)
    role = re.search(r"role=(\w+)", e.text)
    r = re.search(r"reason=(.*)$", e.text)
    text = (m.group(1) if m else "?") + (f" ({r.group(1)})" if r and r.group(1) else "")
    return text if role and role.group(1) in ("payer", "payee") else f"{text} [role {role.group(1) if role else '?'}]"


def pull(dev: TestWalletDevice) -> list[dict[str, str]]:
    raw = dev.adb("exec-out", "run-as", PACKAGE, "cat", METRICS, timeout=120)
    return list(csv.DictReader(io.StringIO(raw), delimiter="\t"))


def trend(xs: list[float], ys: list[float]) -> str:
    if len(xs) < 3:
        return "too few points"
    slope = statistics.linear_regression(xs, ys).slope
    return f"first {ys[0]:.0f}, last {ys[-1]:.0f}, median {statistics.median(ys):.0f}, slope {slope:+.3f} per payment"


def proof_own_kb(row: dict[str, str]) -> int | None:
    """The most any one proof of the row added above the memory the process held when it started (peak_kb - start_kb
    per stage, from the stages column); None where a stage's start was not read."""
    best = None
    for part in (row.get("stages") or "").split(";"):
        kv = dict(f.split("=", 1) for f in part.split(":")[1:] if "=" in f)
        if kv.get("peak_kb", "").isdigit() and kv.get("start_kb", "").isdigit():
            own = int(kv["peak_kb"]) - int(kv["start_kb"])
            best = own if best is None else max(best, own)
    return best


def summarize(rows: list[dict[str, object]], a_rows: list[dict[str, str]], b_rows: list[dict[str, str]]) -> str:
    out: list[str] = []
    out.append(f"payments run: {len(rows)}")
    passes = sum(1 for r in rows if str(r["payer_verdict"]).startswith("PASS") and str(r["payee_verdict"]).startswith("PASS"))
    out.append(f"both sides PASS: {passes} of {len(rows)}")
    if rows:
        first = rows[0]
        out.append(f"first payment: engine init {first['engine_init_ms']} ms, payer job {first['payer_job_ms']} ms")
    for n in REPORTED:
        if n <= len(rows):
            out.append(f"payment {n}: " + json.dumps(rows[n - 1], sort_keys=True))
    for key in ("tap_to_all_done_ms", "payer_job_ms", "payee_job_ms", "payee_verify_ms", "tap_to_payer_native_ms"):
        pts = [(float(r["payment"]), float(r[key])) for r in rows if isinstance(r.get(key), (int, float))]
        out.append(f"trend {key}: " + trend([p[0] for p in pts], [p[1] for p in pts]))
    for name, table in (("A", a_rows), ("B", b_rows)):
        for key in ("carry_bytes", "peak_rss_kb", "proof_local_older", "native_local_older", "native_routed_reads"):
            pts = [(float(r["seq"]), float(r[key])) for r in table if (r.get(key) or "").replace(".", "").isdigit()]
            out.append(f"trend {name} {key}: " + trend([p[0] for p in pts], [p[1] for p in pts]))
        pts = [(float(r["seq"]), float(v)) for r in table if (v := proof_own_kb(r)) is not None]
        out.append(f"trend {name} proof_own_rss_kb (peak less start, worst proof): " + trend([q[0] for q in pts], [q[1] for q in pts]))
        older = sorted({r["proof_older_sites"] for r in table if r.get("proof_older_sites")})
        out.append(f"{name} proof-path older reads at: {', '.join(older) or 'none'}")
    return "\n".join(out)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--a", required=True, help="A's adb serial")
    ap.add_argument("--a-port", type=int, required=True)
    ap.add_argument("--b", required=True, help="B's adb serial")
    ap.add_argument("--b-port", type=int, required=True)
    ap.add_argument("--a-sees-b", required=True, help="B's alias in A's contacts")
    ap.add_argument("--b-sees-a", required=True, help="A's alias in B's contacts")
    ap.add_argument("-n", type=int, default=300)
    ap.add_argument("--out", default="econ_bench_out")
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)
    a = TestWalletDevice(transport="", name="A", port=args.a_port, serial=args.a, package=PACKAGE)
    b = TestWalletDevice(transport="", name="B", port=args.b_port, serial=args.b, package=PACKAGE)
    for d in (a, b):
        d._resolve_transport()
        d.attach(timeout=40)
    la, lb = Log(a), Log(b)
    la.start()
    lb.start()
    rows: list[dict[str, object]] = []
    stopped: str | None = None
    try:
        with open(os.path.join(args.out, "payments.jsonl"), "w") as fh:
            for n in range(1, args.n + 1):
                p = run_payment(n, la, lb, args.a_sees_b, args.b_sees_a)
                row = timings(p)
                rows.append(row)
                fh.write(json.dumps(row, sort_keys=True) + "\n")
                fh.flush()
                print(f"payment {n}: payer {row['payer_verdict']}, payee {row['payee_verdict']}, "
                      f"tap to done {row['tap_to_all_done_ms']} ms", flush=True)
    except DriverError as e:
        stopped = f"stopped at payment {len(rows) + 1}: {e}"
        print(stopped, file=sys.stderr, flush=True)
    finally:
        la.stop()
        lb.stop()
    a_rows, b_rows = pull(a), pull(b)
    for name, table in (("A", a_rows), ("B", b_rows)):
        with open(os.path.join(args.out, f"econ_metrics_{name}.tsv"), "w", newline="") as fh:
            if table:
                w = csv.DictWriter(fh, fieldnames=list(table[0].keys()), delimiter="\t")
                w.writeheader()
                w.writerows(table)
    summary = summarize(rows, a_rows, b_rows) + (f"\n{stopped}" if stopped else "")
    with open(os.path.join(args.out, "summary.txt"), "w") as fh:
        fh.write(summary + "\n")
    print(summary)
    for d in (a, b):
        d.detach()
    return 1 if stopped else 0


if __name__ == "__main__":
    sys.exit(main())
