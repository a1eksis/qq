#!/usr/bin/env python3
"""Persistent hill-climb metric tracker for qq (stores append-only snapshots in .local/bench/history.jsonl)."""
import argparse
import datetime
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HIST = os.path.join(ROOT, ".local", "bench", "history.jsonl")


def git_rev():
    try:
        return subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, text=True, stderr=subprocess.DEVNULL).strip()
    except Exception:
        return "uncommitted"


def load_history():
    if not os.path.isfile(HIST):
        return []
    rows = []
    with open(HIST) as f:
        for ln in f:
            ln = ln.strip()
            if ln:
                rows.append(json.loads(ln))
    return rows


def cmd_record(args):
    metrics = {}
    for item in args.metric:
        if "=" not in item:
            sys.exit(f"bad --metric (want k=v): {item}")
        k, v = item.split("=", 1)
        metrics[k.strip()] = float(v.strip())
    if args.json_file:
        with open(args.json_file) as f:
            metrics.update({k: float(v) for k, v in json.load(f).items()})
    row = {
        "ts": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
        "round": args.round,
        "note": args.note or "",
        "git": git_rev(),
        "metrics": metrics,
    }
    os.makedirs(os.path.dirname(HIST), exist_ok=True)
    with open(HIST, "a") as f:
        f.write(json.dumps(row, sort_keys=True) + "\n")
    print(f"recorded {len(metrics)} metrics for round '{args.round}' ({row['git']}) -> {HIST}")


def cmd_report(args):
    rows = load_history()
    if not rows:
        print("no snapshots yet")
        return
    all_keys = sorted({k for r in rows for k in r["metrics"]})
    if args.filter:
        all_keys = [k for k in all_keys if args.filter in k]
    print(f"# qq Hill-Climb History ({len(rows)} snapshots, {len(all_keys)} metrics)\n")
    print("| Metric | First | Prev | Latest | Best | Delta vs First | Delta vs Prev |")
    print("|---|---:|---:|---:|---:|---:|---:|")
    for k in all_keys:
        vals = [(r["round"], r["metrics"][k]) for r in rows if k in r["metrics"]]
        first = vals[0][1]
        latest = vals[-1][1]
        prev = vals[-2][1] if len(vals) >= 2 else latest
        higher_better = k.endswith("_mibs") or k.endswith("_locs") or k.endswith("_ops")
        best = max(v for _, v in vals) if higher_better else min(v for _, v in vals)

        def fmt_d(cur, ref):
            if ref == 0:
                return "—"
            pct = (cur - ref) / abs(ref) * 100.0
            good = (pct > 0) if higher_better else (pct < 0)
            tag = "OK" if (abs(pct) >= 0.5 and good) else ("REG" if abs(pct) >= 2.0 and not good else "=")
            return f"{pct:+.1f}% {tag}"

        def fv(v):
            return f"{v:,.0f}" if abs(v) >= 1000 and v == int(v) else f"{v:,.2f}"

        print(f"| `{k}` | {fv(first)} | {fv(prev)} | {fv(latest)} | **{fv(best)}** | {fmt_d(latest, first)} | {fmt_d(latest, prev)} |")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("record")
    r.add_argument("round")
    r.add_argument("--note", default="")
    r.add_argument("-m", "--metric", action="append", default=[])
    r.add_argument("--json-file", default="")
    r.set_defaults(func=cmd_record)
    p = sub.add_parser("report")
    p.add_argument("--filter", default="")
    p.set_defaults(func=cmd_report)
    args = ap.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
