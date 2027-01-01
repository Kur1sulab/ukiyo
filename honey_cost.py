"""honey_cost.py — 浮世的代价账本（借鉴 Trapman 的 cost 指标）。

从 live 账本 events.jsonl 的 http 事件按 session 汇总：

    requests / bytes / depth / first_ts / last_ts
    wall_seconds   — 该 session 第一次 http 到最后一次 http 的墙钟秒数
    est_tokens     — bytes / 4（量级估算，不是精确账）
    est_usd        — est_tokens / 1e6 * usd_per_million（默认 $3/M；Trapman 给的口径是 $1–5/M）

只读、零依赖。旧账本的 http 事件没有 bytes 字段时按 0 计（不报错）。
用法：
    python3 honey_cost.py runs/<...>/events.jsonl
    python3 honey_cost.py runs/<...>/events.jsonl --usd-per-million 1.0 --json
"""
from __future__ import annotations

import argparse
import json
import sys

DEFAULT_USD_PER_MILLION = 3.0
BYTES_PER_TOKEN = 4


def load_events(path):
    """读 jsonl 账本；空行/坏行跳过，只保留 dict 事件。"""
    events = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except (ValueError, TypeError):
                continue
            if isinstance(ev, dict):
                events.append(ev)
    return events


def _as_number(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    return None


def summarize(events, usd_per_million=DEFAULT_USD_PER_MILLION):
    """把事件列表汇总成 {totals, sessions}；只看 kind == "http" 的事件。"""
    buckets = {}
    for ev in events:
        if not isinstance(ev, dict) or ev.get("kind") != "http":
            continue
        sid = ev.get("session") or ev.get("ip") or "-"
        row = buckets.get(sid)
        if row is None:
            row = {
                "session": sid, "ip": ev.get("ip", ""),
                "requests": 0, "bytes": 0, "depth": 0,
                "first_ts": None, "last_ts": None,
            }
            buckets[sid] = row
        row["requests"] += 1
        try:
            row["bytes"] += max(0, int(ev.get("bytes") or 0))
        except (TypeError, ValueError):
            pass
        ts = _as_number(ev.get("ts"))
        if ts is not None:
            if row["first_ts"] is None or ts < row["first_ts"]:
                row["first_ts"] = ts
            if row["last_ts"] is None or ts > row["last_ts"]:
                row["last_ts"] = ts
        depth = ev.get("depth")
        if isinstance(depth, int) and not isinstance(depth, bool) and depth > row["depth"]:
            row["depth"] = depth

    rows = []
    for row in buckets.values():
        wall = 0.0
        if row["first_ts"] is not None and row["last_ts"] is not None:
            wall = max(0.0, row["last_ts"] - row["first_ts"])
        tokens = int(round(row["bytes"] / BYTES_PER_TOKEN))
        usd = round(tokens / 1_000_000 * usd_per_million, 6)
        rows.append({
            **row,
            "wall_seconds": round(wall, 3),
            "est_tokens": tokens,
            "est_usd": usd,
        })
    rows.sort(key=lambda r: (-r["requests"], r["session"]))

    totals = {
        "sessions": len(rows),
        "requests": sum(r["requests"] for r in rows),
        "bytes": sum(r["bytes"] for r in rows),
        "est_tokens": sum(r["est_tokens"] for r in rows),
        "est_usd": round(sum(r["est_usd"] for r in rows), 6),
        "usd_per_million": usd_per_million,
        "bytes_per_token": BYTES_PER_TOKEN,
    }
    return {"totals": totals, "sessions": rows}


def render_table(summary):
    """把 summarize() 的结果渲染成一段可读的文本表。"""
    lines = []
    t = summary["totals"]
    lines.append("session           requests     秒  depth      字节    估 token   估 USD")
    for r in summary["sessions"]:
        lines.append(
            f"{r['session'][:16]:<16} {r['requests']:>7} "
            f"{r['wall_seconds']:>6.1f} {r['depth']:>5} {r['bytes']:>8} "
            f"{r['est_tokens']:>10} {r['est_usd']:>9.4f}"
        )
    lines.append(
        f"TOTAL {t['sessions']} sessions, {t['requests']} requests, "
        f"{t['bytes']} bytes, {t['est_tokens']} est tokens, "
        f"${t['est_usd']:.4f} @ ${t['usd_per_million']}/M"
    )
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="honey_cost.py",
        description="浮世代价账本：按 session 汇总被拖时间 / 估算 token / 估算美元（只读）。",
    )
    parser.add_argument("ledger", help="events.jsonl 的路径")
    parser.add_argument("--usd-per-million", type=float,
                        default=DEFAULT_USD_PER_MILLION,
                        help=f"每百万 token 的美元价（默认 {DEFAULT_USD_PER_MILLION}）")
    parser.add_argument("--json", action="store_true", help="输出完整 JSON 而不是表格")
    args = parser.parse_args(argv)

    events = load_events(args.ledger)
    summary = summarize(events, usd_per_million=args.usd_per_million)
    if args.json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        print(render_table(summary))
    return 0


if __name__ == "__main__":
    sys.exit(main())
