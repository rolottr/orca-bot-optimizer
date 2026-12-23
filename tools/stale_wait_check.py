#!/usr/bin/env python3
"""Read-only detector for stale waiting items, open bot_work rows, and stale Look-Around suggestions."""

import argparse
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _orca_paths import default_bots_root, default_orca_data_dir, detect_bot_home, ro_conn

TERMINAL_DISPATCH_STATUSES = {
    "completed",
    "released",
    "failed",
    "circuit_broken",
    "canceled",
    "cancelled",
}
ITEM_WORD_RE = re.compile(r"\bitem\s*#?(\d+)\b", re.I)


def extract_item_numbers(text):
    return sorted({int(m.group(1)) for m in ITEM_WORD_RE.finditer(text)})


def ts_utc(ms):
    if not ms:
        return None
    val = ms / 1000.0 if ms > 1e11 else ms
    return datetime.fromtimestamp(val, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def load_automations(automations_json=None, orca_cmd=None):
    if automations_json:
        with open(automations_json, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    else:
        cmd = orca_cmd or os.environ.get("ORCA_CLI_COMMAND", "orca")
        res = subprocess.run([cmd, "automations", "list", "--json"], capture_output=True, text=True, timeout=20)
        if res.returncode != 0:
            raise RuntimeError(f"orca automations list exited {res.returncode}: {(res.stderr or res.stdout)[:180]}")
        data = json.loads(res.stdout) if res.stdout.strip() else {}
    payload = data.get("result", data) if isinstance(data, dict) else data
    arr = payload if isinstance(payload, list) else (payload.get("automations", payload.get("items", [])) if isinstance(payload, dict) else [])
    return {a["id"]: a for a in arr if isinstance(a, dict) and a.get("id")}


def detect_default_bot_folder():
    home = detect_bot_home()
    if os.path.isfile(os.path.join(home, "bot.json")):
        return os.path.basename(home)
    return None


def check_stale_waits(
    bot_folder=None,
    bots_root=None,
    orca_data_dir=None,
    automations_json=None,
    orca_cmd=None,
    now_ms=None,
):
    bots_root = os.path.abspath(os.path.expanduser(bots_root or default_bots_root()))
    orca_data_dir = os.path.abspath(os.path.expanduser(orca_data_dir or default_orca_data_dir()))
    if not bot_folder:
        bot_folder = detect_default_bot_folder()
    if not bot_folder:
        raise ValueError("--bot <bot_folder> is required when not running inside a bot home directory")
    if now_ms is None:
        now_ms = int(datetime.now(timezone.utc).timestamp() * 1000)

    bot_json_path = os.path.join(bots_root, bot_folder, "bot.json")
    if not os.path.isfile(bot_json_path):
        raise FileNotFoundError(f"bot.json not found: {bot_json_path}")
    with open(bot_json_path, "r", encoding="utf-8") as fh:
        meta = json.load(fh)
    bot_id = meta["id"]
    bot_name = meta.get("name", bot_folder)

    errors = []
    expired_waiting_items = []
    missing_wake_items = []
    disabled_wake_items = []
    unlinked_waiting_items = []
    stale_open_bot_work = []
    stale_look_around_suggestions = []

    autos_by_id = {}
    autos_loaded = False
    try:
        autos_by_id = load_automations(automations_json=automations_json, orca_cmd=orca_cmd)
        autos_loaded = True
    except Exception as exc:
        errors.append(f"automations: {exc}")

    items_by_number = {}
    db_items = os.path.join(orca_data_dir, "bot-items.sqlite")
    try:
        ci = ro_conn(db_items)
        for r in ci.execute("SELECT number, status, title, owner_bot_id FROM items"):
            items_by_number[int(r["number"])] = {
                "number": int(r["number"]),
                "status": r["status"],
                "title": r["title"] or "",
                "owner_bot_id": r["owner_bot_id"],
            }
        waiting_rows = [
            dict(r)
            for r in ci.execute(
                "SELECT uid, number, title, status FROM items WHERE owner_bot_id=? AND status='waiting' ORDER BY number DESC",
                (bot_id,),
            )
        ]
        for w in waiting_rows:
            links = [
                dict(r)
                for r in ci.execute(
                    "SELECT kind, ref FROM item_links WHERE item_uid=? AND kind='automation'",
                    (w["uid"],),
                )
            ]
            if not links:
                unlinked_waiting_items.append({
                    "item_number": w["number"],
                    "title": w["title"],
                    "note": "No linked automation (may be waiting on a human or cross-bot reply)",
                })
                continue
            if not autos_loaded:
                continue
            item_missing = []
            item_disabled = []
            item_expired = []
            has_healthy_wake = False
            for lk in links:
                aid = lk["ref"]
                auto = autos_by_id.get(aid)
                if not auto:
                    item_missing.append({
                        "item_number": w["number"],
                        "title": w["title"],
                        "automation_id": aid,
                    })
                    continue
                once = auto.get("once")
                by_ms = int(once["by"]) if isinstance(once, dict) and once.get("by") else None
                if auto.get("enabled") is False:
                    item_disabled.append({
                        "item_number": w["number"],
                        "title": w["title"],
                        "automation_id": aid,
                        "automation_name": auto.get("name", ""),
                        "enabled": False,
                        "once_by_ms": by_ms,
                        "once_by_utc": ts_utc(by_ms) if by_ms else None,
                    })
                    continue
                if by_ms is not None and by_ms < now_ms:
                    item_expired.append({
                        "item_number": w["number"],
                        "title": w["title"],
                        "automation_id": aid,
                        "automation_name": auto.get("name", ""),
                        "enabled": auto.get("enabled"),
                        "once_by_ms": by_ms,
                        "once_by_utc": ts_utc(by_ms),
                        "overdue_hours": round((now_ms - by_ms) / 3600000.0, 2),
                    })
                    continue
                has_healthy_wake = True
            if not has_healthy_wake:
                missing_wake_items.extend(item_missing)
                disabled_wake_items.extend(item_disabled)
                expired_waiting_items.extend(item_expired)
        ci.close()
    except Exception as exc:
        errors.append(f"bot-items.sqlite: {exc}")

    db_work = os.path.join(orca_data_dir, "bot-work.sqlite")
    db_orch = os.path.join(orca_data_dir, "orchestration.db")
    try:
        cw = ro_conn(db_work)
        open_work = [
            dict(r)
            for r in cw.execute(
                "SELECT id, dispatch_id, task_id, source, external_id, created_at FROM bot_work "
                "WHERE bot_id=? AND closed_at IS NULL ORDER BY created_at DESC",
                (bot_id,),
            )
        ]
        cw.close()
        if open_work and os.path.exists(db_orch):
            co = ro_conn(db_orch)
            dids = sorted({w["dispatch_id"] for w in open_work if w.get("dispatch_id")})
            dstatus = {}
            for chunk_i in range(0, len(dids), 200):
                ch = dids[chunk_i:chunk_i + 200]
                placeholders = ",".join(["?"] * len(ch))
                q = f"SELECT id, status FROM dispatch_contexts WHERE id IN ({placeholders})"
                for r in co.execute(q, ch):
                    dstatus[r["id"]] = r["status"]
            co.close()
            for w in open_work:
                did = w.get("dispatch_id")
                dst = dstatus.get(did)
                if dst in TERMINAL_DISPATCH_STATUSES:
                    stale_open_bot_work.append({
                        "work_id": w["id"],
                        "dispatch_id": did,
                        "dispatch_status": dst,
                        "task_id": w.get("task_id"),
                        "source": w.get("source"),
                        "external_id": w.get("external_id"),
                        "created_utc": ts_utc(w.get("created_at")),
                    })
    except Exception as exc:
        errors.append(f"bot-work/orchestration: {exc}")

    la_path = os.path.join(orca_data_dir, "bot-look-around.json")
    if os.path.exists(la_path):
        try:
            with open(la_path, "r", encoding="utf-8") as fh:
                la = json.load(fh)
            bot_la = ((la.get("bots") or {}).get(bot_id)) or {}
            for sg in (bot_la.get("suggestions") or []):
                if not isinstance(sg, dict) or sg.get("status") != "open":
                    continue
                blob = " ".join(str(sg.get(k) or "") for k in ("title", "why", "ask", "summary", "body"))
                nums = extract_item_numbers(blob)
                for num in nums:
                    info = items_by_number.get(num)
                    if info and info["status"] in ("done", "canceled"):
                        stale_look_around_suggestions.append({
                            "suggestion_id": sg.get("id"),
                            "suggestion_title": sg.get("title", ""),
                            "referenced_item": num,
                            "item_status": info["status"],
                            "item_title": info["title"],
                            "created_utc": ts_utc(sg.get("createdAt")),
                        })
        except Exception as exc:
            errors.append(f"bot-look-around.json: {exc}")

    return {
        "bot_folder": bot_folder,
        "bot_name": bot_name,
        "bot_id": bot_id,
        "checked_utc": ts_utc(now_ms),
        "expired_waiting_items": expired_waiting_items,
        "missing_wake_items": missing_wake_items,
        "disabled_wake_items": disabled_wake_items,
        "unlinked_waiting_items": unlinked_waiting_items,
        "stale_open_bot_work": stale_open_bot_work,
        "stale_look_around_suggestions": stale_look_around_suggestions,
        "errors": errors,
        "total_findings": (
            len(expired_waiting_items)
            + len(missing_wake_items)
            + len(disabled_wake_items)
            + len(stale_open_bot_work)
            + len(stale_look_around_suggestions)
        ),
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description="Check stale waits, open bot_work rows, and stale Look-Around suggestions.")
    ap.add_argument("--bot", default=None, help="Target bot folder (defaults to current bot home if bot.json exists)")
    ap.add_argument("--bots-root", default=None)
    ap.add_argument("--orca-data-dir", default=None)
    ap.add_argument("--automations-json", default=None)
    ap.add_argument("--json", action="store_true", dest="as_json")
    ap.add_argument("--strict", action="store_true", help="Exit 1 if any stale findings or errors are present")
    args = ap.parse_args(argv)

    try:
        report = check_stale_waits(
            bot_folder=args.bot,
            bots_root=args.bots_root,
            orca_data_dir=args.orca_data_dir,
            automations_json=args.automations_json,
        )
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(f"Stale Wait Check: {report['bot_name']} ({report['bot_folder']}) @ {report['checked_utc']}")
        print(
            f"Summary: expired_waiting_items={len(report['expired_waiting_items'])}, "
            f"missing_wake_items={len(report['missing_wake_items'])}, "
            f"disabled_wake_items={len(report['disabled_wake_items'])}, "
            f"unlinked_waiting_items={len(report['unlinked_waiting_items'])} (info), "
            f"stale_open_bot_work={len(report['stale_open_bot_work'])}, "
            f"stale_look_around_suggestions={len(report['stale_look_around_suggestions'])}, "
            f"errors={len(report['errors'])}"
        )
        for item in report["expired_waiting_items"]:
            print(
                f"  [EXPIRED WAIT] item #{item['item_number']} -> auto {item['automation_id'][:8]} "
                f"(once_by={item['once_by_utc']}, overdue={item['overdue_hours']}h, enabled={item['enabled']}): {item['title']}"
            )
        for item in report["missing_wake_items"]:
            print(
                f"  [MISSING WAKE] item #{item['item_number']} -> missing auto {item['automation_id']}: {item['title']}"
            )
        for item in report["disabled_wake_items"]:
            print(
                f"  [DISABLED WAKE] item #{item['item_number']} -> disabled auto {item['automation_id'][:8]} "
                f"(name={item['automation_name']}, once_by={item['once_by_utc']}): {item['title']}"
            )
        for item in report["unlinked_waiting_items"]:
            print(
                f"  [UNLINKED WAIT] item #{item['item_number']} ({item['note']}): {item['title']}"
            )
        for bw in report["stale_open_bot_work"]:
            print(
                f"  [STALE BOT_WORK] work={bw['work_id']} dispatch={bw['dispatch_id']} "
                f"(dispatch_status={bw['dispatch_status']}, created={bw['created_utc']})"
            )
        for sg in report["stale_look_around_suggestions"]:
            print(
                f"  [STALE LA SUGGESTION] {sg['suggestion_id']} references #{sg['referenced_item']} "
                f"({sg['item_status']}): {sg['suggestion_title']}"
            )
        for err in report["errors"]:
            print(f"  [ERROR] {err}")

    if args.strict and (report["total_findings"] > 0 or report["errors"]):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
