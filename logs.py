"""Read normalized WAF and nginx logs and join on request_id."""
from datetime import datetime, timezone
import json
import re


def text(value, field, limit=120):
    if not isinstance(value, str) or not value.strip() or len(value) > limit or not value.isprintable():
        raise ValueError(f"некорректное поле {field}")
    return value


def status(value):
    if not re.fullmatch(r"[1-5][0-9]{2}", str(value)):
        raise ValueError("ожидался HTTP-статус")
    return int(value)


def nginx_record(row):
    upstream = row.get("upstream_status")
    return {
        "status": status(row["status"]),
        "upstream": None if upstream in (None, "", "-") else status(upstream),
    }


def waf_record(row):
    stamp = datetime.fromisoformat(row["time"].replace("Z", "+00:00"))
    if stamp.tzinfo is None:
        raise ValueError("укажите часовой пояс в time")
    method = text(row["method"], "method", 20).upper()
    path = text(row["path"].split("?")[0].split("#")[0], "path", 300)
    if not path.startswith("/") or not re.fullmatch("[A-Z]+", method):
        raise ValueError("проверьте method и path")
    if row["action"] not in ("block", "pass"):
        raise ValueError("action должен быть block или pass")
    if not isinstance(row["matches"], list) or not row["matches"]:
        raise ValueError("нужен непустой список matches")
    matches = set()
    for hit in row["matches"]:
        rule = str(hit["id"])
        if not re.fullmatch("[0-9]{1,10}", rule):
            raise ValueError("неверный ID правила")
        matches.add((rule, text(hit["field"], "field")))
    return {
        "time": stamp.astimezone(timezone.utc).isoformat(timespec="milliseconds"),
        "method": method, "path": path, "action": row["action"],
        "matches": sorted(matches),
    }


def read_log(path, parse):
    records = {}
    repeats = 0
    with path.open(encoding="utf-8-sig") as src:
        for line_no, line in enumerate(src, 1):
            if not line.strip():
                continue
            try:
                raw = json.loads(line)
                key = text(raw["request_id"], "request_id")
                record = parse(raw)
                if key in records:
                    if records[key] != record:
                        raise ValueError(f"разные записи с одним request_id {key}")
                    repeats += 1
                else:
                    records[key] = record
            except (KeyError, TypeError, AttributeError, ValueError, OverflowError) as error:
                raise ValueError(f"{path.name}, строка {line_no} — {error}") from error
    return records, repeats


def collect(waf_path, nginx_path=None):
    records, repeats = read_log(waf_path, waf_record)
    if not records:
        raise ValueError("нет событий WAF")
    access, access_repeats = read_log(nginx_path, nginx_record) if nginx_path else ({}, 0)
    events = []
    for key, row in records.items():
        events.append({"id": key, **row, **access.get(key, {})})
    events.sort(key=lambda event: (event["time"], event["id"]))
    return {
        "events": events,
        "repeats": repeats + access_repeats,
        "hasNginx": bool(nginx_path),
        "onlyNginx": len(access.keys() - records.keys()),
    }
