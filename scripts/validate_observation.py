#!/usr/bin/env python3
"""Validate an observation-only freeRASP callback journal."""
import argparse
import collections
import json
import math
from pathlib import Path


def validate(path: str) -> dict:
    rows, errors = [], []
    for line_number, line in enumerate(Path(path).read_text().splitlines(), 1):
        try:
            value = json.loads(line)
            if not isinstance(value, dict):
                raise ValueError("expected object")
            rows.append(value)
        except (TypeError, ValueError) as error:
            errors.append(f"line {line_number}: {error}")

    if not rows:
        errors.append("empty journal")
        return {"journal_valid": False, "errors": errors}

    run_id = rows[0].get("run_id")
    last_uptime = -1.0
    callback_counts = collections.Counter()
    completed = 0
    for index, row in enumerate(rows, 1):
        if row.get("schema") != 1 or row.get("sequence") != index:
            errors.append(f"record {index}: invalid schema or sequence")
        if not run_id or row.get("run_id") != run_id:
            errors.append(f"record {index}: inconsistent run ID")
        uptime = row.get("uptime_seconds")
        valid_uptime = (
            isinstance(uptime, (int, float)) and not isinstance(uptime, bool)
            and math.isfinite(uptime) and uptime >= last_uptime
        )
        if not valid_uptime:
            errors.append(f"record {index}: invalid or decreasing uptime")
        else:
            last_uptime = uptime
        fields = row.get("fields")
        if not isinstance(fields, dict):
            errors.append(f"record {index}: invalid fields")
            continue
        if row.get("kind") == "threat":
            case, raw = fields.get("case"), fields.get("raw_value")
            if not isinstance(case, str) or not case or not isinstance(raw, str) or not raw:
                errors.append(f"record {index}: missing threat names")
            else:
                callback_counts[(case, raw)] += 1
        if row.get("kind") == "all_checks_finished":
            completed += 1

    if rows[0].get("kind") != "run_start":
        errors.append("first record must be run_start")
    return {
        "journal_valid": not errors,
        "records": len(rows),
        "all_checks_finished_callbacks": completed,
        "threat_callbacks": [
            {"case": case, "raw_value": raw, "count": count}
            for (case, raw), count in sorted(callback_counts.items())
        ],
        "errors": errors,
        "interpretation": "Counts describe delivered public callbacks only; no detector or bypass verdict."
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("journal")
    arguments = parser.parse_args()
    result = validate(arguments.journal)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    raise SystemExit(0 if result["journal_valid"] else 1)
