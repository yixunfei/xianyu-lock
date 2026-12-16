"""Fail closed on expired, unrecorded, or changed Rust advisory exceptions."""
import datetime
import json
from pathlib import Path
import tomllib


def validate(records, ignored, packages, today):
    errors = []
    ids = [record["advisory"] for record in records]
    if len(set(ids)) != len(ids) or set(ids) != set(ignored):
        errors.append("deny.toml ignores must exactly match recorded exceptions")
    for record in records:
        identifier = record["advisory"]
        if today >= datetime.date.fromisoformat(record["expires"]):
            errors.append(f"{identifier}: exception expired; review required")
        if not all(record.get(key) for key in ("approved", "reason", "review", "follow_up")):
            errors.append(f"{identifier}: incomplete approval record")
        versions = {p["version"] for p in packages if p["name"] == record["package"]}
        if versions != {record["version"]}:
            errors.append(f"{identifier}: package version changed; review required")
    return errors


def main():
    root = Path(__file__).resolve().parent.parent
    records = json.loads((root / "rust/advisory-exceptions.json").read_text(encoding="utf-8"))
    config = tomllib.loads((root / "rust/deny.toml").read_text(encoding="utf-8"))
    lock = tomllib.loads((root / "rust/Cargo.lock").read_text(encoding="utf-8"))
    errors = validate(records, config["advisories"]["ignore"], lock["package"],
                      datetime.datetime.now(datetime.timezone.utc).date())
    if errors:
        raise SystemExit("\n".join(errors))
    print(f"Checked {len(records)} time-limited advisory exception(s).")


if __name__ == "__main__":
    main()
