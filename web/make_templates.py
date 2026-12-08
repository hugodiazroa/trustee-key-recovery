#!/usr/bin/env python3
"""
Rebuild web/templates/ from data/: the same steps and fields, without any values.
The web page shows a template when there are no results yet.

Only needed after changing what a simulation records:

    python3 shamir/shamir.py --json
    python3 naive-approach/PGP.py --json
    python3 web/make_templates.py
"""
import json
import re
from pathlib import Path

WEB = Path(__file__).resolve().parent
FINGERPRINT = re.compile(r"\s*\b[0-9A-F]{4}(?: [0-9A-F]{4}){9}\b")


def blank(value):
    """Keep the structure and the field names, drop every value."""
    if isinstance(value, dict):
        return {k: v if k == "label" else blank(v) for k, v in value.items()}
    if isinstance(value, list):
        return [blank(v) for v in value]
    return None


def blank_node(node: dict) -> dict:
    node = dict(node)
    if "children" in node:
        node["title"] = FINGERPRINT.sub("", node["title"])
        node["children"] = [blank_node(c) for c in node["children"]]
    elif node["type"] == "message":
        node.update(status="info", text=None)
    elif node["type"] == "value":
        node["value"] = blank(node["value"])
        node["note"] = re.sub(r"^\d+ bytes, ", "", node["note"])  # a size is a result too
    elif node["type"] == "check":
        node["passed"] = None
    return node


def main() -> None:
    for name in ("shamir", "pgp"):
        doc = json.loads((WEB.parent / "data" / f"{name}.json").read_text(encoding="utf-8"))
        if doc["scenario"] != "all":
            raise SystemExit(f"data/{name}.json only has the scenario {doc['scenario']!r}: "
                             "run the script again without --scenario")
        doc.update(scenario=None, generated_at=None,
                   summary={"total": None, "passed": None, "failed": None,
                            "checks": [{**c, "passed": None} for c in doc["summary"]["checks"]]},
                   sections=[blank_node(s) for s in doc["sections"]])
        path = WEB / "templates" / f"{name}.json"
        path.write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"wrote {path}")


if __name__ == "__main__":
    main()
