"""What a command prints: a table or a list of facts in plain words, or with -j the answer as it came.

The API's lists are envelopes, {"items": [...], "total": N, ...}: the items become the rows, one column per key in
the order the first item has them, and the other keys of the envelope one line underneath (total 3). A single
thing becomes two columns, its keys and their values, a nested thing flattened as limits.mail.limit_mb. A boolean
reads yes or no, null reads -, a list of words is joined with commas, anything deeper is shown as compact JSON.
-j prints the JSON the server sent, pretty, and nothing else, for jq or another program.
"""

import json
import sys


def emit(data, as_json=False, out=None):
    out = out or sys.stdout
    if as_json:
        out.write(json.dumps(data, indent=2, ensure_ascii=False) + "\n")
        return
    text = render(data)
    if text:
        out.write(text if text.endswith("\n") else text + "\n")


def render(data):
    if isinstance(data, dict):
        if isinstance(data.get("items"), list):
            rows = data["items"]
            text = table(rows) if rows else "(nothing)\n"
            rest = {k: v for k, v in data.items() if k != "items"}
            footer = "  ".join(f"{k} {scalar(v)}" for k, v in rest.items() if not isinstance(v, (dict, list)) or k == "counts")
            return text + (footer + "\n" if footer else "")
        return facts(data)
    if isinstance(data, list):
        if data and all(isinstance(r, dict) for r in data):
            return table(data)
        return "\n".join(scalar(v) for v in data) + "\n"
    return scalar(data) + "\n"


def scalar(v):
    if v is None:
        return "-"
    if v is True:
        return "yes"
    if v is False:
        return "no"
    if isinstance(v, (int, float)):
        return str(v)
    if isinstance(v, str):
        return v
    if isinstance(v, list) and all(isinstance(x, (str, int, float)) or x is None for x in v):
        return ", ".join(scalar(x) for x in v) if v else "-"
    return json.dumps(v, ensure_ascii=False, separators=(",", ":"))


def flatten(d, prefix=""):
    """Nested facts as dotted keys, one level after another."""
    out = []
    for k, v in d.items():
        key = f"{prefix}{k}"
        if isinstance(v, dict) and v and all(not isinstance(x, (dict, list)) or isinstance(x, dict) for x in v.values()):
            out.extend(flatten(v, key + "."))
        else:
            out.append((key, scalar(v)))
    return out


def facts(d):
    pairs = flatten(d)
    if not pairs:
        return "(nothing)\n"
    width = max(len(k) for k, _ in pairs)
    return "".join(f"{k.ljust(width)}  {v}\n" for k, v in pairs)


def table(rows):
    """Rows of dicts as columns: the keys in the order of their first appearance, headers in capitals."""
    columns = []
    for r in rows:
        for k in r:
            if k not in columns:
                columns.append(k)
    cells = [[scalar(r[c]) if c in r else "" for c in columns] for r in rows]
    widths = [max(len(c.upper()), *(len(row[i]) for row in cells)) for i, c in enumerate(columns)]
    lines = ["  ".join(c.upper().ljust(widths[i]) for i, c in enumerate(columns)).rstrip()]
    lines += ["  ".join(row[i].ljust(widths[i]) for i in range(len(columns))).rstrip() for row in cells]
    return "\n".join(lines) + "\n"
