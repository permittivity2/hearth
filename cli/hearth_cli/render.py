"""What a command prints: a table or a list of facts in plain words, or with -j the answer as it came.

The API's lists are envelopes, {"items": [...], "total": N, ...}: the items become the rows, one column per key in
the order the first item has them (or the columns the command names, where a record is too wide: a message list
shows uid, date, from, subject), and the other keys of the envelope one line underneath (total 3). An envelope
whose list goes by another name ({"notes": [...]}, {"versions": [...]}) is read the same way; a search answer,
{"results": {"notes": {"hits": [...], "total": N}, ...}}, is one table per source under its name. A single thing
becomes two columns, its keys and their values, a nested thing flattened as limits.mail.limit_mb; a value that
runs over several lines (a note's body, a message's text) comes last, as a block. A boolean reads yes or no, null
reads -, a list of words is joined with commas, a size column reads 1.2 MB, anything deeper is shown as compact
JSON. -j prints the JSON the server sent, pretty, and nothing else, for jq or another program.
"""

import json
import re
import sys

SIZE_COLUMNS = ("size", "bytes")
# control characters and escape sequences have no place on a terminal that prints what another person typed (a chat abuse
# report's comment, a note's title): every C0 and C1 control but newline and tab becomes U+FFFD before it is printed
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
# the names an envelope's list goes by when it is not `items` (the apps' own answers, relayed as they are)
ENVELOPE_KEYS = ("notes", "versions", "notebooks", "mailboxes", "messages", "hits", "folders", "attachments", "shares", "links", "people")


def emit(data, as_json=False, out=None, columns=None):
    out = out or sys.stdout
    if as_json:
        out.write(json.dumps(data, indent=2, ensure_ascii=False) + "\n")
        return
    text = render(data, columns=columns)
    if text:
        out.write(text if text.endswith("\n") else text + "\n")


def _rows(v):
    return isinstance(v, list) and bool(v) and all(isinstance(r, dict) for r in v)


def render(data, columns=None):
    if isinstance(data, dict):
        if isinstance(data.get("items"), list):
            return _envelope(data, "items", columns)
        if isinstance(data.get("results"), dict) and data["results"] and all(isinstance(v, dict) and (_rows(v.get("hits")) or v.get("hits") == [] or isinstance(v.get("items"), list)) for v in data["results"].values()):
            return _sections(data)
        lists = [k for k, v in data.items() if k in ENVELOPE_KEYS and isinstance(v, list) and (_rows(v) or v == [])]
        if len(lists) == 1 and all(not isinstance(v, (dict, list)) for k, v in data.items() if k != lists[0]):
            return _envelope(data, lists[0], columns)
        return facts(data)
    if isinstance(data, list):
        if _rows(data):
            return table(data, columns)
        return "\n".join(scalar(v) for v in data) + "\n"
    return scalar(data) + "\n"


def _envelope(data, key, columns):
    rows = data[key]
    text = table(rows, columns) if rows else "(nothing)\n"
    rest = {k: v for k, v in data.items() if k != key}
    footer = "  ".join(f"{k} {scalar(v)}" for k, v in rest.items() if not isinstance(v, (dict, list)) or k == "counts")
    return text + (footer + "\n" if footer else "")


def _sections(data):
    """A search answer: a line with the words asked, then each source's hits under its name with its total."""
    out = ""
    head = "  ".join(f"{k} {scalar(v)}" for k, v in data.items() if k != "results" and not isinstance(v, dict) and not _rows(v))
    if head:
        out += head + "\n"
    for name, part in data["results"].items():
        rows = part.get("hits") if "hits" in part else part.get("items")
        total = part.get("total", len(rows or []))
        out += f"\n{name} ({total})" + (f": {part['error']}" if part.get("error") else "") + "\n"
        out += table(rows) if rows else "(nothing)\n"
    return out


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
        return _CONTROL.sub("�", v)
    if isinstance(v, list) and all(isinstance(x, (str, int, float)) or x is None for x in v):
        return ", ".join(scalar(x) for x in v) if v else "-"
    return _CONTROL.sub("�", json.dumps(v, ensure_ascii=False, separators=(",", ":")))


def human_size(n):
    """A number of bytes in words: 512 B, 1.2 KB, 3.4 MB, 1.1 GB."""
    try:
        n = float(n)
    except (TypeError, ValueError):
        return scalar(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{int(n)} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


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
    short = [(k, v) for k, v in pairs if "\n" not in v]
    long = [(k, v) for k, v in pairs if "\n" in v]
    text = ""
    if short:
        width = max(len(k) for k, _ in short)
        text = "".join(f"{k.ljust(width)}  {v}\n" for k, v in short)
    for k, v in long:
        text += f"\n{k}:\n{v}" + ("" if v.endswith("\n") else "\n")
    return text


def table(rows, columns=None):
    """Rows of dicts as columns: the keys in the order of their first appearance (or the columns given, those the rows
    have), headers in capitals; a size column in words."""
    found = []
    for r in rows:
        for k in r:
            if k not in found:
                found.append(k)
    wanted = [c for c in columns or () if c in found]
    columns = wanted or found
    cells = [[(human_size(r[c]) if c in SIZE_COLUMNS and isinstance(r[c], (int, float)) else scalar(r[c])) if c in r else "" for c in columns] for r in rows]
    widths = [max(len(c.upper()), *(len(row[i]) for row in cells)) for i, c in enumerate(columns)]
    lines = ["  ".join(c.upper().ljust(widths[i]) for i, c in enumerate(columns)).rstrip()]
    lines += ["  ".join(row[i].ljust(widths[i]) for i in range(len(columns))).rstrip() for row in cells]
    return "\n".join(lines) + "\n"
