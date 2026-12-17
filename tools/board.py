"""Generate, import and verify A4 boards offline. All paths are explicit CLI inputs.

The authored JSON owns the rows. Rendered statistics and the source receipt live
in meta.derived. Import records fingerprints of individual nonconforming legacy
fields in meta.legacy_fields, so editing one row does not relax new-write rules.
The master keeps directory entries in meta.portfolio and its authored rows in
items. A historical summary refers to its authored row by the existing ID.
"""

import argparse
import ctypes
from collections import Counter
from copy import deepcopy
from datetime import date, datetime, timedelta, timezone
import hashlib
from html import escape, unescape
from html.parser import HTMLParser
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from urllib.parse import quote, unquote, urlsplit


ACTIVE = {"open", "wip", "review"}
TERMINAL = {"done", "parked", "dropped"}
LEGACY_COUNTS = ("item_count", "open_count", "alias_count", "island_fnv1a")
NEW_ROW = json.loads(Path(__file__).with_name("board_schema.json").read_text(
    encoding="utf-8"))["$defs"]["newRow"]


MIN_FREE_GB = 3.0       # the owner's free-memory floor for a heavy run (R-66)
TEST_FREE_GB = 3.5      # while a selftest or test suite runs
LOW_MEMORY = 3          # exit code: refused before any render, and the selftest's "waiting, not failing" code


class LowMemory(Exception):
    """Free memory is under the floor (R66); a wait, never a defect. Python's own MemoryError is not this."""


def free_gb():
    """Free physical memory in GB (Windows GlobalMemoryStatusEx, as tools/codex-task.py reads it); None when unreadable."""
    class Status(ctypes.Structure):
        _fields_ = [("length", ctypes.c_ulong), ("load", ctypes.c_ulong), ("total", ctypes.c_ulonglong),
                    ("avail", ctypes.c_ulonglong), ("tpage", ctypes.c_ulonglong), ("apage", ctypes.c_ulonglong),
                    ("tvirt", ctypes.c_ulonglong), ("avirt", ctypes.c_ulonglong), ("ext", ctypes.c_ulonglong)]
    try:
        status = Status(ctypes.sizeof(Status))
        if not ctypes.WinDLL("kernel32").GlobalMemoryStatusEx(ctypes.byref(status)):
            return None
        return status.avail / 1024**3
    except (AttributeError, OSError, ValueError):
        return None


def memory_floor(testing=None):
    testing = ("unittest" in sys.modules or "--selftest" in sys.argv) if testing is None else testing
    return TEST_FREE_GB if testing else MIN_FREE_GB


def require_memory():
    """Refuse a render when free memory is under the floor. An unreadable reading does not block (fail open on the probe only)."""
    free, floor = free_gb(), memory_floor()
    if free is not None and free < floor:
        raise LowMemory(f"free memory {free:.1f} GB is under the {floor:g} GB floor; nothing was written")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON member: " + key)
        result[key] = value
    return result


def invalid_constant(value):
    raise ValueError("invalid JSON number: " + value)


def parse_json(raw):
    return json.loads(raw, object_pairs_hook=unique_object, parse_constant=invalid_constant)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    # Type-sensitive comparison, including false vs 0 and null vs a missing key.
    return json.dumps(value, ensure_ascii=True, allow_nan=False, sort_keys=True,
                      separators=(",", ":"))


def compact(value):
    text = json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
    return (text.replace("<", r"\u003c").replace("\u2028", r"\u2028")
            .replace("\u2029", r"\u2029").encode("utf-8", "backslashreplace").decode("utf-8"))


def ordered_row(row, order):
    keys = dict.fromkeys(("id", "status", *order, *row))
    return {key: row[key] for key in keys if key in row}


def row_lines(doc):
    order = doc["meta"].get("key_order", [])
    return [compact(ordered_row(row, order)) for row in doc["items"]]


def serialize(doc, lines=None):
    """One wire format for both board.json and the TRACKER element."""
    if lines is None:
        lines = row_lines(doc)
    members = []
    for key, value in doc.items():
        encoded = "[\n" + ",\n".join(lines) + "\n]" if key == "items" else compact(value)
        members.append(compact(key) + ":" + encoded)
    return "{\n" + ",\n".join(members) + "\n}\n"


def fnv1a(text):
    value = 0x811C9DC5
    for low in text.encode("utf-16-le", "surrogatepass")[::2]:
        value = ((value ^ low) * 0x01000193) & 0xFFFFFFFF
    return f"{value:08x}"


def wire_lines(raw):
    lines = []
    for line in raw.split("\n"):
        line = line.strip().removeprefix(",")
        if line.startswith('{"id":"'):
            lines.append(line.removesuffix(","))
    return lines


def string_list(value):
    return isinstance(value, list) and all(isinstance(v, str) and v for v in value)


def js_truth(value):
    # JSON objects and arrays, even empty ones, are truthy in the agreed predicate.
    return isinstance(value, (dict, list)) or bool(value)


def ready_ids(doc):
    rows = doc["items"]
    live = [r for r in rows if not r.get("same_as")]
    unfinished = {r.get("phase") for r in live if r["status"] not in TERMINAL}
    locked = {b for a, b in doc["meta"].get("phase_gates", []) if a in unfinished}
    finished = {r["id"] for r in rows if r["status"] in TERMINAL}
    return [r["id"] for r in live if r["status"] in ACTIVE and r.get("phase") not in locked
            and not js_truth(r.get("blocked_by_ext"))
            and all(n.startswith("?") or n in finished for n in (r.get("needs") or []))]


def audit_ready(doc):
    """Read the parsed artifact by the literal A4 predicate, independent of ready_ids."""
    rows = doc["items"]
    by_id = {r["id"]: r for r in rows}
    locks = set()
    for source, target in doc["meta"].get("phase_gates", []):
        if any(not r.get("same_as") and r.get("phase") == source and r["status"] not in TERMINAL
               for r in rows):
            locks.add(target)
    result = []
    for row in rows:
        if row.get("same_as") or row["status"] not in ACTIVE or row.get("phase") in locks:
            continue
        if js_truth(row.get("blocked_by_ext")):
            continue
        if all(n.startswith("?") or by_id.get(n, {}).get("status") in TERMINAL
               for n in row.get("needs") or []):
            result.append(row["id"])
    return result


def counts(doc, ready):
    rows = doc["items"]
    live = [r for r in rows if not r.get("same_as")]
    statuses = Counter(dict.fromkeys(NEW_ROW["properties"]["status"]["enum"], 0))
    statuses.update(r["status"] for r in live)
    phases = dict.fromkeys(doc["meta"].get("phases", {}), 0)
    for row in live:
        phase = row.get("phase") or ""
        phases[phase] = phases.get(phase, 0) + 1
    return {"item_count": len(rows), "canonical_count": len(live), "open_count": statuses["open"],
            "alias_count": len(rows) - len(live), "status_counts": dict(statuses),
            "phase_counts": phases, "ready_count": len(ready), "ready_ids": ready}


def audit_counts(doc):
    rows = doc["items"]
    status = dict.fromkeys(NEW_ROW["properties"]["status"]["enum"], 0)
    phase = dict.fromkeys(doc["meta"].get("phases", {}), 0)
    aliases_seen = 0
    for row in rows:
        if row.get("same_as"):
            aliases_seen += 1
        else:
            name = row["status"]
            status[name] = status.get(name, 0) + 1
            name = row.get("phase") or ""
            phase[name] = phase.get(name, 0) + 1
    ready = audit_ready(doc)
    return {"item_count": len(rows), "canonical_count": sum(status.values()),
            "alias_count": aliases_seen, "open_count": status["open"], "status_counts": status,
            "phase_counts": phase, "ready_ids": ready, "ready_count": len(ready)}


def inventory(doc):
    ids = {row["id"] for row in doc["items"]}
    unresolved = {}
    for row in doc["items"]:
        missing = [n for n in row.get("needs") or [] if not n.startswith("?") and n not in ids]
        if missing:
            unresolved[row["id"]] = missing
    return {"phase_gates": doc["meta"].get("phase_gates", []), "unresolved_local_needs": unresolved,
            "unmapped_status_ids": [r["id"] for r in doc["items"] if r["status"] not in ACTIVE | TERMINAL]}


def aliases(rows):
    by_id = {r["id"]: r for r in rows}
    resolved = {}
    for row in rows:
        current = row["id"]
        chain = set()
        while by_id[current].get("same_as") and current not in resolved:
            require(current not in chain, f"{current}: alias cycle")
            chain.add(current)
            targets = by_id[current]["same_as"]
            if isinstance(targets, str):
                targets = [targets]
            require(string_list(targets) and len(targets) == 1, f"{current}: ambiguous alias")
            current = targets[0]
            require(current in by_id, f"{row['id']}: missing alias target {current}")
        resolved.update(dict.fromkeys(chain, resolved.get(current, current)))
    return resolved


def field_matches(value, rule):
    """Only the keywords used in the shipped new-row property definitions."""
    if rule is False:
        return False
    if "enum" in rule:
        return value in rule["enum"]
    if "type" not in rule:
        return True
    kinds = rule["type"]
    if isinstance(kinds, str):
        kinds = [kinds]
    types = {"string": str, "null": type(None), "object": dict, "array": list}
    if not isinstance(value, tuple(types[k] for k in kinds)):
        return False
    if isinstance(value, str):
        return len(value) >= rule.get("minLength", 0) and (
            "pattern" not in rule or re.fullmatch(rule["pattern"], value) is not None)
    if isinstance(value, list) and "items" in rule:
        return len(value) <= rule.get("maxItems", len(value)) and all(field_matches(v, rule["items"]) for v in value)
    return True


def proof_present(value):
    if isinstance(value, str):
        return value.strip().lower() not in {"", "fail", "failed", "skipped", "not verified", "unknown"}
    if isinstance(value, dict):
        return any(proof_present(v) for v in value.values())
    return isinstance(value, list) and any(proof_present(v) for v in value)


PLACEHOLDERS = {"tbd", "todo", "n/a", "na", "none", "pending", "placeholder", "-", "?"}


PROOF_SHA = re.compile(r"(?<![0-9A-Za-z])(?=[0-9a-f]*\d)(?:(?=[0-9a-f]*[a-f])[0-9a-f]{7,40}|[0-9]{40})(?![0-9A-Za-z])")
PROOF_PR = re.compile(r"#\d+|(?<![A-Za-z])PR\s*\d+", re.IGNORECASE)
PROOF_URL = re.compile(r"https?://(?:[A-Za-z0-9-]+\.)+[A-Za-z0-9-]+", re.IGNORECASE)
PROOF_SEG = r"[A-Za-z0-9_.@+-]+"
PROOF_DRIVE = re.compile(rf"[A-Za-z]:\\(?:{PROOF_SEG}\\)*{PROOF_SEG}")
PROOF_REL = re.compile(rf"{PROOF_SEG}(?:[/\\]{PROOF_SEG})+")
PROOF_FILE = re.compile(r"[A-Za-z0-9_.@+-]*\.[A-Za-z]{1,5}")
PROOF_DIRS = {"ledger", "docs", "tools", "boards", "owner", "prompts", "ops", "rules", "claude-config", ".claude"}


def proof_token(text):
    """True when the text names a concrete thing to check: a file path, a git sha, a PR reference or a URL."""
    if PROOF_SHA.search(text) or PROOF_PR.search(text) or PROOF_URL.search(text):
        return True
    for word in text.split():
        word = word.strip("`'\"(),;:.")
        if PROOF_DRIVE.fullmatch(word):
            return True
        parts = word.replace("\\", "/").split("/")
        if PROOF_REL.fullmatch(word) and (parts[0].lower() in PROOF_DIRS or PROOF_FILE.fullmatch(parts[-1])):
            return True
    return False


def real_evidence(value):
    """Evidence that can close a row behind a phase lock: proof, not a placeholder, and one concrete proof token."""
    if isinstance(value, str):
        return proof_present(value) and value.strip().lower() not in PLACEHOLDERS and proof_token(value)
    if isinstance(value, dict):
        return any(real_evidence(v) for v in value.values())
    return isinstance(value, list) and any(real_evidence(v) for v in value)


def calendar_date(value):
    """The whole value is a real YYYY-MM-DD date, today or at most one day ahead (closing dates are never in the future)."""
    text = str(value).strip()
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text) is None:
        return False
    try:
        return date.fromisoformat(text) <= date.today() + timedelta(days=1)
    except ValueError:
        return False


WAITS_ON = re.compile(r"nothing|(?:owner|dev|row|phase|dependency):\s*\S.*|guard\b.*", re.DOTALL)


def waits_on_issue(row, board):
    """OI-20261216-dec41-04: a live row on a board that requires it names what it waits on."""
    if row["status"] in TERMINAL:
        return None
    value = row.get("waits_on")
    if isinstance(value, str) and WAITS_ON.fullmatch(value):
        return None
    return (f"{board}: {row['id']} ({row['status']}) needs waits_on: nothing, or owner: / dev: / row: / dependency: / guard / phase: "
            f"(found {value!r})")


def field_issues(row, phases):
    issues = set(NEW_ROW["required"]).difference(row)
    for field, rule in NEW_ROW["properties"].items():
        if field in row and not field_matches(row[field], rule):
            issues.add(field)
    if row.get("phase") not in phases:
        issues.add("phase")
    return issues


def fingerprint(row, field):
    return digest(canonical(row[field]).encode("ascii")) if field in row else "absent"


def reservations(meta):
    result = set()
    for key in ("reserved_ids", "retired_ids"):
        values = meta.get(key, [])
        require(string_list(values) and len(set(values)) == len(values), f"invalid meta.{key}")
        result.update(values)
    return result


def validate(doc, *, importing=False, previous=None):
    """Validate structure and references. Only import may attach legacy annotations.

    previous maps row ID to status on the last verified page of this board, when there is one."""
    require(isinstance(doc, dict) and isinstance(doc.get("meta"), dict)
            and isinstance(doc.get("items"), list), "expected a meta object and an items array")
    meta, rows = doc["meta"], doc["items"]
    require(isinstance(meta.get("derived", {}), dict), "invalid meta.derived")
    phases = meta.get("phases", {})
    require(isinstance(phases, dict) and all(phases)
            and all(isinstance(v, (dict, str)) for v in phases.values()), "invalid meta.phases")
    if "phase_order" in meta:
        order = meta["phase_order"]
        require(string_list(order) and len(order) == len(phases) and set(order) == set(phases),
                "phase_order must list the declared phases once")
    order = meta.get("key_order", [])
    require(string_list(order) and len(set(order)) == len(order)
            and all(re.fullmatch(r"[a-z_]{1,32}", key) for key in order), "invalid meta.key_order")
    gates = meta.get("phase_gates", [])
    require(isinstance(gates, list) and all(string_list(g) and len(g) == 2
            and all(p in phases for p in g) for g in gates), "invalid phase_gates or undeclared phase")
    legacy = meta.get("legacy_fields", {})
    require(isinstance(legacy, dict), "invalid meta.legacy_fields")
    seen = set()
    retired = reservations(meta)
    for row in rows:
        require(isinstance(row, dict) and isinstance(row.get("id"), str) and row["id"].strip(),
                "missing or invalid row id")
        key = row["id"]
        require(key not in seen and key not in retired, f"duplicate or reserved id {key}")
        seen.add(key)
        require(isinstance(row.get("status"), str) and row["status"], f"{key}: invalid status")
        require(row.get("phase") is None or isinstance(row["phase"], str), f"{key}: invalid phase")
        require(not js_truth(row.get("needs")) or string_list(row["needs"]), f"{key}: invalid needs")
        require(row.get("same_as") is None or isinstance(row["same_as"], (list, str)), f"{key}: invalid same_as")
        require("owner_input_ids" not in row or string_list(row["owner_input_ids"]),
                f"{key}: invalid owner_input_ids")
        issues = field_issues(row, phases)
        if meta.get("waits_on_required") is True and not importing:
            problem = waits_on_issue(row, str(meta.get("title") or meta.get("project") or "board"))
            require(problem is None, problem)
        permitted = legacy.get(key, {})
        require(isinstance(permitted, dict), f"{key}: invalid legacy field receipt")
        missing_proof = (row["status"] == "done" and not row.get("same_as") and
                         not all(proof_present(row.get(f)) for f in ("acceptance", "evidence")))
        if importing:
            if missing_proof:
                # This exception belongs to a historical closure, never a later transition to done.
                issues.add("status")
                extra = row.setdefault("extra", {})
                require(isinstance(extra, dict), f"{key}: cannot annotate legacy closure in extra")
                extra["legacy_unverified"] = True
            if issues:
                legacy[key] = {field: fingerprint(row, field) for field in sorted(issues)}
        else:
            if missing_proof:
                require(permitted.get("status") == fingerprint(row, "status")
                        and isinstance(row.get("extra"), dict) and row["extra"].get("legacy_unverified") is True,
                        f"{key}: closure needs acceptance and evidence")
                # The exemption ends when the row leaves its imported closure.
                require(not previous or previous.get(key) == "done",
                        f"{key}: reopened historical closure needs acceptance and evidence")
            for field in sorted(issues):
                require(permitted.get(field) == fingerprint(row, field), f"{key}: invalid {field}")
            if "owner_words" in permitted:
                require(permitted["owner_words"] == fingerprint(row, "owner_words"),
                        f"{key}: historical owner_words changed")
    require(set(legacy) <= seen, "legacy row missing; retain its historical ID and fields")
    if not importing:
        unfinished = {r.get("phase") for r in rows if not r.get("same_as") and r["status"] not in TERMINAL}
        locked = {b for a, b in gates if a in unfinished}
        for row in rows:
            # A phase lock orders work, it is not acceptance: a done row that carries evidence and a closing date may close behind it.
            closed = row["status"] == "done" and real_evidence(row.get("evidence")) and calendar_date(row.get("closed"))
            require(row.get("same_as") or row.get("phase") not in locked or closed or row["status"] not in ("wip", "done"),
                    f"{row['id']}: {row['status']} in a locked phase")
    if previous:
        gone = set(previous) - seen - retired
        require(not gone, "removed IDs need an alias or retirement entry: " + ", ".join(sorted(gone)))
    if importing and legacy:
        meta["legacy_fields"] = legacy
    return aliases(rows)


class Page(HTMLParser):
    """Read actual elements; comments, script text and attribute text cannot declare an island."""

    def __init__(self, text, *, island_only=False):
        super().__init__(convert_charrefs=False)
        self.island_only = island_only
        self.islands = []
        self.inside = False
        self.raw = ""
        self.ids = Counter()
        self.links = {}
        self.hrefs = []
        self.tasks = {}
        self.receipt = None
        self.count_text = None
        self.in_count = False
        self.text_link = None
        self.in_text_link = False
        self.feed(text)
        self.close()
        require(len(self.islands) == 1 and not self.inside, "expected one complete TRACKER island")
        self.raw = self.islands[0]
        self.doc = parse_json(self.raw)

    def handle_starttag(self, tag, attrs):
        attr = dict(attrs)
        ids = [v for k, v in attrs if k == "id"]
        if tag == "script" and "TRACKER" in ids and ("type", "application/json") in attrs:
            require(ids == ["TRACKER"] and
                    [v for k, v in attrs if k == "type"] == ["application/json"],
                    "ambiguous TRACKER element")
            self.inside = True
            self.raw = ""
        if self.island_only:
            return
        if tag in ("a", "details", "header", "script"):
            require(len(attrs) == len(attr), "ambiguous attributes on board element")
        require(not (tag == "base" and "href" in attr), "unexpected base URL for board links")
        if tag == "script":
            require("src" not in attr and attr.get("type") != "module", "board script must be embedded")
        self.ids.update(v for v in ids if v is not None)
        if tag == "header" and "data-as-of" in attr:
            require(self.receipt is None, "multiple displayed board receipts")
            self.receipt = (attr["data-as-of"], attr.get("data-source"))
        if tag == "p" and attr.get("id") == "board-counts":
            self.in_count = True
            self.count_text = ""
        if tag == "a":
            self.hrefs.append(attr.get("href", ""))
            if "data-link" in attr:
                key = attr["data-link"]
                require(key not in self.links, "duplicate board or task link")
                self.links[key] = attr.get("href", "")
        if tag == "span" and "data-link" in attr:  # remote link shown as text: its URL is the <code> text
            require(attr["data-link"] not in self.links, "duplicate board or task link")
            self.links[attr["data-link"]] = ""
            self.text_link = attr["data-link"]
        if tag == "code" and self.text_link:
            self.in_text_link = True
        if tag == "details" and "data-ready" in attr:
            self.tasks[attr.get("id")] = (attr.get("data-ready"), attr.get("data-status"), attr.get("data-target"))

    def handle_data(self, data):
        if self.inside:
            self.raw += data
        elif self.in_count:
            self.count_text += data
        elif self.in_text_link:
            self.links[self.text_link] += data

    def handle_entityref(self, name):
        self.handle_data(unescape(f"&{name};"))

    def handle_charref(self, name):
        self.handle_data(unescape(f"&#{name};"))

    def handle_endtag(self, tag):
        if tag == "p":
            self.in_count = False
        if tag == "code":
            self.in_text_link = False
        if tag == "span":
            self.text_link = None
        if tag == "script" and self.inside:
            self.islands.append(self.raw)
            self.inside = False


def check_wire(doc, raw):
    lines = wire_lines(raw)
    items = doc["items"]
    require(len(lines) == len(items), "physical item-line count differs from items")
    order = doc["meta"].get("key_order", [])
    for line, row in zip(lines, items):
        actual = parse_json(line)
        require(canonical(actual) == canonical(row), f"{row['id']}: physical row differs from item")
        keys = list(actual)
        require(keys[:2] == ["id", "status"] and
                [k for k in keys if k in order] == [k for k in order if k in keys],
                f"{row['id']}: physical keys disagree with id, status or meta.key_order")
    return fnv1a("\n".join(lines))


def legacy_check(page):
    """Check any published legacy receipt before importing or using its counts."""
    original = page.doc
    doc = deepcopy(original)
    validate(doc, importing=True)
    derived = original["meta"].get("derived")
    if derived is not None:
        require(isinstance(derived, dict), "invalid legacy meta.derived")
        want = audit_counts(doc)
        want["island_fnv1a"] = check_wire(original, page.raw)
        required = set(LEGACY_COUNTS) - {"alias_count"}
        for key in required | (derived.keys() & want.keys()):
            require(key in derived and canonical(derived[key]) == canonical(want[key]),
                    f"stale legacy {key}")
    return doc


def href(value):
    require(isinstance(value, str) and value and value == value.strip()
            and not re.search(r"[\x00-\x1f\x7f\\]", value), "invalid board link")
    parts = urlsplit(value)
    require(not value.startswith("//") and parts.scheme.lower() in ("", "http", "https")
            and (not parts.scheme or parts.hostname), "unsafe or incomplete board link")
    return value


def valid_link(value):
    """True when href() would accept the value; an invalid observation link is only incomplete."""
    try:
        href(value)
    except ValueError:
        return False
    return True


def fragment(key):
    return "#" + quote(key, safe="/")


def navigation(meta):
    return {"master": href(meta.get("master_href", "master.html")),
            "operator": href(meta.get("operator_href", "../owner/operator-todo.html"))}


def link(role, target, label, text_remote=True):
    if text_remote and urlsplit(href(target)).scheme:  # remote: visible, selectable text, never an href (island pages are self-contained)
        return (f'<span data-link="{escape(role)}">{escape(label)} '
                f'<code>{escape(target)}</code></span>')
    return (f'<a data-link="{escape(role)}" href="{escape(href(target))}">'
            f'{escape(label)}</a>')


def display(value):
    if value is None:
        return "unknown"
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False, indent=2)


def render_row(row, redirects, ready):
    key = row["id"]
    dest = redirects.get(key, key)
    worker = display(row.get("who"))
    if "who" in row and row["who"] is None:
        worker = "unassigned"
    summary = [escape(key), escape(display(row.get("title") or key)), escape(row["status"]),
               "Worker " + escape(worker)]
    if isinstance(row.get("waits_on"), str) and row["waits_on"]:
        summary.insert(3, "Waits on " + escape(row["waits_on"]))
    if "pri" in row:
        summary.append("Priority " + escape(display(row["pri"])))
    if key in ready:
        summary.append("Ready")
    fields = [f"<dt>{escape(name)}</dt><dd>{escape(display(value))}</dd>"
              for name, value in row.items() if name not in ("id", "title", "status", "who", "pri", "waits_on")]
    target = link("task:" + key, fragment(dest), "Alias of " + dest if dest != key else key)
    return (f'<details id="{escape(key)}" data-status="{escape(row["status"])}" '
            f'data-ready="{str(key in ready).lower()}" data-target="{escape(dest)}">'
            f'<summary>{" · ".join(summary)}</summary>{target}<dl>{"".join(fields)}</dl></details>')


def render_phases(doc, redirects, ready):
    meta, rows = doc["meta"], doc["items"]
    phases = meta.get("phases", {})
    order = dict.fromkeys([*meta.get("phase_order", phases), *(r.get("phase") or "" for r in rows)])
    groups = {p: [] for p in order}
    for row in rows:
        groups[row.get("phase") or ""].append(row)
    sections = []
    for phase in order:
        info = phases.get(phase, {})
        label = info.get("label", "") if isinstance(info, dict) else display(info)
        heading = (phase or "Undeclared phase") + (" · " + str(label) if label else "")
        waiting = [r["id"] for source, target in meta.get("phase_gates", []) if target == phase
                   for r in groups[source] if not r.get("same_as") and r["status"] not in TERMINAL]
        description = ("Waiting on " + ", ".join(waiting) if waiting else
                       info.get("why", "") if isinstance(info, dict) else "")
        body = "".join(render_row(r, redirects, ready) for r in groups[phase])
        sections.append(f'<section><h2>{escape(heading)}</h2><p>{escape(str(description))}</p>{body}</section>')
    return "\n".join(sections)


def render_portfolio(portfolio, authored_ids):
    if portfolio is None:
        return ""
    rows = []
    for entry in portfolio["projects"]:
        project, key = entry["project"], entry["id"]
        counts_ = entry["counts"]
        if counts_ is None:
            reason = (entry.get("board_reason") or "no reason recorded").removeprefix("unavailable: ")
            title = escape(f"{project}: board unavailable ({reason})")
        else:
            title = link("board:" + project, entry["board"], entry["title"])
        if counts_ is None:
            work = "Board unavailable · counts unknown"
        else:
            breakdown = ", ".join(f"{n} {s}" for s, n in counts_["status_counts"].items() if n)
            work = (f'{counts_["canonical_count"]} tasks · {counts_["ready_count"]} ready'
                    + (" · " + escape(breakdown) if breakdown else "")
                    + f'<br>As of {escape(entry["as_of"])} · <code>{escape(entry["source_sha256"])}</code>')
        pr_cells = []
        for i, observation in enumerate(entry["pull_requests"]):
            number = observation.get("number")
            pr = "PR " + (str(number) if number is not None else "unknown")
            if observation.get("url"):
                pr = link(f"pr:{project}:{i}", observation["url"], pr)
            values = [f'{k} {escape(str(observation.get(k, "unknown")))}'
                      for k in ("head", "commits", "additions", "deletions", "changed_files")]
            label = " · ".join(escape(str(v)) for v in
                               (observation["state"], observation.get("observed_at", "unknown"),
                                observation.get("reason")) if v)
            pr_cells.append(pr + " · " + label + "<br>" + " · ".join(values))
        anchor = "" if key in authored_ids else f' id="{escape(key)}"'
        if key in authored_ids:
            title += " · " + link("summary:" + project, fragment(key), key)
        if entry.get("delivered"):
            title += "<br>Delivered " + escape(entry["delivered"])
        rows.append(f'<tr{anchor}><th>{title}</th><td>{work}</td><td>{"<br>".join(pr_cells) or "unknown"}</td></tr>')
    coverage = portfolio["verified_projects"]
    return (f'<section><h2>Projects</h2><p>{coverage} of {len(rows)} boards verified · '
            f'{display(portfolio["task_count"])} tasks · {display(portfolio["ready_count"])} ready</p>'
            '<table><thead><tr><th>Project</th><th>Board</th><th>Working PR</th></tr></thead>'
            f'<tbody>{"".join(rows)}</tbody></table></section>')


PAGE_SCRIPT = r"""
(() => {
  const guard = document.getElementById("parse-guard");
  try {
    const raw = document.getElementById("TRACKER").textContent;
    const {meta, items} = JSON.parse(raw);
    const lines = raw.split("\n").map(line => line.trim())
      .map(line => line.startsWith(",") ? line.slice(1) : line)
      .filter(line => line.startsWith('{"id":"'))
      .map(line => line.endsWith(",") ? line.slice(0, -1) : line);
    const text = lines.join("\n");
    let hash = 0x811c9dc5;
    for (let i = 0; i < text.length; i++) {
      hash = Math.imul(hash ^ (text.charCodeAt(i) & 255), 0x01000193) >>> 0;
    }
    const live = items.filter(r => !(r.same_as && r.same_as.length));
    const actual = {item_count: items.length, open_count: live.filter(r => r.status === "open").length,
                    alias_count: items.length - live.length, island_fnv1a: hash.toString(16).padStart(8, "0")};
    const errors = [];
    if (items.length !== lines.length) errors.push("physical rows " + lines.length + ", items " + items.length);
    for (const [key, value] of Object.entries(actual)) {
      if (meta.derived[key] !== value) errors.push(key + " says " + meta.derived[key] + ", observed " + value);
    }
    const byId = new Map(items.map(r => [r.id, r]));
    const terminal = new Set(["done", "parked", "dropped"]);
    const locked = new Set((meta.phase_gates || []).filter(([from]) =>
      live.some(r => r.phase === from && !terminal.has(r.status))).map(([,to]) => to));
    const ready = live.filter(r => ["open", "wip", "review"].includes(r.status) && !r.blocked_by_ext &&
      !locked.has(r.phase) && (r.needs || []).every(n =>
        n.startsWith("?") || terminal.has((byId.get(n) || {}).status))).map(r => r.id);
    if (JSON.stringify(ready) !== JSON.stringify(meta.derived.ready_ids)) errors.push("ready IDs differ");
    guard.textContent = errors.length ? "STALE · " + errors.join(" | ") : "Verified · " + actual.island_fnv1a;
    const filter = document.getElementById("status-filter");
    function applyFilter() {
      for (const row of document.querySelectorAll("details[data-status]")) {
        row.hidden = filter.selectedIndex !== 0 && row.dataset.status !== filter.value;
      }
    }
    filter.addEventListener("change", applyFilter);
    function openTask() {
      const row = document.getElementById(decodeURIComponent(location.hash.slice(1)));
      if (!row || !row.dataset.target) return;
      const target = document.getElementById(row.dataset.target);
      if (target) {
        filter.selectedIndex = 0;
        applyFilter();
        target.open = true;
        if (target !== row) location.replace("#" + encodeURIComponent(target.id));
        target.scrollIntoView();
      }
    }
    window.addEventListener("hashchange", openTask);
    if (location.hash) openTask();
  } catch (error) {
    guard.textContent = "UNVERIFIED · " + error.message;
  }
})();
"""


def render(doc, receipt):
    redirects = validate(doc)
    lines = row_lines(doc)
    derived = dict(doc["meta"].get("derived", {}))
    metrics = counts(doc, ready_ids(doc))
    derived.update(metrics, island_fnv1a=fnv1a("\n".join(lines)), **receipt)
    meta = dict(doc["meta"], derived=derived)
    meta.setdefault("key_order", ["id", "status"])
    raw = serialize(dict(doc, meta=meta), lines)
    name = escape(str(meta.get("title") or meta.get("project") or "Project board"))
    project = escape(str(meta.get("project") or meta.get("tracker_id") or ""))
    nav = navigation(meta)
    options = [f'<option value="{escape(s)}">{escape(s)} ({n})</option>'
               for s, n in metrics["status_counts"].items() if n]
    sections = render_phases(doc, redirects, set(metrics["ready_ids"]))
    portfolio = render_portfolio(meta.get("portfolio"), {r["id"] for r in doc["items"]})
    return f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{name}</title><style>
:root {{color-scheme:light dark;font:100%/1.5 system-ui,sans-serif}}
body {{max-width:74rem;margin:auto;padding:1.25rem}} nav,summary {{padding:.5rem 0}}
details {{border-top:1px solid GrayText;padding:.25rem 0}} summary {{cursor:pointer}}
dl {{display:grid;grid-template-columns:minmax(5rem,9rem) 1fr;gap:.35rem 1rem}}
dd {{margin:0;white-space:pre-wrap;overflow-wrap:anywhere}} dt,th {{font-weight:600}}
table {{width:100%;border-collapse:collapse}} th,td {{text-align:left;vertical-align:top;padding:.4rem}}
code {{overflow-wrap:anywhere}} :target {{outline:2px solid Highlight}}
</style></head><body>
<nav>{link("master", nav["master"], "Master board", False)} · {link("operator", nav["operator"], "Operator page", False)}</nav>
<header data-as-of="{escape(receipt["at"])}" data-source="{receipt["source_sha256"]}"><h1>{name}</h1><p>{project} · {escape(str(meta.get("goal", "")))}</p>
<p>As of {escape(receipt["at"])} · Source SHA-256 <code>{receipt["source_sha256"]}</code></p></header>
<div id="parse-guard" role="status">UNVERIFIED · the board has not been checked on load.</div>
{portfolio}
<p id="board-counts">Rows {metrics["item_count"]} · Aliases {metrics["alias_count"]} · Ready {metrics["ready_count"]}</p>
<label>Status <select id="status-filter"><option>All</option>{"".join(options)}</select></label>
{sections}
<script type="application/json" id="TRACKER">
{raw}</script>
<script>{PAGE_SCRIPT}</script></body></html>
'''


def dated(value):
    if not isinstance(value, str):
        return False
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).tzinfo is not None
    except ValueError:
        return False


def sha256_string(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value) is not None


def portfolio_totals(entries):
    available = [p["counts"] for p in entries if p["counts"] is not None]
    return {"verified_projects": len(available),
            "task_count": sum(c["canonical_count"] for c in available) if available or not entries else None,
            "ready_count": sum(c["ready_count"] for c in available) if available or not entries else None}


def composite_digest(doc):
    # The master has several inputs. Its receipt covers the authored rows, directory
    # and individual input receipts, without including the rendered receipt itself.
    meta = {k: v for k, v in doc["meta"].items() if k != "derived"}
    meta.setdefault("key_order", ["id", "status"])
    return digest(canonical(dict(doc, meta=meta)).encode("ascii"))


def portfolio_links(portfolio, tasks):
    entries = portfolio.get("projects")
    require(isinstance(entries, list), "invalid project directory")
    links = {}
    summary_ids = set()
    for entry in entries:
        project, key = entry["project"], entry["id"]
        role = "board:" + project
        require(role not in links and key not in summary_ids, "duplicate project or master summary ID")
        summary_ids.add(key)
        href(entry["board"])  # validation only: an unsafe board path fails here even when it is shown as text
        if entry["counts"] is not None:  # an unavailable board is shown as text, never as a link
            links[role] = entry["board"]
        require((key in tasks) == entry["authored"], "summary ID collides with authored work")
        if key in tasks:
            links["summary:" + project] = fragment(key)
        c = entry["counts"]
        if c is not None:
            require(sha256_string(entry["source_sha256"]) and dated(entry["as_of"]),
                    f"{project}: missing board receipt")
            require(c["canonical_count"] == sum(c["status_counts"].values()) == sum(c["phase_counts"].values())
                    and c["item_count"] == c["canonical_count"] + c["alias_count"]
                    and c["open_count"] == c["status_counts"].get("open", 0)
                    and c["ready_count"] == len(set(c["ready_ids"])) == len(c["ready_ids"]),
                    f"{project}: inconsistent board counts")
        for i, obs in enumerate(entry["pull_requests"]):
            if obs.get("url"):
                links[f"pr:{project}:{i}"] = href(obs["url"])
    for name, value in portfolio_totals(entries).items():
        require(name in portfolio and canonical(portfolio[name]) == canonical(value),
                f"portfolio {name} differs")
    return links


def compare_source(doc, source, source_hash, derived):
    errors = []
    validate(source)
    src_meta = {"key_order": ["id", "status"], **source["meta"]}
    out_meta = doc["meta"]
    ignored = {"derived"}
    expected_hash = derived["source_sha256"]
    if "portfolio" in out_meta and "portfolio" not in src_meta:
        expected_hash = out_meta["portfolio"]["master_source_sha256"]
        ignored.add("portfolio")
    if expected_hash != source_hash:
        errors.append("source_sha256 differs")
    if "as_of" in source["meta"] and derived["at"] != source["meta"]["as_of"]:
        errors.append("source as_of differs")
    for key in sorted((src_meta.keys() | out_meta.keys()) - ignored):
        if key not in src_meta or key not in out_meta or canonical(src_meta[key]) != canonical(out_meta[key]):
            errors.append("meta." + key + " differs")
    if canonical(source["items"]) != canonical(doc["items"]):
        errors.append("source rows differ (IDs, order or field values)")
    for key in (source.keys() | doc.keys()) - {"meta", "items"}:
        if key not in source or key not in doc or canonical(source[key]) != canonical(doc[key]):
            errors.append("source envelope differs at " + key)
    src_ready, output_ready = set(audit_ready(source)), set(audit_ready(doc))
    if src_ready != output_ready:
        errors.append("ready_ids differ: gained " + str(sorted(output_ready - src_ready))
                      + ", lost " + str(sorted(src_ready - output_ready)))
    return errors


def check_page(page, source=None, source_hash=None):
    doc = page.doc
    redirects = validate(doc)
    expected = audit_counts(doc)
    expected["island_fnv1a"] = check_wire(doc, page.raw)
    meta = doc["meta"]
    require("key_order" in meta, "missing rendered meta.key_order")
    derived = meta.get("derived")
    require(isinstance(derived, dict) and sha256_string(derived.get("source_sha256"))
            and dated(derived.get("at")), "missing or invalid board source receipt")
    errors = [f"derived {key} differs" for key, value in expected.items()
              if key not in derived or canonical(derived[key]) != canonical(value)]
    if page.receipt != (derived["at"], derived["source_sha256"]):
        errors.append("displayed board receipt differs")
    if page.count_text != "Rows {item_count} · Aliases {alias_count} · Ready {ready_count}".format(**expected):
        errors.append("displayed board counts differ")
    if source is not None:
        errors.extend(compare_source(doc, source, source_hash, derived))
    ready_set = set(expected["ready_ids"])
    links = navigation(meta)
    tasks = {}
    for row in doc["items"]:
        key = row["id"]
        target = redirects.get(key, key)
        links["task:" + key] = fragment(target)
        tasks[key] = (str(key in ready_set).lower(), row["status"], target)
    if tasks != page.tasks:
        errors.append("task anchors, displayed status, readiness or alias redirects differ")
    if "portfolio" in meta:
        if composite_digest(doc) != derived["source_sha256"]:
            errors.append("master input digest differs")
        links.update(portfolio_links(meta["portfolio"], tasks))
        for p in meta["portfolio"]["projects"]:  # an older page may link a board it shows as unavailable
            role = "board:" + p["project"]
            if p["counts"] is None and page.links.get(role) == p["board"]:
                links[role] = p["board"]
        for p in meta["portfolio"]["projects"]:
            if page.ids[p["id"]] != 1:
                errors.append("missing project anchor " + p["id"])
    if links != page.links:
        errors.append("board or task links differ")
    if any(n != 1 for n in page.ids.values()) or any(
            page.ids[k] != 1 for k in ("TRACKER", "parse-guard", "status-filter", *tasks)):
        errors.append("duplicate or missing page anchor")
    for target in page.hrefs:
        if href(target).startswith("#") and unquote(target[1:]) not in page.ids:
            errors.append("broken task fragment " + target)
    require(not errors, "; ".join(errors))
    return expected


def read_page(path, *, island_only=False):
    return Page(Path(path).read_text(encoding="utf-8-sig"), island_only=island_only)


def read_source(path):
    data = Path(path).read_bytes()
    return parse_json(data.decode("utf-8-sig")), digest(data)


REPLACE_TRIES = 12      # Windows refuses os.replace for a moment while another render replaces the same page
REPLACE_WAIT = 0.05


def replace_with_retry(src, dst):
    """os.replace, retried briefly on PermissionError: two renders of one page race on Windows (WinError 5 for the one that
    loses), and a real lock still raises after the last try, so the old page stays and the caller reports it."""
    for attempt in range(REPLACE_TRIES):
        try:
            return os.replace(src, dst)
        except PermissionError:
            if attempt == REPLACE_TRIES - 1:
                raise
            time.sleep(REPLACE_WAIT)


def atomic_write(out, text, verify):
    # A unique temp per render (mkstemp creates it exclusively, never following a link at a fixed name): two renders of one
    # output never share a file, so neither publishes the other's partial page unverified and neither os.replace loses its
    # source. A run removes only the temp it created itself; a render killed before the replace leaves its own temp, which
    # nothing here reuses, follows or deletes. A failure to create the temp leaves every other file alone.
    out = Path(out)
    fd, name = tempfile.mkstemp(dir=out.parent, prefix="." + out.name + ".", suffix=".tmp")
    temp = Path(name)
    made = True
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(text.encode("utf-8"))
            stream.flush()
            os.fsync(stream.fileno())
        verify(temp)
        replace_with_retry(temp, out)
        made = False
    finally:
        if made:
            temp.unlink(missing_ok=True)


def distinct_output(out, *inputs):
    out = Path(out).resolve()
    for file in inputs:
        if file is not None:
            require(Path(file).resolve() != out, "output must differ from its input")


def receipt(doc, source_hash, previous):
    at = doc["meta"].get("as_of")
    if at is None and previous.get("source_sha256") == source_hash:
        at = previous.get("at")
    if at is None:
        at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    require(dated(at), "invalid source observation time")
    return {"source_sha256": source_hash, "at": at}


def generate(source, out):
    distinct_output(out, source)
    prior = require_own_output(out, "html")
    doc, source_hash = read_source(source)
    prior_meta = prior.get("meta", {})
    if "project" in prior_meta and isinstance(doc, dict) and isinstance(doc.get("meta"), dict):
        require(doc["meta"].get("project") == prior_meta["project"],
                f"{out} belongs to a different project")
    # Row ai3/C21 (S09): the master's directory is built only by `board.py master`. A plain generate from the source-less
    # authored master would drop it, and a carried-over copy goes stale, so it refuses and leaves the page as it is.
    source_meta = doc.get("meta") if isinstance(doc, dict) else None  # a missing or non-object meta has no portfolio either
    require("portfolio" not in prior_meta or (isinstance(source_meta, dict) and "portfolio" in source_meta),
            f"{out} carries a master directory (meta.portfolio) that a plain generate would drop; rebuild it with `board.py master`")
    validate(doc, previous={r["id"]: r["status"] for r in prior.get("items", [])})
    text = render(doc, receipt(doc, source_hash, prior_meta.get("derived", {})))
    # Reopen the actual stage and the authored input before replacing the last good file.
    atomic_write(out, text, lambda stage: check_page(read_page(stage), *read_source(source)))


def import_board(html, out):
    distinct_output(out, html)
    prior_meta = require_own_output(out, "json").get("meta", {})
    original = Path(html).read_bytes()
    page = Page(original.decode("utf-8-sig"), island_only=True)
    doc = legacy_check(page)
    if "project" in prior_meta:
        require(doc["meta"].get("project") == prior_meta["project"], f"{out} belongs to a different project")
    text = serialize(doc)

    def verify(stage):
        raw = stage.read_text(encoding="utf-8")
        saved = parse_json(raw)
        validate(saved)
        check_wire(saved, raw)
        require(canonical(saved) == canonical(doc), "import read-back changed board data")
        require(Path(html).read_bytes() == original, "legacy input changed during import")

    report = {**audit_counts(doc), **inventory(doc), "source_html_sha256": digest(original),
              "legacy_island_fnv1a": page.doc["meta"].get("derived", {}).get("island_fnv1a"),
              "annotated_rows": [r["id"] for r, old in zip(doc["items"], page.doc["items"])
                                 if canonical(r) != canonical(old)],
              "owner_input_ids_needed": [r["id"] for r in doc["items"] if r.get("owner_words")
                                         and not r.get("owner_input_ids")]}
    atomic_write(out, text, verify)
    return report


def local_binding(base, ref):
    """Registry refs are repo-relative or web links. Only auto-read within that repo."""
    parts = urlsplit(href(ref))
    if parts.scheme or not parts.path:
        return None
    path = (base / unquote(parts.path)).resolve()
    return path if path.is_relative_to(base) else None


def registered_link(base, ref, out):
    path = local_binding(base, ref)
    if path is None:
        return href(ref)
    parts = urlsplit(ref)
    relative = Path(os.path.relpath(path, out.parent)).as_posix()
    return parts._replace(path=quote(relative, safe="/")).geturl()


def board_paths(projects, base, supplied, master_source, out):
    paths = {}
    bindings = {}
    for project, entry in projects.items():
        require(isinstance(entry, dict) and isinstance(entry.get("board"), dict),
                f"{project}: missing registered board")
        for kind in ("source", "output"):
            path = local_binding(base, entry["board"][kind])
            paths[project, kind] = path
            if path is not None:
                bindings.setdefault(path, []).append((project, kind))
    seen = set()
    for supplied_path in supplied:
        path = supplied_path.resolve()
        if path == master_source or path == out:
            continue
        kind = "source" if path.suffix.lower() == ".json" else "output"
        matches = bindings.get(path, [])
        if len(matches) == 1:
            key = matches[0]
        else:
            doc = read_source(path)[0] if kind == "source" else read_page(path, island_only=True).doc
            project = doc["meta"].get("project")
            require(project in projects, "supplied board has no unambiguous registry binding")
            key = (project, kind)
            require(not matches or key in matches, f"{project}: conflicting board binding")
        require(key not in seen, f"{key[0]}: multiple supplied {key[1]} files")
        paths[key] = path
        seen.add(key)
    return paths


def summary_bindings(projects, authored):
    by_id = {r["id"]: r for r in authored["items"]}
    retired = reservations(authored["meta"])
    chosen = {}
    for project, entry in projects.items():
        ref = entry["board"]["output"]
        named = entry.get("master_rows", [])
        require(string_list(named) and all(key in by_id for key in named),
                f"{project}: unresolved authored master_rows")
        matches = [key for key in (named or by_id) if by_id[key].get("project_board") == ref]
        if len(named) > 1:
            # Several authored rows: the first one that links the board is its summary, the rest stay
            # authored work. With none linking it, the directory gets its own stable ID.
            key = next((k for k in named if by_id[k].get("project_board") == ref), "project/" + project)
            fallback = key not in named
            require(not (fallback and key in by_id), f"{project}: summary collides with authored work")
        elif named or matches:
            candidates = named or matches
            require(len(candidates) == 1, f"{project}: ambiguous historical project summary")
            key = candidates[0]
        else:
            key = "project/" + project
            require(key not in by_id, f"{project}: summary collides with authored work")
        require(key not in retired and key not in chosen.values(), f"{project}: master summary ID collision")
        chosen[project] = key
    return chosen


def parse_pr(pr):
    """One open PR's numbers, or None when the observation is incomplete."""
    if not isinstance(pr, dict):
        return None
    commits = pr.get("commits")
    if isinstance(commits, dict):
        commits = commits.get("totalCount")
    data = {"number": pr.get("number"), "url": pr.get("url"), "head": pr.get("headRefOid"),
            "head_ref": pr.get("headRefName"), "commits": commits, "additions": pr.get("additions"),
            "deletions": pr.get("deletions"), "changed_files": pr.get("changedFiles")}
    numeric = ("number", "commits", "additions", "deletions", "changed_files")
    if (not all(type(data[k]) is int and data[k] >= 0 for k in numeric) or data["number"] < 1
            or not isinstance(data["head"], str) or not re.fullmatch(r"[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?", data["head"])
            or not valid_link(data["url"]) or urlsplit(data["url"]).scheme not in ("https", "http")):
        return None
    return data


# distributed tool-set fallback (row f/SIZE-RULE-ONE-SOURCE): used only when merge-gate.py is not beside this file
FALLBACK_LINE = (100, 150, 75_000)  # files, commits, lines: the owner's numbers
FALLBACK_NOTICE = (90, 140, 70_000)  # files, commits, lines: the notice


def _size_spec():
    """(files, commits, lines, notice files, notice commits, notice lines) from rules/size-lines.json through merge-gate's one validator, by file path,
    ONLY when tools/size_lines.py (or merge-gate.py) sits beside this file; a present but invalid rules file then raises SizeLinesInvalid (D-187: refuse).
    Beside neither (a distributed tool-set copy) the named fallback above is used. No sys.path change."""
    here = Path(__file__).resolve().parent
    for fname, call in (("size_lines.py", lambda m: m.spec()), ("merge-gate.py", lambda m: m.load_size_spec(m.SIZE_LINES_FILE))):
        if (here / fname).is_file():
            spec = importlib.util.spec_from_file_location("size_source_" + fname[:-3].replace("-", "_"), here / fname)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return call(mod)
    return FALLBACK_LINE + FALLBACK_NOTICE


_NOTICE = None


def _size_notice():
    """(files, commits, lines) of the size notice (row f/SIZE-RULE-ONE-SOURCE), read once per process through _size_spec."""
    global _NOTICE
    if _NOTICE is None:
        _NOTICE = _size_spec()[3:]
    return _NOTICE


def frozen(data):
    """At the size notice (rules/size-lines.json: files, commits or changed lines) a PR takes no new work."""
    files, commits, lines = _size_notice()
    return (data["changed_files"] >= files or data["commits"] >= commits
            or data["additions"] + data["deletions"] >= lines)


def observed_pr(sample, line=None):
    """A complete, dated host observation. With several open PRs: the one on the registered working line, else the
    highest-numbered that is not frozen (at the size notice, rules/size-lines.json); no open PR has no head."""
    if not isinstance(sample, dict) or not dated(sample.get("observed_at")):
        return None, "no dated PR observation"
    pulls = sample.get("pull_requests")
    if not isinstance(pulls, list) or not pulls:
        return None, "no open PR in the listing"
    parsed = [parse_pr(pr) for pr in pulls]
    if None in parsed:  # fail closed: a malformed entry may be the PR that should have been chosen
        return None, "incomplete PR observation"
    # The PR on the registered working line is the one, whatever its size; otherwise the highest-numbered under the notice.
    pool = [d for d in parsed if line is not None and d["head_ref"] == line] or [d for d in parsed if not frozen(d)]
    if not pool:
        return None, "no open PR on the working line and every other open PR is at the size notice"
    chosen = max(pool, key=lambda d: d["number"])
    # A repo that answers 404 (the snapshot tool's "gone" marker) keeps its last known rows, labelled as such.
    state = sample["gone"] if sample.get("gone") in ("gone or no access (404)", "no access (404)") else "snapshot"
    return dict(chosen, observed_at=sample["observed_at"], state=state), None


def pr_url_matches(remote, observation):
    """A PR is published only under its own repository's pull-request address."""
    return observation["url"].lower() == f"https://github.com/{remote}/pull/{observation['number']}".lower()


def pr_cells(entry, snapshots, last):
    old = {ob["remote"]: ob for ob in last}
    result = []
    for repo in entry.get("repos", []):
        remote = repo["expected_remote"]
        observation, reason = observed_pr(snapshots.get(remote), repo.get("working_line"))
        if observation is not None and not pr_url_matches(remote, observation):
            result.append({"state": "unknown", "reason": f"snapshot PR url is not a pull request of {remote}",
                           "remote": remote})
            continue
        if observation is None:
            cached = old.get(remote, {})
            if dated(cached.get("observed_at")) and "head" in cached:
                observation = dict(cached, state="stale")
            elif type(repo.get("working_pr")) is int and repo["working_pr"] > 0 and dated(repo.get("observed_at")):
                observation = {"state": "registry binding", "number": repo["working_pr"],
                               "observed_at": repo["observed_at"]}
            elif dated(cached.get("observed_at")) and cached.get("number") is not None:
                observation = dict(cached, state="stale")
            else:
                observation = {"state": "unknown"}
            observation["reason"] = reason
        result.append(dict(observation, remote=remote))
    return result


def project_observation(project, html, source, by_stem=True):
    """Counts require a checked project output, including legacy outputs during cutover."""
    require(html is not None, "output unavailable")
    if source is not None and source.suffix.lower() != ".json":
        source = None  # a legacy registry binding names the island itself as its source
    raw = html.read_bytes()
    page = Page(raw.decode("utf-8-sig"), island_only=True)
    meta = page.doc["meta"]
    # The registry ID and the board file stem both name the project (ai-3 is stored as ai3 in its rows).
    def squash(text):
        return re.sub(r"[^a-z0-9]", "", str(text).lower())

    require(squash(meta.get("project", project)) in ({squash(project), squash(html.stem)} if by_stem else {squash(project)}),
            "project ID disagrees with registry")
    published = meta.get("derived", {})
    if "source_sha256" in published or "ready_ids" in published:
        page = Page(raw.decode("utf-8-sig"))
        if source is not None and source.is_file():
            check_page(page, *read_source(source))
        else:
            check_page(page)
        return page.doc, published["source_sha256"], published["at"]
    require(all(k in published for k in ("item_count", "open_count", "island_fnv1a")),
            "legacy board has no verification receipt")
    checked = legacy_check(page)
    if source is not None and source.is_file():
        authored, _ = read_source(source)
        validate(authored)
        for data in (authored, checked):
            data["meta"].pop("derived", None)
        require(canonical(authored) == canonical(checked), "legacy board differs from its source")
    as_of = published.get("at")
    if not dated(as_of):
        as_of = datetime.fromtimestamp(html.stat().st_mtime, timezone.utc).isoformat()
    return checked, digest(raw), as_of


def require_own_output(out, kind):
    """Return the verified board at out, or an empty mapping for a new path."""
    out = Path(out)
    try:
        if out.is_file():
            if kind == "html":
                page = read_page(out)
                check_page(page)
                return page.doc
            doc = parse_json(out.read_text(encoding="utf-8-sig"))
            validate(doc)
            return doc
        # A directory or dangling link still occupies the destination.
        try:
            out.lstat()
        except FileNotFoundError:
            return {}
    except PermissionError:
        raise  # a locked or unreadable destination is an OS refusal, reported as such (exit 2), not a foreign file
    except (OSError, ValueError, TypeError, LookupError, AttributeError, AssertionError, RecursionError):
        pass
    require(False, f"{out} is not a file this tool generated")


def prior_master(out, authored):
    if not out.exists():
        return {}
    try:
        page = read_page(out)
    except (OSError, ValueError):
        require(authored is not None, "an unreadable existing master needs its authored source")
        return {}
    old_ids = {r["id"] for r in page.doc["items"]}
    allowed = set()
    if authored is not None:
        allowed = {r["id"] for r in authored["items"]} | reservations(authored["meta"])
    require(old_ids <= allowed, "master source omits authored IDs without retirement: "
            + ", ".join(sorted(old_ids - allowed)))
    try:
        check_page(page)
        require("portfolio" in page.doc["meta"], "existing page has no master directory")
    except (OSError, ValueError, KeyError, TypeError):
        require(authored is not None, "an existing master needs its authored source before replacement")
        return {}
    return page.doc["meta"]


GITHUB_BLOB = re.compile(r"https://github\.com/([^/\s]+/[^/\s]+)/blob/(.+)")
GIT_PROTOCOLS = ("file", "git", "ssh", "http", "https", "ext")  # a per-protocol policy beats protocol.allow
GIT_INHERITED = {"PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH",
                 "TEMP", "TMP", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA"}  # allowlist: git gets nothing else from the caller
GIT_MIN = (2, 45)  # a release whose GIT_NO_LAZY_FETCH is settled
GIT_ENV = {"GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0", "GIT_PROTOCOL_FROM_USER": "0"}
PROJECT_ID = re.compile(r"[a-z0-9_-][a-z0-9._-]*")


def norm_remote(value):
    """owner/repo from a bare name, an https or ssh GitHub URL, case-insensitively."""
    text = str(value).strip().lower()
    for prefix in ("https://github.com/", "http://github.com/", "ssh://git@github.com/", "git@github.com:"):
        text = text.removeprefix(prefix)
    return text.rstrip("/").removesuffix(".git").rstrip("/")


def run_git(clone, *args):
    """Offline git in a local clone: no transport (protocol.allow=never), no lazy fetch, no prompt."""
    policy = [a for name in ("allow", *(p + ".allow" for p in GIT_PROTOCOLS)) for a in ("-c", f"protocol.{name}=never")]
    # Nothing inherited may redirect the repository or its configuration, or override the denials.
    inherited = {k: v for k, v in os.environ.items() if k.upper() in GIT_INHERITED}
    try:
        return subprocess.run(["git", *policy, "-C", str(clone), *args],
                              capture_output=True, timeout=60, env={**inherited, **GIT_ENV})
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError(f"git unavailable in {clone}: {type(exc).__name__}") from exc


_git_checked = []


def require_git_version():
    """Once per run: this git must honour GIT_NO_LAZY_FETCH, or a missing object could start a transport."""
    if _git_checked:
        return
    try:
        text = subprocess.run(["git", "version"], capture_output=True, timeout=60).stdout.decode("utf-8", "replace")
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError(f"git unavailable: {type(exc).__name__}") from exc
    found = re.match(r"git version (\d+)\.(\d+)", text)
    require(found and (int(found[1]), int(found[2])) >= GIT_MIN,
            f"git older than {GIT_MIN[0]}.{GIT_MIN[1]} cannot refuse lazy fetches: {text.strip() or 'no version'}")
    _git_checked.append(True)


def git_text(clone, *args):
    done = run_git(clone, *args)
    require(done.returncode == 0, f"git {args[0]} failed in {clone}")
    return done.stdout.decode("utf-8", "replace").strip()


def hosted_clone(host_root, remote):
    """The one local work-tree root the host binding registers for a remote. Reads workspaces.json only."""
    data = json.loads((Path(host_root) / "workspaces.json").read_text(encoding="utf-8-sig"))
    found = {}
    for entry in data["projects"].values():
        for checkout in entry.get("checkouts", []):
            if norm_remote(checkout.get("remote", "")) == norm_remote(remote) and checkout.get("main_clone"):
                found[os.path.normcase(str(checkout["main_clone"]))] = str(checkout["main_clone"])
    require(found, f"no local clone bound for {remote} in the host registry")
    require(len(found) == 1, f"ambiguous local clones bound for {remote}")
    text = next(iter(found.values()))
    # Checked before any filesystem call, so a network share is never contacted.
    separators = text.replace("/", "\\")
    require(not separators.startswith("\\\\")  # UNC and device paths, in any separator mix
            and (re.match(r"[A-Za-z]:\\", separators) if os.name == "nt" else os.path.isabs(text)),
            f"bound clone is not a local absolute path: {text}")
    clone = Path(text)
    require(clone.is_dir(), f"local clone missing: {clone}")
    top = git_text(clone, "rev-parse", "--show-toplevel")
    require(os.path.normcase(os.path.realpath(top)) == os.path.normcase(os.path.realpath(clone)),
            f"bound clone is not a git work-tree root: {clone}")
    require(norm_remote(git_text(clone, "config", "--get", "remote.origin.url")) == norm_remote(remote),
            f"bound clone's origin is not {remote}")
    refuse_partial_clone(clone)
    return clone


def refuse_partial_clone(clone):
    """One read of the configuration git itself uses; any failure to read it, or a promisor setting, refuses."""
    listing = run_git(clone, "config", "--list", "-z")
    require(listing.returncode == 0, f"cannot read the clone's configuration in {clone}")
    for entry in listing.stdout.decode("utf-8", "replace").split("\0"):
        key, has_value, value = entry.partition("\n")
        key = key.lower()
        promisor = re.fullmatch(r"remote\..+\.promisor", key) and (
            not has_value or value.strip().lower() in ("true", "yes", "on", "1"))
        require(key != "extensions.partialclone" and not promisor
                and not re.fullmatch(r"remote\..+\.partialclonefilter", key),
                "partial clone: objects may need a fetch")


def blob_repo(ref):
    found = GITHUB_BLOB.fullmatch(urlsplit(ref)._replace(query="", fragment="").geturl())
    return norm_remote(found[1]) if found else None


def hosted_path(ref, remote, line):
    """The repo-relative path in a github blob link on the registered working line (or the default branch)."""
    found = GITHUB_BLOB.fullmatch(urlsplit(ref)._replace(query="", fragment="").geturl())
    if not found or found[1].lower() != remote.lower():
        return None
    rest = unquote(found[2])
    for prefix in (str(line), "main", "master"):
        if rest.startswith(prefix + "/") and len(rest) > len(prefix) + 1:
            return rest[len(prefix) + 1:]
    return None


def git_show(clone, head, path):
    """File bytes at a commit of a local clone. Never fetches; a missing clone or object fails closed."""
    require(Path(clone).is_dir(), f"local clone missing: {clone}")
    require(isinstance(head, str) and re.fullmatch(r"[0-9a-f]{40}", head), "PR head is not a 40-character lowercase hex commit id")
    done = run_git(clone, "show", "--end-of-options", f"{head}:{path}")
    require(done.returncode == 0,
            f"{path} not readable at {head[:12]} in the local clone (fetch it first; this tool never fetches)")
    return done.stdout


def hosted_observation(project, binding, snapshots, host_root, scratch):
    """Counts for a board hosted in another repo, read with git show at the snapshot's PR head."""
    output_repo = blob_repo(binding["board"]["output"])
    repo = next((r for r in binding.get("repos", []) if isinstance(r, dict)
                 and norm_remote(r.get("expected_remote", "")) == output_repo), None)
    require(repo is not None, f"{project}: no registered repo matches the board's repository")
    remote, line = repo["expected_remote"], repo["working_line"]
    observation, reason = observed_pr(snapshots.get(remote), line)
    require(observation is not None, f"no PR head for {remote} ({reason}); supply --pr-snapshot")
    head = observation["head"]
    require(observation["head_ref"] == line, f"{remote}: the open PR is not on the registered working line {line}")
    require(pr_url_matches(remote, observation), f"{remote}: PR {observation['number']} url is not its GitHub pull request")
    registered = repo.get("working_pr")
    require(type(registered) is int and registered >= 1, f"{remote}: the registry carries no integer working_pr")
    require(registered == observation["number"],
            f"{remote}: open PR {observation['number']} is not the registered working PR {registered}")
    require_git_version()
    clone = hosted_clone(host_root, remote)
    require(git_text(clone, "cat-file", "-t", head) == "commit", f"{head[:12]} is not a commit in the local clone")
    require(git_text(clone, "rev-parse", "--verify", f"refs/remotes/origin/{line}^{{commit}}") == head,
            "local clone not at the PR head; fetch it first")
    blobs = {}
    for kind in ("source", "output"):
        path = hosted_path(binding["board"][kind], remote, line)
        require(path is not None, f"{project}: board {kind} is not a blob link in {remote}")
        blobs[kind] = path
    scratch = Path(scratch)
    if blobs["source"] == blobs["output"]:  # a legacy island is its own source: read once, pass the one path twice
        files = {"source": scratch / "output.html"}
        files["output"] = files["source"]
        files["output"].write_bytes(git_show(clone, head, blobs["output"]))
    else:
        files = {"source": scratch / ("source" + (".json" if blobs["source"].lower().endswith(".json") else ".html")),
                 "output": scratch / "output.html"}
        for kind, file in files.items():
            file.write_bytes(git_show(clone, head, blobs[kind]))
    return project_observation(project, files["output"], files["source"], by_stem=False)


MASTER_SCOPE = "master row scope"  # contains spaces, so it is never a valid project ID


def registry_base(registry):
    """The folder the registry's repo-relative refs resolve against (ops/registry/<file> sits two levels below it)."""
    base = Path(registry).resolve().parent
    if base.name == "registry" and base.parent.name == "ops":
        base = base.parent.parent
    return base


def require_registered_master_directory(html, registry, page):
    """Row ai3/C21 (S09): the page the registry names as the master must carry its directory (meta.portfolio)."""
    data = read_source(registry)[0]
    ref = data.get("master_board_ref") if isinstance(data, dict) else None
    bound = local_binding(registry_base(registry), ref) if isinstance(ref, str) and ref else None
    if bound is not None and bound == Path(html).resolve():
        require("portfolio" in page.doc["meta"],
                f"{html} is the registered master but has no directory (meta.portfolio); rebuild it with `board.py master`")


def page_registry(html):
    """Review-41 finding 1 (row ai3/C21): the registry `check` uses when no --registry is given: ops/registry/projects.json
    beside the root of the checkout that holds the page (the nearest folder above it that has one; board-proof.py's default
    when the page is in the tool's own checkout). None when no folder above the page has one: then nothing names the page
    the registered master, and the directory guard is skipped. A registry that is there but cannot be read is not skipped:
    require_registered_master_directory reads it and its error refuses the check."""
    for folder in Path(html).resolve().parents:
        candidate = folder / "ops" / "registry" / "projects.json"
        if candidate.is_file():
            return candidate
    return None


def master(registry, boards, out, master_source=None, pr_snapshot=None, host_root=None):
    registry, out = Path(registry).resolve(), Path(out).resolve()
    base = registry_base(registry)
    data, registry_hash = read_source(registry)
    projects = data["projects"]
    require(isinstance(projects, dict), "registry projects must be keyed by immutable project ID")
    for project, entry in projects.items():
        require(PROJECT_ID.fullmatch(project), f"unsafe project ID in the registry: {project!r}")
        routes = entry.get("record_routes") if isinstance(entry, dict) else None
        require(routes is None or isinstance(routes, dict), f"{project}: record_routes must be an object")
        legacy = routes.get("legacy_board") if routes else None
        require(legacy is None or isinstance(legacy, str) and legacy, f"{project}: record_routes.legacy_board must be a path")
    bound_master = local_binding(base, data["master_board_ref"]) if data.get("master_board_ref") else None
    authored_path = Path(master_source).resolve() if master_source else None
    directory = bound_master.parent if bound_master is not None else out.parent
    conventional = directory / "board.json"
    if bound_master is not None and bound_master.suffix.lower() == ".json":
        conventional = bound_master
    # The positional board inputs may include the master's conventional authored source.
    supplied = [Path(p) for p in boards if Path(p).resolve() != conventional or master_source is not None]
    paths = board_paths(projects, base, supplied, authored_path, out)
    master_ref = data.get("master_board_ref")
    master_projects = [p for p in projects if projects[p]["board"]["output"] == master_ref or
                       paths[p, "output"] == (bound_master or out) and paths[p, "output"] is not None]
    require(len(master_projects) <= 1, "ambiguous registered master board")
    require(all(paths[p, "output"] != out for p in projects if p not in master_projects),
            "master output would replace another registered project board")
    if authored_path is None:
        if master_projects:
            authored_path = paths[master_projects[0], "source"]
            require(authored_path is not None and authored_path.is_file(), "registered master source unavailable")
        elif conventional.is_file() and conventional not in (paths[p, "source"] for p in projects):
            authored_path = conventional
    frozen_history = [local_binding(base, projects[p]["record_routes"]["legacy_board"]) for p in projects
                      if (projects[p].get("record_routes") or {}).get("legacy_board")]
    distinct_output(out, registry, authored_path, pr_snapshot, *frozen_history,
                    *(paths[p, "source"] for p in projects),
                    *(s for s in supplied if s.suffix.lower() == ".json"))
    if authored_path is None:
        prior = prior_master(out, None)
        authored = {"meta": {"project": "master", "title": "Master board", "phases": {}}, "items": []}
        authored_hash = None
    else:
        authored, authored_hash = read_source(authored_path)
        validate(authored)
        prior = prior_master(out, authored)
        if master_projects:
            require(authored["meta"].get("project", master_projects[0]) == master_projects[0],
                    "authored master project ID disagrees with its registry binding")
    snapshots, pr_hash = {}, None
    if pr_snapshot is not None:
        try:
            snapshots, pr_hash = read_source(pr_snapshot)
            require(isinstance(snapshots, dict), "PR snapshot must be keyed by registered remote")
        except (OSError, ValueError):
            snapshots, pr_hash = {}, None
            print("PR observations unavailable; using dated cells or unknown", file=sys.stderr)
    summaries = summary_bindings(projects, authored)
    original_ids = {r["id"] for r in authored["items"]}
    moved = authored["meta"].get("moved_to_master", [])
    require(string_list(moved) and len(set(moved)) == len(moved) and set(moved) <= original_ids,
            "meta.moved_to_master must list unique authored master row IDs")
    # Row IDs are scoped to their board: the portfolio keys a row by (project ID, row ID), so equal row IDs on
    # different boards (a shared prefix, or a standing row copied into a legacy island) never collide.
    portfolio_ids = {(MASTER_SCOPE, i) for i in original_ids | reservations(authored["meta"]) | set(summaries.values())}
    prior_projects = {p["project"]: p for p in prior.get("portfolio", {}).get("projects", [])}
    entries = []
    for project, binding in projects.items():
        last = prior_projects.get(project, {})
        key = summaries[project]
        entry = {"project": project, "id": key, "authored": key in original_ids,
                 "board": registered_link(base, binding["board"]["output"], out),
                 "title": binding.get("display_name", project), "delivered": binding.get("delivered"),
                 "counts": None, "pull_requests": pr_cells(binding, snapshots, last.get("pull_requests", []))}
        entries.append(entry)
        if project in master_projects:
            # The master uses its one authored input. Directory rows are not portfolio tasks.
            previous = {"source_sha256": last.get("source_sha256"), "at": last.get("as_of")}
            stamp = receipt(authored, authored_hash, previous)
            keep = [r for r in authored["items"] if r["id"] not in summaries.values()]
            observed = dict(authored, items=keep)
            ready = [i for i in audit_ready(authored) if i not in summaries.values()]
            source_hash, as_of = authored_hash, stamp["at"]
        else:
            try:
                if paths[project, "output"] is None and paths[project, "source"] is None:
                    with tempfile.TemporaryDirectory() as scratch:
                        observed, source_hash, as_of = hosted_observation(
                            project, binding, snapshots, host_root, scratch)
                else:
                    observed, source_hash, as_of = project_observation(
                        project, paths[project, "output"], paths[project, "source"])
            except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
                # Keep the directory row (shown as text, not a link). An unreadable output cannot contribute a zero.
                entry["board_state"] = "unavailable"
                entry["board_reason"] = str((binding.get("record_routes") or {}).get("board_state")
                                            or type(exc).__name__)
                print(f"{project}: board unavailable ({type(exc).__name__}: {exc})", file=sys.stderr)
                continue
            # A row the master now holds (meta.moved_to_master) is an alias on this board: counted as one, never as work.
            observed = dict(observed, items=[dict(r, same_as=[r["id"]]) if r["id"] in moved and not r.get("same_as") else r
                                             for r in observed["items"]])
            identities = {r["id"] for r in observed["items"] if r["id"] not in moved} | reservations(observed["meta"])
            scoped = {(project, i) for i in identities}
            collisions = portfolio_ids & scoped
            require(not collisions, "portfolio ID collision: " + ", ".join(sorted("/".join(c) for c in collisions)))
            portfolio_ids.update(scoped)
            ready = audit_ready(observed)
        entry.update(counts=counts(observed, ready), source_sha256=source_hash, as_of=as_of,
                     board_state="verified")
    directory = {"projects": entries, **portfolio_totals(entries), "registry_sha256": registry_hash,
                 "master_source_sha256": authored_hash, "pr_snapshot_sha256": pr_hash}
    composite = dict(authored, meta=dict(authored["meta"], portfolio=directory))
    composite_hash = composite_digest(composite)
    text = render(composite, receipt(composite, composite_hash, prior.get("derived", {})))

    def verify(stage):
        check_page(read_page(stage), composite, composite_hash)
        require(digest(registry.read_bytes()) == registry_hash, "registry changed during master build")
        if authored_path is not None:
            require(digest(authored_path.read_bytes()) == authored_hash, "master source changed during build")
        if pr_hash is not None:
            require(digest(Path(pr_snapshot).read_bytes()) == pr_hash, "PR observations changed during build")

    atomic_write(out, text, verify)


def check_master_source(doc):
    """Render a master composite (authored rows plus meta.portfolio) and check the page as master() does."""
    stamp = composite_digest(doc)
    return check_page(Page(render(doc, receipt(doc, stamp, doc["meta"].get("derived", {})))), doc, stamp)


def smoke():
    """A quick in-process smoke check: `board.py --selftest`, for CI runners that call every tool."""
    free = free_gb()
    gate = free is None or free >= memory_floor()
    print(("ok   " if gate else "SKIP ") + f"free memory at least {memory_floor():g} GB"
          + ("" if gate else f" (found {free:.1f} GB: waiting under the floor, not a failure)"))
    ok = canonical({"b": 1, "a": [1]}) == canonical({"a": [1], "b": 1}) and callable(generate) and callable(main)
    print(("ok   " if ok else "FAIL ") + "canonical form and entry points")
    try:  # a must-fail case: a duplicate JSON member is refused, never silently merged
        parse_json('{"a":1,"a":2}')
        refused = False
    except ValueError:
        refused = True
    print(("ok   " if refused else "FAIL ") + "duplicate JSON member refused")
    if not (ok and refused):
        return 1
    return 0 if gate else LOW_MEMORY


def main(argv=None):
    if (sys.argv[1:] if argv is None else list(argv)) == ["--selftest"]:
        return smoke()
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    build = sub.add_parser("generate", help="generate and check a project board")
    build.add_argument("--source", type=Path, required=True)
    build.add_argument("--out", type=Path, required=True)
    audit = sub.add_parser("check", help="verify the emitted island, optionally against the exact source bytes")
    audit.add_argument("--html", type=Path, required=True)
    audit.add_argument("--source", type=Path)
    audit.add_argument("--registry", type=Path, help="project registry: when --html is its registered master board, "
                       "the page must carry its directory (meta.portfolio); default: ops/registry/projects.json of the "
                       "checkout that holds the page, skipped only when there is none")
    ingest = sub.add_parser("import", help="import only the legacy JSON island")
    ingest.add_argument("--html", type=Path, required=True)
    ingest.add_argument("--out", type=Path, required=True)
    index = sub.add_parser("master", help="combine checked boards with authored master work")
    index.add_argument("--registry", type=Path, required=True)
    index.add_argument("--boards", type=Path, nargs="*", default=[],
                       help="local project HTML and optional JSON inputs for the registered boards")
    index.add_argument("--master-source", type=Path, help="authored master board.json")
    index.add_argument("--pr-snapshot", type=Path, help="offline JSON by expected_remote, each with observed_at "
                       "and pull_requests (number, url, headRefOid, commits count, additions, deletions, changedFiles)")
    index.add_argument("--host-root", type=Path, help="host binding folder holding workspaces.json "
                       "(default AI3_HOST_ROOT, else ~/TTN-host); boards hosted in other repos are read "
                       "from the registered local clone at the PR snapshot's head, never fetched")
    index.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command != "check":
            require_memory()
        if args.command == "generate":
            generate(args.source, args.out)
        elif args.command == "check":
            source = read_source(args.source) if args.source else ()
            page = read_page(args.html)
            verified = check_page(page, *source)
            registry = args.registry or page_registry(args.html)
            if registry is not None:
                require_registered_master_directory(args.html, registry, page)
            stamp = page.doc["meta"]["derived"]
            print(canonical({**verified, **inventory(page.doc), "at": stamp["at"],
                             "source_sha256": stamp["source_sha256"]}))
        elif args.command == "import":
            print(canonical(import_board(args.html, args.out)))
        else:
            host = args.host_root or Path(os.environ.get("AI3_HOST_ROOT") or Path.home() / "TTN-host")
            master(args.registry, args.boards, args.out, args.master_source, args.pr_snapshot, host)
    except LowMemory as exc:
        print(f"board: {exc}", file=sys.stderr)
        return LOW_MEMORY
    except OSError as exc:
        where = f" ({exc.filename})" if getattr(exc, "filename", None) else ""
        print(f"board: {exc.strerror or type(exc).__name__}{where}", file=sys.stderr)
        return 2
    except (ValueError, KeyError, TypeError, RecursionError) as exc:
        print(f"board: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
