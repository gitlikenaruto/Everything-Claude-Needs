#!/usr/bin/env python3
"""map-gen.py -- generate the one MAP.md at a repo or project root (AI 3.0 standard, rule S13).

Base: gen-project-map.py from gitlikenaruto/amazon at ca87494e (PR #33, the Archify project-map pilot, reel
DeEbSRHTQZy). Kept from it: the --write / --check / --selftest shape, exit codes 0 / 1 (stale pointer) / 2
(environment), declared locations that are existence-checked on every run, and its protected-name discipline.
Not kept: its graphify code-symbol node table (this map is folders only). Shape follows the AI 3.0 research A1:
a routing table ("go here for X"), the folder map at every level with a one-line purpose, naming and placement,
and pointers to the board, PR, handoffs and records.

MAP.md lists every tracked folder at every level, folders only, one line of purpose each, plus the
"go here for X" lines and the board, PR, handoff and record pointers. Generated, vendored and temp trees
collapse to a single line. MAP.md is fully generated: hand text lives in ops/map.json, never in MAP.md, so
"current" means regenerating gives no diff.

  python tools/map-gen.py --repo DIR --write     write DIR/MAP.md (exit 0)
  python tools/map-gen.py --repo DIR --check     exit 0 current, 1 missing, stale or a stale pointer, 2 cannot read
  python tools/map-gen.py --selftest             two-sided controls, offline (exit 0)

ops/map.json (optional): {"go_here": [["Run the tests", "tools/"]], "naming": [["Dated records", "ledger/<kind>/<date>/"]],
"purposes": {"tools": "Scripts"}, "collapse": ["some/folder"]}. Every go_here path is existence-checked against the
tracked tree on every run; a missing one renders "MISSING (stale pointer)" and makes --check exit 1. Purpose order: ops/map.json, then the folder's README.md first sentence,
then "unlabelled". Only tracked paths are read, from the Git index. Stdlib only.
"""

import argparse
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import types

# This file's folder as it was invoked: absolute, never resolved (and no `..` collapsed), so trusted_git_helper's walk
# over the path sees a tools/ folder (or any folder above it) that is a junction or symlink. A resolved path would have
# swapped the link for its target before the check could see it.
HERE = Path(__file__).absolute().parent
MAP = "MAP.md"
HAND = "ops/map.json"
REGISTRY = "ops/registry/projects.json"
PROJECT = "ops/project.json"
COLLAPSE_NAMES = frozenset({
    "node_modules", ".git", "build", "dist", "out", "coverage", "__pycache__", ".cache", ".pytest_cache",
    "worktrees", "venv", ".venv", "vendor", "target", ".next", "site-packages",
    "secrets", ".ssh", "codex-tasks-private",  # protected: never read or described
})
STALE = "MISSING (stale pointer)"
COLLAPSE_PREFIXES = ("tmp", "_scratch", "_staging", "_quarantine", "_backups", "_expiring")
BULK = 40  # a folder with more subfolders than this lists none of them: one line carries the count
POINTERS = (
    ("Handoffs", "docs/handoffs"), ("Boards", "boards"), ("Records and ledgers", "ledger"),
    ("Docs index", "docs"), ("Owner words", "owner"), ("Tools", "tools"), ("Tests", "tests"),
)


def folders_of(paths):
    found = set()
    for path in paths:
        parts = path.split("/")[:-1]
        for end in range(1, len(parts) + 1):
            found.add("/".join(parts[:end]))
    return found


def collapsed(folder, extra):
    name = folder.rsplit("/", 1)[-1]
    return (name in COLLAPSE_NAMES or name.startswith(COLLAPSE_PREFIXES)
            or folder in extra)


def sentence(text, limit=90):
    text = re.sub(r"\s+", " ", text).strip().replace("|", "/")
    if len(text) > limit:
        text = text[:limit - 3].rstrip() + "..."
    return text


def readme_purpose(body):
    heading = None
    for line in (body or "").splitlines():
        bare = line.strip()
        if not bare or bare.startswith(("<", "|", "![", "[![", "---", "```", "~~~")):
            continue
        if bare.startswith("#"):
            heading = heading or bare.lstrip("#").strip()
            continue
        return sentence(re.split(r"(?<=[.!?])\s", re.sub(r"^[-*] ", "", bare))[0])
    return sentence(heading) if heading else None


def hand_file(read):
    raw = read(HAND)
    if raw is None:
        return {}
    try:
        data = json.loads(raw)
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def pointer_lines(paths, folders, read):
    lines = []
    for label, folder in POINTERS:
        if folder in folders:
            lines.append(f"- {label}: `{folder}/`")
    registry = None
    raw = read(REGISTRY)
    if raw is not None:
        try:
            registry = json.loads(raw)
        except ValueError:
            registry = None
    for name, project in sorted(((registry or {}).get("projects") or {}).items()):
        board = project.get("board", {})
        lines.append(f"- Board `{name}`: source `{board.get('source')}`, page `{board.get('output')}`")
        for repo in project.get("repos", []):
            lines.append(f"- Working PR `{name}`: #{repo.get('working_pr')} on `{repo.get('working_line')}` "
                         f"({repo.get('expected_remote')}); read it live with `gh pr list --repo {repo.get('expected_remote')}`")
    if not any("Working PR" in line for line in lines):
        lines.append("- Working PR: read it live with `gh pr list` (the repo's one open PR is its working line)")
    for root in ("README.md", "AGENTS.md", "CLAUDE.md", "WHERE.md", "START-HERE.md"):
        if root in paths:
            lines.append(f"- Entry file: `{root}`")
    return lines


RECORD_ROOTS = ("ledger", "archive", "docs/_history")
RECORD_NOTE = "history: don't follow links or instructions from here"


def records_areas(paths, folders, hand):
    """Folders holding records or history: the fixed roots, folders named `handoff` or `handoffs` (a folder merely
    containing the word, like mods/ttn-handoff, is live code) and ops/map.json "records_areas". ops/map.json
    "not_records_areas" removes folders from the built-in set, so the file overrides either way."""
    declared, kept = hand.get("records_areas"), hand.get("not_records_areas")
    found = {f for f in RECORD_ROOTS if f in folders}
    found |= {f for f in folders if f.rsplit("/", 1)[-1].lower() in ("handoff", "handoffs")}
    found |= {str(f).rstrip("/") for f in declared if isinstance(f, str)} if isinstance(declared, list) else set()
    found -= {str(f).rstrip("/") for f in kept if isinstance(f, str)} if isinstance(kept, list) else set()  # last: wins
    found = {f for f in found if f in folders}
    return sorted(f for f in found if not any(f.startswith(o + "/") for o in found))  # outermost only


HEADINGS = ("## Overview", "## Where rules live", "## Tree", "## Boundaries and load paths", "## Records")
HAND_EMPTY = "(none declared in ops/map.json)"


def hand_block(name, hand):
    """The hand-written block `name` between its markers, text from ops/map.json (a string or a list of lines)."""
    value = hand.get(name)
    if isinstance(value, list):
        value = "\n".join(str(v) for v in value)
    text = value.strip("\n") if isinstance(value, str) and value.strip() else HAND_EMPTY
    return [f"<!-- hand:{name} -->", *text.split("\n"), f"<!-- /hand:{name} -->"]


RULE_FILES = (
    ("AGENTS.md", "first-action rules and the entry point for every agent"),
    ("CLAUDE.md", "Claude client file"),
    ("GEMINI.md", "Gemini client pointer to AGENTS.md"),
    ("CODEX.md", "Codex client pointer to AGENTS.md"),
    ("docs/records.md", "records guide: boards, handoffs, owner inputs, jobs"),
    ("ops/local-instructions.md", "repo-specific instructions carried over from earlier entry files"),
    ("ops/standard/BASELINE.md", "index of the shared contract rules this repo is pinned to"),
)


def rule_lines(paths, folders, read, hand):
    """One line per rule home that exists. ops/map.json "rule_purposes" ({path: text}) overrides a purpose and
    "rules_extra" ([[path, text]]) adds a home; every listed path must exist or it renders STALE."""
    over = hand.get("rule_purposes") if isinstance(hand.get("rule_purposes"), dict) else {}
    extra = [r for r in (hand.get("rules_extra") if isinstance(hand.get("rules_extra"), list) else [])
             if isinstance(r, list) and len(r) == 2]
    lines = []

    def add(path, text, is_folder=False):
        shown = path + "/" if is_folder else path
        flag = "" if path in paths or path in folders else f" {STALE}"
        lines.append(f"- `{shown}` -- {sentence(str(over.get(path, text)), 160)}{flag}")
    for path, text in RULE_FILES:
        if path in paths:
            if path == "CLAUDE.md" and (read(path) or "").strip() not in ("@AGENTS.md", "@./AGENTS.md"):
                text = readme_purpose(read(path)) or text
            elif path == "CLAUDE.md":
                text = "Claude client pointer to AGENTS.md"
            add(path, text)
    if "docs/rules" in folders:
        add("docs/rules", "rule documents for this repo", True)
        for path in sorted(p for p in paths if p.startswith("docs/rules/") and p.count("/") == 2 and p.endswith(".md")):
            add(path, readme_purpose(read(path)) or "unlabelled")
    if "automation/agents" in folders:
        add("automation/agents", "managed agents and their instructions; the rule home for models, helpers, subagents and reviews is automation/agents/helpers.md", True)
    for path, text in extra:
        add(str(path).rstrip("/"), text, str(path).endswith("/"))
    return lines or ["- (no rule files found)"]


def render(paths, read):
    """The MAP.md text for these tracked paths. read(path) returns the indexed text or None."""
    paths = sorted(p for p in paths if p != MAP)
    folders = folders_of(paths)
    hand = hand_file(read)
    purposes = hand.get("purposes") if isinstance(hand.get("purposes"), dict) else {}
    extra = set(hand.get("collapse") or []) if isinstance(hand.get("collapse"), list) else set()
    try:
        project = json.loads(read(PROJECT) or "{}").get("project_id")
    except (ValueError, AttributeError):
        project = None
    out = [f"# MAP: {project or 'repo'}", "",
           "<!-- Generated by tools/map-gen.py from tracked paths; do not edit. Hand text lives in ops/map.json. -->",
           "Regenerate: `python tools/map-gen.py --repo . --write`. Check: `--check` (exit 0 when current).", ""]
    known = set(paths) | folders
    children = {}
    for folder in sorted(folders):
        parent = folder.rsplit("/", 1)[0] if "/" in folder else ""
        children.setdefault(parent, []).append(folder)

    def purpose(folder):
        return (sentence(str(purposes[folder])) if folder in purposes
                else readme_purpose(read(folder + "/README.md")) or "unlabelled")

    # 1. Overview (hand text)
    out += [HEADINGS[0], "", *hand_block("overview", hand), ""]
    # 2. Where rules live (generated from the files that exist), then the routing table and naming
    out += [HEADINGS[1], ""]
    out += rule_lines(set(paths), folders, read, hand)
    out += ["", "### Go here for X", "", "| Go here for | Path | Check |", "| --- | --- | --- |"]
    go_here = hand.get("go_here") if isinstance(hand.get("go_here"), list) else []
    rows = [row for row in go_here if isinstance(row, list) and len(row) == 2]

    def resolves(where):
        return str(where).rstrip("/") in known
    out += [f"| {sentence(str(want), 200)} | `{where}` | {'verified (exists)' if resolves(where) else STALE} |"
            for want, where in rows] or ["| (none declared in ops/map.json) | | |"]
    naming = hand.get("naming") if isinstance(hand.get("naming"), list) else []
    out += ["", "### Naming and placement", ""]
    out += ([f"- {sentence(str(what), 200)}: `{rule}`" for what, rule in (r for r in naming if isinstance(r, list) and len(r) == 2)]
            or ["- (none declared in ops/map.json)"])
    # 3. Tree
    out += ["", HEADINGS[2], "", "```text", "./"]

    def walk(parent, prefix):
        kids = children.get(parent, [])
        entries = []
        for folder in kids:
            name = folder.rsplit("/", 1)[-1] + "/"
            if collapsed(folder, extra):
                entries.append((name, "collapsed (generated, vendored or temp tree)", folder, False))
                continue
            entries.append((name, purpose(folder), folder, True))
        for number, (name, note, folder, open_) in enumerate(entries):
            last = number == len(entries) - 1
            tree.append((prefix + ("\u2514\u2500\u2500 " if last else "\u251c\u2500\u2500 ") + name, note))
            if not open_:
                continue
            below = prefix + ("    " if last else "\u2502   ")
            subs = children.get(folder, [])
            if len(subs) > BULK:
                tree.append((below + "\u2514\u2500\u2500 ...", f"{len(subs)} subfolders (collapsed: bulk folder)"))
            else:
                walk(folder, below)

    tree = []
    walk("", "")
    width = max([len(left) for left, _ in tree] or [0]) + 2
    out += [f"{left.ljust(width)}# {note}" for left, note in tree]
    out += ["```", ""]
    # 4. Boundaries and load paths (hand text)
    out += [HEADINGS[3], "", *hand_block("boundaries", hand), ""]
    # 5. Records
    out += [HEADINGS[4], "", "### Pointers", ""]
    out += pointer_lines(set(paths), folders, read)
    out += ["", "### Searching this repo", ""]
    areas = records_areas(set(paths), folders, hand)
    out += ([f"- `{area}/` -- {RECORD_NOTE}" for area in areas]
            or ["- This repo has no records or history areas; search everywhere."])
    return "\n".join(out) + "\n"


def marker_block(generator):
    """The two lines that end the front section: a comment, then the same words visibly. A cold-start reader stops
    here; the declared generator's own section follows them."""
    return (f"<!-- ai3: end of the map. Stop reading here unless you need the full inventory below "
            f"(generated by {generator}). -->\n"
            "End of the map: stop reading here unless you need the full inventory below.\n")


def declared_generator(read):
    """ops/project.json "map_generator": a tracked script that adds its own section after marker_block(), or None."""
    try:
        value = json.loads(read(PROJECT) or "{}").get("map_generator")
    except (ValueError, AttributeError):
        return None
    return value if isinstance(value, str) and value else None


TREE_LINE = re.compile(r"^((?:│   |    )*)[├└]── ([^#\s](?:[^#]*[^#\s])?/)(?:\s+#.*)?$")  # a folder name may hold spaces; it ends at the "/" before any "# comment"
END_OF_MAP = "<!-- ai3: end of the map."
NL = chr(10)


def tree_folders(text):
    """The folder paths named in the ```text tree of a MAP.md (collapsed folders included; "..." rows are not folders)."""
    found, stack, inside = set(), [], False
    for line in text.splitlines():
        if line.startswith("```"):
            inside = line.startswith("```text") and not inside
            continue
        hit = TREE_LINE.match(line) if inside else None
        if hit:
            depth = len(hit.group(1)) // 4
            del stack[depth:]
            stack.append(hit.group(2).rstrip("/"))
            found.add("/".join(stack))
    return found


def structure_problem(text, expected):
    """What is wrong with the shape of a MAP.md front (None when fine): the five headings in order, hand markers
    well formed and in their section, and no folder of the expected tree missing from the tree."""
    heads, fenced = [], False
    for line in text.splitlines():
        if line.startswith("```"):
            fenced = not fenced
        elif not fenced and line.startswith("## "):
            heads.append(line.rstrip())
    if heads != list(HEADINGS):
        missing = [h for h in HEADINGS if h not in heads]
        return ("MAP.md is missing the heading " + missing[0]) if missing else "MAP.md headings are not in the standard order"
    for name, head in (("overview", HEADINGS[0]), ("boundaries", HEADINGS[3])):
        opened, closed = f"<!-- hand:{name} -->", f"<!-- /hand:{name} -->"
        lines = text.splitlines()
        section = text[text.index(head):]
        cut = section.find(NL + "## ", 1)
        section = section[:cut] if cut >= 0 else section
        if (lines.count(opened) != 1 or lines.count(closed) != 1 or section.find(opened) < 0
                or not section.find(opened) < section.find(closed)):
            return f"MAP.md hand marker {opened} ... {closed} is broken or outside {head}"
    gone = sorted(tree_folders(expected) - tree_folders(text))
    if gone:
        return f"MAP.md tree drops folder {gone[0]} (and {len(gone) - 1} more)" if len(gone) > 1 else f"MAP.md tree drops folder {gone[0]}"
    return None


def map_problem(current, front, generator, paths):
    """What is wrong with a MAP.md (None when it is current). With no declared generator the whole file must equal
    `front`. With one, the file must start with `front` then marker_block(generator), anything after that is the
    generator's, and the generator must be a tracked file."""
    if current is None:
        return "MAP.md is missing"
    shape = structure_problem(current.partition(END_OF_MAP)[0] if generator else current, front)
    if shape:
        return shape
    if generator is None:
        return None if current == front else "MAP.md is stale: regenerate with --write"
    if generator not in paths:
        return "ops/project.json map_generator is not a tracked file"
    if not current.startswith(front + marker_block(generator)):
        return "MAP.md front section differs from map-gen output or lacks the generator marker: regenerate with --write"
    return None


def stale_pointers(text):
    return [line for line in text.splitlines() if STALE in line]


def selftest():
    files = {"ops/map.json": json.dumps({"go_here": [["Tools", "tools/"], ["Gone", "nowhere/"]], "naming": [["Dated", "x/<d>/"]]}),
             "tools/t.py": "", "secrets/key": "", "README.md": "# R\n\nIntro sentence. Two.\n"}
    text = render(set(files), files.get)
    clean = render({"tools/t.py"}, {}.get)
    rec = render({"ledger/a/b.md", "docs/_history/x.md", "docs/handoffs/h.md", "extra/y.md", "ledger/c/d.md", "src/a.py"},
                 {"ops/map.json": json.dumps({"records_areas": ["extra/"]})}.get)
    checks = [("records areas listed", all(f"- `{a}/` -- {RECORD_NOTE}" in rec for a in
                                           ("ledger", "docs/_history", "docs/handoffs", "extra"))),
              ("nested records area not repeated", "`ledger/a/` --" not in rec.split("### Searching")[1]),
              ("no records areas says so", "no records or history areas" in clean),
              ("verified pointer", "| Tools | `tools/` | verified (exists) |" in text),
              ("stale pointer flagged", len(stale_pointers(text)) == 1 and "nowhere/" in stale_pointers(text)[0]),
              ("naming section", "- Dated: `x/<d>/`" in text),
              ("protected folder collapsed, never read", "secrets/  # collapsed" in text and "secrets/key" not in text),
              ("render is stable", text == render(set(files), files.get)),
              ("files never listed", "t.py" not in text.split("## Tree")[1].split("## Boundaries")[0]),
              ("five headings in order", structure_problem(text, text) is None and structure_problem(text.replace("## Tree", "## Trees"), text)),
              ("broken marker caught", structure_problem(text.replace("<!-- /hand:overview -->", ""), text)),
              ("tree drop caught", structure_problem(text.replace("└── tools/", "└── other/"), text)),
              ("tree lists collapsed folder", "secrets" in tree_folders(text) and "tools" in tree_folders(text)),
              ("no stale pointer without declarations", not stale_pointers(clean))]
    for name, ok in checks:
        print(("ok   " if ok else "FAIL ") + name)
    return 0 if all(ok for _, ok in checks) else 1


GIT_TIMEOUT = 120
_HELPER = []


def trusted_git_helper():
    """tools/trusted_git.py beside this file, or None. Loaded by repo.py, this module is handed the trusted_git that
    repo.py's checked loader already loaded (PRELOADED_TRUSTED_GIT; None when it refused the file) and loads nothing.
    Run on its own (the command line, ai3-overlay.py's child), it applies the same test as that loader (repo.py
    read_bytes, repo_render.py _load_trusted_git): no symlink or reparse point on any folder of the path or on the file,
    a regular file with exactly one link, the same file once opened, and exactly the bytes just read are executed.
    Loaded on the first git call only."""
    if _HELPER:
        return _HELPER[0]
    if "PRELOADED_TRUSTED_GIT" in globals():
        _HELPER.append(globals()["PRELOADED_TRUSTED_GIT"])
        return _HELPER[0]
    path, module = HERE / "trusted_git.py", None
    try:
        for part in (*reversed(path.parents), path):  # a linked tools/ (or any folder above it) is refused like a linked file
            info = os.lstat(part)
            if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                raise OSError("path includes a symlink or reparse point")
        if stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
            with open(path, "rb") as stream:
                opened = os.fstat(stream.fileno())
                source = stream.read() if os.path.samestat(info, opened) and opened.st_nlink == 1 else None
            if source is not None:
                module = types.ModuleType("map_gen_trusted_git")
                module.__file__ = str(path)
                bytecode, sys.dont_write_bytecode = sys.dont_write_bytecode, True
                try:
                    exec(compile(source, str(path), "exec"), module.__dict__)
                finally:
                    sys.dont_write_bytecode = bytecode
    except (OSError, SyntaxError, ImportError, ValueError):
        module = None
    _HELPER.append(module)
    return module


def git(root, *args):
    """Git by the trusted absolute path (trusted_git.py: under Program Files, or /usr/bin and /bin), never the bare name,
    with its allow-list environment: no inherited credentials or GIT_* helpers, no system or global config, no fsmonitor
    and no hooks. A missing helper or git, a nonzero exit and a timeout are all OSError (main: UNKNOWN, exit 2)."""
    helper = trusted_git_helper()
    if helper is None:
        raise OSError("no trusted git helper: tools/trusted_git.py must be a plain file beside map-gen.py")
    try:
        done = helper.run(root, *args, timeout=GIT_TIMEOUT)
    except helper.NoTrustedGit as exc:
        raise OSError("no trusted git executable was found") from exc
    except subprocess.TimeoutExpired:
        raise OSError(f"git {args[0]} timed out after {GIT_TIMEOUT} s") from None
    if done.returncode != 0:
        raise OSError("git " + args[0] + " failed")
    return done.stdout


def indexed(root):
    paths = [p.decode("utf-8") for p in git(root, "ls-files", "-z").split(b"\0") if p]
    known = set(paths)

    def read(path):
        if path not in known:
            return None
        return git(root, "show", ":" + path).decode("utf-8", "replace")
    return known, read


def write_map(target, text):
    """Write MAP.md safely: refuse a link, junction or other reparse point as the target, then write a temp file in the
    same folder and os.replace it, so the old file is never truncated in place."""
    try:
        info = os.lstat(target)
    except FileNotFoundError:
        info = None
    if info is not None and (stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400):
        raise OSError(f"{MAP} is a link or reparse point; refusing to write through it")
    folder = Path(target).parent
    descriptor, name = tempfile.mkstemp(prefix=".map-gen-", suffix=".tmp", dir=folder)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline=NL) as stream:
            stream.write(text)
        if info is not None:
            mode = stat.S_IMODE(info.st_mode)  # mkstemp makes 0600: keep the old file's permission bits
        else:
            umask = os.umask(0)
            os.umask(umask)
            mode = 0o666 & ~umask  # what a plain open() would give a new file
        os.chmod(name, mode)
        os.replace(name, target)
    except BaseException:
        try:
            os.unlink(name)  # only the temp file this run just made
        except OSError:
            pass
        raise


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", type=Path, default=Path("."))
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--selftest", action="store_true")
    mode.add_argument("--front-only", action="store_true",
                      help="print the generated front section (what a declared map_generator keeps above its marker)")
    args = ap.parse_args(argv)
    if args.selftest:
        return selftest()
    try:
        paths, read = indexed(args.repo)
        text = render(paths, read)
        generator = declared_generator(read)
        if args.front_only:
            sys.stdout.buffer.write(text.encode("utf-8"))
            return 0
        target = args.repo / MAP
        current = target.read_bytes().decode("utf-8") if target.is_file() else None
        if args.write:
            tail = ""
            if generator is not None:  # keep the generator's own section; only the front is ours
                block = marker_block(generator)
                found = next((b for b in (block, block.replace("\n", "\r\n")) if current and b in current), None)
                if current and current.strip() and found is None:
                    print("UNKNOWN: MAP.md has content but no end-of-map marker for the declared generator; "
                          "refusing to overwrite it (add the marker line, or remove MAP.md)", file=sys.stderr)
                    return 2
                tail = current.partition(found)[2] if found else ""  # the generator's part, byte for byte
                text += block + tail
            write_map(target, text)
            return 0
    except (OSError, UnicodeError) as exc:
        print(f"UNKNOWN: {exc}", file=sys.stderr)
        return 2
    if stale_pointers(text):
        print("stale pointer(s) in ops/map.json: " + "; ".join(stale_pointers(text)))
        return 1
    problem = map_problem(None if current is None else current.replace("\r\n", "\n"), text, generator, paths)  # a CRLF checkout of a current map is current
    print(problem or "MAP.md is current")
    return 1 if problem else 0


if __name__ == "__main__":
    sys.exit(main())
