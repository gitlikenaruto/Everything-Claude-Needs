"""repo_render.py -- `repo.py render` and `repo.py lock` (AI 3.0, row ai3/C1b part 1). Python 3 stdlib only.

render: builds the managed instruction files for one repo from the Dev contract at a pinned commit plus the repo's own
        ops/project.json (both read from Git objects, never from a working tree), and writes them only into --out
        (a new temp dir by default). Into the repo only with --write. A generated file in the repo that differs from a
        fresh render is reported by reason code only (GEN-DIFF, GEN-DIFF-WORKTREE); no content is echoed.
lock:   render, then write ops/standard.lock.json (source commit, renderer and schema revision, per-file sha256).

Registry: the board commands come from T/ops/registry/projects.json as a committed blob at refs/remotes/origin/main of
ttn-dev-main (never its working tree or HEAD); a missing ref or blob, or an unparsable one, is exit 2.
Stale vs hand edit: a tracked file byte-equal to the render at the pin the tracked lock records (today's other inputs)
is STALE, not DRIFT, so --write can update it after a pin bump; any other difference is a hand edit. `lock` also
compares the tracked lock with the fresh one (a dry run exits 1 with LOCK-DIFF; LOCK-STALE when it is the earlier
pin's own lock); `lock --write` rewrites the lock whatever it held, `render --write` is refused by LOCK-DIFF.

Exit codes (the standard's): 0 rendered and nothing to report, 1 an established violation (a hand-edited, stale or
absent generated file: DRIFT, STALE, ABSENT), 2 missing evidence (contract, pin, ops/project.json, a managed path that is
not a clean regular file, a link or reparse point on a destination: nothing is written) or a project field left
`unbound` (the files are still rendered into --out and the UNBOUND lines printed, but nothing goes into the repo, even
with --write). --write measures drift first and refuses (exit 1, nothing written) when any managed file differs; it
writes each file through a temp file in the same directory and os.replace. No model calls. Nothing is ever deleted
by this module (a failed write names its leftover temp file).

Pin (open decision for TTN): the registry is empty at this head, so the pin is verified against the contract repo
given by --contract-repo: a full commit OID (never a ref name or short SHA), the repo is its own toplevel, the OID is a
commit object there, and the contract file exists at it. The pin read from the target's own tracked lock gets the
same checks; it stays self-attested until the registry or a TTN receipt binds an approved line.
"""

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

RENDERER_REVISION = "ai3-render-1"
SCHEMA_VERSION = "ai3-lock-1"
# The file Dev's promote.py promotes as the user-level CLAUDE.md ("Dev's existing contract file owns global rules").
CONTRACT_PATH = "contract/home-claude-CLAUDE.md"
# Default home of Dev's contract repo on this PC; --contract-repo overrides it (open decision: TTN binds the real path).
DEFAULT_CONTRACT_REPO = Path(os.environ.get("USERPROFILE") or os.path.expanduser("~")).joinpath("Dev", "github", "repos", "dev-main")
PROJECT = "ops/project.json"
LOCK = "ops/standard.lock.json"
BASELINE = "ops/standard/BASELINE.md"
MANAGED = ("AGENTS.md", "CLAUDE.md", "GEMINI.md", "CODEX.md", BASELINE)
UNBOUND = "unbound"
ID = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*\Z")
SHA = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})\Z")
SAFE_PATH = re.compile(r"[A-Za-z0-9._/-]+\Z")
SAFE_COMMAND = re.compile(r"[A-Za-z0-9._/ =:\\-]+\Z")
UNSAFE_COMPONENT = re.compile(r'[<>:"\\|?*\x00-\x1f]')
APPROVED_LINE = "refs/remotes/origin/main"
REGISTRY = "/".join(("ops", "registry", "projects.json"))  # T/ops/registry/projects.json: owns the released board generator and validator
REPARSE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("repo_render_trusted_git", HERE / "trusted_git.py")
trusted_git = importlib.util.module_from_spec(_spec)
_bytecode = sys.dont_write_bytecode
try:
    sys.dont_write_bytecode = True
    _spec.loader.exec_module(trusted_git)
except (OSError, ImportError, SyntaxError):
    trusted_git = None
finally:
    sys.dont_write_bytecode = _bytecode


class Unknown(Exception):
    """Required evidence is missing or unusable; the caller exits 2 and writes nothing."""


class Mismatch(Unknown):
    """The evidence was read and it is not the approved release (a pin off the approved line)."""


def git(root, *args):
    done = git_run(root, *args)
    if done.returncode:
        raise Unknown("Git data is unavailable")
    return done.stdout


def git_run(root, *args):
    """The trusted, hardened Git run; the caller reads the return code (git() raises on any nonzero)."""
    root = Path(root)
    if trusted_git is None or not root.is_absolute() or root == Path(root.anchor):
        raise Unknown("Git needs an absolute directory below the drive root")
    env = trusted_git.hardened_env()
    for key in tuple(env):
        if key.upper() in {"HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE"}:
            env.pop(key)
    dirs = ([r"C:\Program Files\Git\cmd", r"C:\Program Files (x86)\Git\cmd", r"C:\Windows\System32"]
            if os.name == "nt" else ["/usr/bin", "/bin"])
    env["PATH"] = os.pathsep.join(dirs)
    env.update(GIT_OPTIONAL_LOCKS="0", GIT_NO_LAZY_FETCH="1", GIT_NO_REPLACE_OBJECTS="1", GIT_ALLOW_PROTOCOL="")
    tool = trusted_git.trusted_git(path_env=env["PATH"])
    if tool is None:
        raise Unknown("trusted Git executable is unavailable")
    try:
        done = subprocess.run([tool, "-c", "core.fsmonitor=false", "-c", f"core.excludesFile={os.devnull}",
                               "-C", str(root), *args], env=env, capture_output=True, timeout=30,
                              stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError) as exc:
        raise Unknown("local Git command could not complete") from exc
    return done


def normalise(raw):
    """Line endings to LF, explicitly: this PC has core.autocrlf=true."""
    return raw.replace(b"\r\n", b"\n")


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def decode(raw):
    try:
        return raw.decode("utf-8-sig")
    except UnicodeError as exc:
        raise Unknown("text is not valid UTF-8") from exc


# ---- inputs ------------------------------------------------------------------------------------------------------

def check_repo(repo):
    if not repo.is_dir():
        raise Unknown("target repo directory is missing")
    prefix = git(repo, "rev-parse", "--show-prefix").decode().strip()
    if prefix:
        raise Unknown("target must be the repo root")


def index_entries(repo):
    entries = {}
    for row in git(repo, "ls-files", "--stage", "-z").decode("utf-8", "surrogateescape").split("\0"):
        if row:
            meta, _, path = row.partition("\t")
            entries.setdefault(path, []).append(meta.split())
    return entries


def index_blob(repo, entries, path):
    """The stage-0 regular-file blob of path, or None when it is not (cleanly) tracked."""
    rows = entries.get(path)
    if not rows or len(rows) != 1 or rows[0][2] != "0" or rows[0][0] not in ("100644", "100755"):
        return None
    return git(repo, "cat-file", "blob", rows[0][1])


def managed_blob(repo, entries, path):
    """The blob of a managed path: None when it is not tracked; Unknown when it is tracked as anything but one clean
    stage-0 regular file (a symlink, a gitlink, an unmerged entry)."""
    rows = entries.get(path)
    if not rows:
        return None
    if len(rows) != 1 or rows[0][2] != "0" or rows[0][0] not in ("100644", "100755"):
        raise Unknown("a managed path is tracked as something other than one clean regular file")
    return git(repo, "cat-file", "blob", rows[0][1])


def read_project(repo, entries):
    raw = index_blob(repo, entries, PROJECT)
    if raw is None:
        raise Unknown("ops/project.json is not tracked in the target repo: render reads the Git index, so run `git add ops/project.json` first")
    try:
        value = json.loads(decode(raw), object_pairs_hook=_unique, parse_constant=_reject)
    except (ValueError, RecursionError) as exc:
        raise Unknown("ops/project.json is malformed") from exc
    if not isinstance(value, dict):
        raise Unknown("ops/project.json root is not an object")
    if not isinstance(value.get("project_id"), str) or not ID.fullmatch(value["project_id"]):
        raise Unknown("ops/project.json has no valid immutable project ID")
    return value


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _reject(_value):
    raise ValueError("nonstandard JSON number")


def read_contract(contract_repo, rev):
    """Verify the pin against the contract repo, then read the contract file at it. Any failure is Unknown."""
    if not isinstance(rev, str) or not SHA.fullmatch(rev):
        raise Unknown("the pin must be a full commit ID (no branch name, tag or short SHA)")
    contract_repo = Path(contract_repo)
    if not contract_repo.is_dir():
        raise Unknown("contract repo directory is missing")
    top = git(contract_repo, "rev-parse", "--show-toplevel").decode().strip()
    if not top or not os.path.samefile(top, contract_repo):
        raise Unknown("the contract repo path must be a repository root")
    kind = git_run(contract_repo, "cat-file", "-t", rev)
    if kind.returncode or kind.stdout.decode().strip() != "commit":
        raise Mismatch("the pin is not a commit in the contract repo")
    # The approved line (TTN ruling): the contract repo's refs/remotes/origin/main. The pin must be on it.
    if git_run(contract_repo, "rev-parse", "--verify", "--quiet", APPROVED_LINE + "^{commit}").returncode:
        raise Unknown("the contract repo has no refs/remotes/origin/main (the approved line)")
    if git_run(contract_repo, "merge-base", "--is-ancestor", rev, APPROVED_LINE).returncode:
        raise Mismatch("the pin is not an ancestor of origin/main in the contract repo (not on the approved line)")
    if git_run(contract_repo, "cat-file", "-e", f"{rev}:{CONTRACT_PATH}").returncode:
        raise Mismatch("the contract file is missing at the pin")
    raw = git(contract_repo, "cat-file", "blob", f"{rev}:{CONTRACT_PATH}")
    return rev, normalise(raw)


def read_registry_refs(ttn_root, ref=None):
    """(generator command, validator command) from T/ops/registry/projects.json, each None when the registry does not
    name one. The registry is the checker's own record, so it is read as a committed blob at refs/remotes/origin/main
    of ttn-dev-main (the approved line, the same anchor as the freeze record): never the working tree, the target's
    HEAD or the contract pin. A missing ref or blob, a blob that is not a regular file and an unparsable blob are
    Unknown; an empty registry ({}) is valid and leaves the commands unbound (the pin checks stay in force)."""
    ref = ref or APPROVED_LINE  # an explicit --ttn-root / AI3_TTN_ROOT reads that checkout's HEAD instead
    root = Path(ttn_root)
    if not root.is_dir():
        raise Unknown("the ttn-dev-main checkout is missing")
    done = git_run(root, "rev-parse", "--show-toplevel")
    top = "" if done.returncode else done.stdout.decode("utf-8", "replace").strip()
    if not top or not os.path.samefile(top, root):
        raise Unknown("the ttn-dev-main path must be a repository root")
    if git_run(root, "rev-parse", "--verify", "--quiet", ref + "^{commit}").returncode:
        raise Unknown("ttn-dev-main has no refs/remotes/origin/main (the approved line)")
    done = git_run(root, "ls-tree", "-z", ref, "--", REGISTRY)
    row = "" if done.returncode else done.stdout.decode("utf-8", "replace").split("\0")[0]
    meta, _, path = row.partition("\t")
    fields = meta.split()
    if len(fields) != 3 or path != REGISTRY:
        raise Unknown("the registry is not committed at origin/main of ttn-dev-main")
    if fields[1] != "blob" or fields[0] not in ("100644", "100755"):
        raise Unknown("the registry is not a regular file at origin/main of ttn-dev-main")
    raw = git(root, "cat-file", "blob", fields[2])
    try:
        value = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique, parse_constant=_reject)
    except (ValueError, RecursionError) as exc:  # UnicodeError is a ValueError
        raise Unknown("the registry is malformed") from exc
    if not isinstance(value, dict):
        raise Unknown("the registry root is not an object")
    projects = value.get("projects")
    return value.get("board_generator_ref"), value.get("board_validator_ref"), projects if isinstance(projects, dict) else {}


def pinned_revision(repo, entries):
    raw = index_blob(repo, entries, LOCK)
    if raw is None:
        raise Unknown("no --rev given and the repo has no tracked lock to take a pin from")
    try:
        pin = json.loads(decode(raw)).get("source_commit")
    except (ValueError, AttributeError) as exc:
        raise Unknown("the repo's lock file is malformed") from exc
    if not isinstance(pin, str) or not SHA.fullmatch(pin):
        raise Unknown("the repo's lock file has no full source commit")
    return pin


# ---- rendering ---------------------------------------------------------------------------------------------------

def one_line(value):
    return " ".join(str(value).split())


def text_value(project, key, notes, field=None):
    value = project.get(key)
    if isinstance(value, str) and value.strip():
        value = one_line(value)
        if "{{" in value or "}}" in value:
            raise Unknown("a project value contains template placeholder text")
        return value
    notes.append((field or key, "PROJECT-FIELD-ABSENT"))
    return UNBOUND


def resolver(project, key):
    keys = project.get("resolver_keys")
    return keys.get(key) if isinstance(keys, dict) else None


def path_value(value):
    if isinstance(value, str) and SAFE_PATH.fullmatch(value) and all(
            part not in ("", ".", "..") and not UNSAFE_COMPONENT.search(part) for part in value.split("/")):
        return value
    return None


PENDING = re.compile(r"pending:([A-Za-z0-9._/ -]+)\Z")


def pending_value(value):
    """The reason of a registry `pending:<reason>` board value (an explicit unbound, not an absent field), or None."""
    found = PENDING.fullmatch(value) if isinstance(value, str) else None
    return found[1].strip() if found and found[1].strip() else None


def command_value(value):
    if isinstance(value, str) and value.strip() and SAFE_COMMAND.fullmatch(one_line(value)):
        return one_line(value)
    return None


TTN_REPO = "ttn-repo/ttn-dev-main"


def ttn_board(project_id, board_json, html, entries, refs):
    """(board source text, TTN-path text or None). A board the registry places in TTN, not tracked in the repo, is
    rendered as a path the reader can follow: `boards/x.html` in ttn-repo/ttn-dev-main (`T/boards/x.html`)."""
    rows = refs[2]
    board = (rows.get(project_id) or {}).get("board")
    if not isinstance(board, dict):
        return board_json, None

    def where(path):
        path = path_value(path)
        if path is None or path in entries:
            return None
        return f"`{path}` in {TTN_REPO} (`T/{path}`)"
    placed = where(board.get("output")) if html and board.get("output") == html else None
    source = where(board.get("source")) if board_json and board.get("source") == board_json else None
    return (source or board_json), placed


def render_agents(project, entries, short_commit, notes, refs):
    project_id = project["project_id"]
    actions = first_action_blocks(project)
    name = text_value(project, "display_name", notes)
    purpose = text_value(project, "purpose", notes)
    profile = text_value(project, "delivery_profile", notes)
    registered = (refs[2].get(project_id) or {}).get("board")
    pending = (pending_value(resolver(project, "board")) or pending_value(resolver(project, "board_html"))
               or (pending_value(registered.get("source")) if isinstance(registered, dict)
                   and resolver(project, "board") is None else None))
    board_json = path_value(resolver(project, "board"))
    if board_json is None and not pending:
        notes.append(("board_json_path", "PROJECT-FIELD-ABSENT"))
    html = path_value(resolver(project, "board_html")) or path_value(resolver(project, "legacy_board"))
    essentials = text_value(project, "essentials", notes)
    board_json, board_html_ttn = ttn_board(project_id, board_json, html, entries, refs)
    # The commands come from the registered common release, never from the target's own project.json.
    generate, check = command_value(refs[0]), command_value(refs[1])
    for label, raw, value in (("board_generate_command", refs[0], generate), ("board_check_command", refs[1], check)):
        if value is None:
            notes.append((label, "REGISTRY-REF-ABSENT" if raw is None else "REGISTRY-REF-UNSAFE"))
    if html is None and pending:
        board_html = f"`{UNBOUND}`"
    elif html is None:
        notes.append(("board_html_path", "PROJECT-FIELD-ABSENT"))
        board_html = f"`{UNBOUND}`"
    elif html in entries:
        board_html = f"[generated board](<{html}>)"
    elif board_html_ttn:
        board_html = f"generated board {board_html_ttn}"
    else:
        board_html = f"generated board `{html}`"
    board_source = board_json if (board_json or "").startswith("`") else f"`{board_json or UNBOUND}`"
    lines = [
        f"# Working in {name}",
        "",
        f"Project ID `{project_id}` \u00b7 {purpose} \u00b7 {profile}",
        "",
        "- Start at [the docs index](docs/index.md). Use [the operator link](docs/owner.md) for the operating view.",
        "- From the repo root, run `py -3 tools/repo.py list`. If Python is unavailable, open [the action list](docs/actions.md).",
        "- Verify the checkout with `py -3 tools/repo.py check --offline`. Run the registered action for this task.",
        "- Before editing, read the [applicable rules](docs/rules/index.md) and [active acceptance cases](docs/acceptance/index.md).",
        "- Find related skills, agents, mods and sister projects in [the catalog](docs/reference/catalog.md).",
        "- Use [the records guide](docs/records.md) for boards, handoffs, owner inputs and jobs.",
        f"- Board source: pending ({pending})." if pending else f"- Board source {board_source} \u00b7 {board_html}.",
        f"- From the repo root, generate with `{generate or UNBOUND}` and check with `{check or UNBOUND}`.",
        "- Work from the active PR line. Refresh the head and check projected PR size before pushing.",
        "- Agents never write either Claude setup\u2019s settings files. Hook and mod activation belongs to the owner console.",
        "- Keep secret values in their designated files. Use only approved location references in docs and records.",
        "- Client shipments, destructive changes and external sends follow the existing owner authorization rules.",
        "",
        "## First-action rules for this project",
        "",
        f"- Project essentials: {essentials}",
        *[line for block in actions for line in ("", *block.split("\n"))],
        *[""] * bool(actions),
        f"- Shared contract rules are pinned at Dev contract commit `{short_commit}`. Read [the baseline index]({BASELINE}) "
        "before acting; the full commit and file digests are in `ops/standard.lock.json`.",
    ]
    if "ops/local-instructions.md" in entries:
        lines.append("- Repo-specific exceptions: [local instructions](ops/local-instructions.md).")
    return ("\n".join(lines) + "\n").encode("utf-8")


# Codex reads AGENTS.md itself; CODEX.md is only a pointer (owner, 2026-12-05). Kept equal to repo.CODEX_POINTER (test_repo_render asserts it).
CODEX_POINTER = (b"# CODEX.md\nCodex reads AGENTS.md directly; this file only points there: [AGENTS.md](AGENTS.md).\n")


def first_action_blocks(project):
    """Multi-line first-action rules a repo declares as `first_action_rules` in ops/project.json: a list of blocks,
    each kept line for line (LF, outer blank lines trimmed). Absent means none; a malformed or placeholder value is Unknown."""
    value = project.get("first_action_rules")
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(b, str) and b.strip() for b in value):
        raise Unknown("first_action_rules must be a list of non-empty text blocks")
    blocks = [b.replace("\r\n", "\n").replace("\r", "\n").strip("\n") for b in value]
    if any("{{" in b or "}}" in b for b in blocks):
        raise Unknown("a project value contains template placeholder text")
    return blocks


SECTION = re.compile(r"(?m)^#{1,2} (.+?)\s*$")
RULE = re.compile(r"(?m)^- \*\*(.+?)\*\*")


def contract_sections(contract):
    text = decode(contract)
    marks = list(SECTION.finditer(text))
    for number, mark in enumerate(marks):
        end = marks[number + 1].start() if number + 1 < len(marks) else len(text)
        yield mark.group(1), text[mark.start():end]


def cell(value):
    return value.replace("|", "\\|")


def render_baseline(project, full, contract):
    sections = list(contract_sections(contract))
    if not sections:
        raise Unknown("the contract has no sections to index")
    lines = [
        "# Baseline: shared contract index",
        "",
        f"Generated by `tools/repo.py render` (renderer `{RENDERER_REVISION}`). Do not edit by hand; edit the contract "
        "and render again.",
        "",
        f"- Source: `{CONTRACT_PATH}` in the Dev contract repo at commit `{full}`.",
        f"- Contract file sha256 (line endings normalised to LF): `{sha256(contract)}`.",
        f"- Project ID `{project['project_id']}`.",
        "- Scope: index only. Section titles, rule titles and per-section digests; no contract body text is copied here. "
        "Read the contract at the pinned commit for the wording.",
        "",
        "| Contract section | Rules | Section sha256 |",
        "|---|---|---|",
    ]
    titles = []
    for title, body in sections:
        found = [one_line(m.group(1)).rstrip(".:") for m in RULE.finditer(body)]
        shown = [t for t in found if len(t) <= 60 and '"' not in t and "\u201c" not in t]
        titles.append((title, shown, len(found) - len(shown)))
        lines.append(f"| {cell(title)} | {len(found)} | `{sha256(body.encode('utf-8'))}` |")
    lines += ["", "## Rule titles", ""]
    for title, shown, omitted in titles:
        lines.append(f"### {title}")
        lines.append("")
        lines += [f"- {t}" for t in shown] or ["- (none listed)"]
        if omitted:
            lines.append(f"- ({omitted} longer or quoted titles omitted; see the contract)")
        lines.append("")
    return ("\n".join(lines).rstrip("\n") + "\n").encode("utf-8")


def build_outputs(project, entries, full, contract, refs):
    """The four managed files and the UNBOUND notes for one pin."""
    notes = []
    outputs = {
        "AGENTS.md": render_agents(project, entries, full[:12], notes, refs),
        "CLAUDE.md": b"@AGENTS.md\n",
        "GEMINI.md": b"@./AGENTS.md\n",
        "CODEX.md": CODEX_POINTER,
        BASELINE: render_baseline(project, full, contract),
    }
    block = vendored_block(project.get("vendored"))  # vendored upstream material is never generated or compared
    return {path: data for path, data in outputs.items() if not is_vendored_path(block, path)}, notes


def render_all(repo, rev, contract_repo, ttn_root, registry_ref=None):
    """Return (outputs, notes, full commit, contract sha256, project id, index entries, earlier). `earlier()` renders
    the same inputs at the pin the repo's tracked lock records (see earlier_render). Raises Unknown on missing evidence."""
    check_repo(repo)
    entries = index_entries(repo)
    project = read_project(repo, entries)
    if rev is None:
        rev = pinned_revision(repo, entries)
    full, contract = read_contract(contract_repo, rev)
    refs = read_registry_refs(ttn_root, registry_ref)
    outputs, notes = build_outputs(project, entries, full, contract, refs)

    def earlier():
        return earlier_render(repo, entries, project, refs, contract_repo, full)

    return outputs, notes, full, sha256(contract), project["project_id"], entries, earlier


def earlier_render(repo, entries, project, refs, contract_repo, full):
    """(outputs, lock bytes) as the pin recorded in the repo's tracked lock renders them, with today's other inputs;
    None when there is no usable earlier pin (no tracked lock, an unverifiable pin, or the same pin as now). A tracked
    file byte-equal to this render is stale (a legitimate pin bump), not a hand edit."""
    try:
        old_pin = pinned_revision(repo, entries)
        if old_pin == full:
            return None
        old_full, old_contract = read_contract(contract_repo, old_pin)
        outputs, _ = build_outputs(project, entries, old_full, old_contract, refs)
    except Unknown:
        return None
    return outputs, lock_bytes(outputs, old_full, sha256(old_contract), project["project_id"], project.get("vendored"),
                              is_tool_source(repo), render_exceptions(project.get("render_exceptions"), repo))


# The tool set every repo carries beside repo.py (ai3-overlay copies it); the lock pins each file's digest so the
# checker, MAP's header command and the board check run from the released bytes.
TOOL_SET = ("repo.py", "repo_render.py", "trusted_git.py", "map-gen.py", "board.py", "board_schema.json")


def tool_digests():
    """The pin of the complete approved tool set beside this renderer; a missing sibling is Unknown, never omitted."""
    missing = [name for name in TOOL_SET if not (HERE / name).is_file()]
    if missing:
        raise Unknown("the approved tool set is incomplete beside the renderer: " + ", ".join("tools/" + n for n in missing))
    return {"tools/" + name: sha256((HERE / name).read_bytes()) for name in TOOL_SET}


TOOL_SOURCE_REMOTE = re.compile(r"(?i)(?:https://github\.com/|ssh://git@github\.com/|git@github\.com:)"
                                r"ttn-repo/ttn-dev-main(?:\.git)?/?\Z")


def is_tool_source(repo):
    """True only in a checkout whose origin is exactly ttn-repo/ttn-dev-main: TTN's tools/ is the one source of the
    copied tool set, so that repo is pinned by its own commit and its lock carries no tool digests. Every other repo,
    dev-main included (it receives copies), pins them."""
    try:
        done = git_run(repo, "config", "--local", "--get", "remote.origin.url")
    except Unknown:
        return False
    return done.returncode == 0 and TOOL_SOURCE_REMOTE.match(decode(done.stdout).strip()) is not None


def glob_regex(pattern):
    """A path glob, the one matcher for vendored paths: `**` crosses folders, `*` and `?` stay inside one folder, a
    trailing `/` means the folder."""
    pattern = pattern.rstrip("/") + "/**" if pattern.endswith("/") else pattern
    out, position = [], 0
    while position < len(pattern):
        if pattern.startswith("**/", position):
            out.append("(?:.*/)?")
            position += 3
        elif pattern.startswith("**", position):
            out.append(".*")
            position += 2
        elif pattern[position] == "*":
            out.append("[^/]*")
            position += 1
        elif pattern[position] == "?":
            out.append("[^/]")
            position += 1
        elif pattern[position] == "[":
            end = position + 1  # fnmatch's rule: `!` negates, a leading `]` is a member, no closing `]` makes `[` literal
            if end < len(pattern) and pattern[end] == "!":
                end += 1
            if end < len(pattern) and pattern[end] == "]":
                end += 1
            while end < len(pattern) and pattern[end] != "]":
                end += 1
            if end >= len(pattern):
                out.append(re.escape("["))
                position += 1
            else:
                stuff = pattern[position + 1:end]
                position = end + 1
                negated = stuff.startswith("!")
                stuff = re.sub(r"([\\\[\]&~|^])", r"\\\1", stuff[1:] if negated else stuff)
                body = ("^/" if negated else "") + stuff
                try:
                    re.compile("[" + body + "]")
                    out.append("(?!/)[" + body + "]")  # one character, never a slash
                except re.error:  # a reversed range matches nothing
                    out.append("(?!)")
        else:
            out.append(re.escape(pattern[position]))
            position += 1
    return re.compile("".join(out) + r"\Z")


def safe_relative(path):
    """A repo-relative path with no empty, dot or dot-dot component, no backslash, drive or colon."""
    return (isinstance(path, str) and bool(path) and "\\" not in path and ":" not in path
            and all(part not in ("", ".", "..") for part in path.split("/")))


def vendored_block(value):
    """The well-formed `vendored` declaration of ops/project.json ({"upstream", "paths", "reason"}), else None."""
    if (isinstance(value, dict) and isinstance(value.get("upstream"), str) and isinstance(value.get("reason"), str)
            and isinstance(value.get("paths"), list) and value["paths"]
            and all(isinstance(g, str) and safe_relative(g.rstrip("/").replace("*", "x").replace("?", "x"))
                    for g in value["paths"])):
        return {"paths": list(value["paths"]), "reason": value["reason"], "upstream": value["upstream"]}
    return None


EXCEPTABLE = "CLAUDE.md"  # the one file a repo may keep by design: the owner's permanent rules
RULING_ID = re.compile(r"R-\d{8}-[A-Za-z0-9][A-Za-z0-9-]*\Z")
RULES_FILE = "docs/handoffs/RULES.md"


GITHUB_REMOTE = re.compile(r"(?i)(?:https://github\.com/|ssh://git@github\.com/|git@github\.com:)"
                           r"([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?\Z")


def origin_slug(repo):
    """The lower-case `owner/name` of the checkout's GitHub origin remote (https, ssh or scp form), or None."""
    try:
        done = git_run(repo, "config", "--local", "--get", "remote.origin.url")
    except Unknown:
        return None
    match = GITHUB_REMOTE.match(decode(done.stdout).strip()) if done.returncode == 0 else None
    return match[1].lower() if match else None


def committed_ruling(repo, ruling):
    """The text of the `## <id>` section of the repo's COMMITTED docs/handoffs/RULES.md (git HEAD, never the working
    tree), up to the next `## ` heading, or None when `ruling` is not a rule id with such a heading. The one ruling
    check; the release checker and the lock share it."""
    if not isinstance(ruling, str) or not RULING_ID.match(ruling):
        return None
    try:
        text = decode(git(repo, "show", f"HEAD:{RULES_FILE}"))
    except Unknown:
        return None
    heading = re.search(r"(?m)^## " + re.escape(ruling) + r"[ \t]*$", text)
    if heading is None:
        return None
    following = re.search(r"(?m)^## ", text[heading.end():])
    return text[heading.end():heading.end() + following.start()] if following else text[heading.end():]


def names_repo(text, slug):
    """True when text names the repo `owner/name`, in full or by its name alone, as a whole token (case ignored): a
    longer name such as `ttn-dev-main` never names `dev-main`, and `other/dev-main` never names `example/dev-main`."""
    owner, name = slug.split("/")
    return re.search(r"(?i)(?<![\w./-])(?:" + re.escape(owner) + "/)?" + re.escape(name) + r"(?![\w-])", text) is not None


def exception_entries(value, repo=None):
    """The honoured entries of ops/project.json `render_exceptions`, as {path: entry}. An entry is honoured only when
    it names CLAUDE.md (the one file a repo may keep by design), has a reason, names its repo (`repo`: owner/name) and
    that repo is the checkout's origin remote, and its `ruling` is a `## <id>` heading in the committed
    docs/handoffs/RULES.md whose section text names that repo (ttn orchestrator dec 7th's ruling, 2026-12-06: an entry
    carried into another repo declares nothing). Any other entry declares nothing (the file fails as the drift it is)."""
    found = {}
    slug = origin_slug(repo) if repo is not None else None
    for item in value if isinstance(value, list) else ():
        if not (slug and isinstance(item, dict) and item.get("path") == EXCEPTABLE and isinstance(item.get("reason"), str)
                and item["reason"].strip() and isinstance(item.get("repo"), str) and item["repo"].lower() == slug):
            continue
        section = committed_ruling(repo, item.get("ruling"))
        if section is not None and names_repo(section, slug):
            found[item["path"]] = item
    return found


def render_exceptions(value, repo=None):
    """{path: reason} of the honoured `render_exceptions` entries (exception_entries): the shape the lock records."""
    return {path: item["reason"] for path, item in exception_entries(value, repo).items()}


def excused(repo, entries, found, excepted):
    """The drift rows a committed render exception excuses, as paths: only a DRIFT row (GEN-DIFF or GEN-DIFF-WORKTREE)
    of an excepted managed file that is tracked (listed in `entries`, the index listing the caller passes; the
    checker's claude_md_exception also requires CLAUDE.md in its own index before it calls this) and present in the
    worktree; never ABSENT, STALE, an untracked or deleted file, or the lock. The one excusal test, shared by
    `lock --write` and the release checker (repo.py)."""
    return {path for path, kind, _ in found
            if kind == "DRIFT" and path in excepted and path in MANAGED and path in entries
            and (Path(repo) / path).is_file()}


def is_vendored_path(block, path):
    return bool(block) and safe_relative(path) and any(glob_regex(g).match(path) for g in block["paths"])


def lock_bytes(outputs, full, contract_sha, project_id, vendored=None, source_repo=False, excepted=None):
    """The lock. A vendored upstream path is not ours to pin: it gets no digest, and the vendored block (upstream and
    reason) is recorded instead."""
    block = vendored_block(vendored)
    lock = {
        "digests": {path: sha256(outputs[path]) for path in sorted(outputs) if not is_vendored_path(block, path)},
        "project_id": project_id,
        "renderer_revision": RENDERER_REVISION,
        "schema_version": SCHEMA_VERSION,
        "source_commit": full,
        "source_path": CONTRACT_PATH,
        "source_sha256": contract_sha,
    }
    if block:
        lock["vendored"] = block
    if excepted:  # kept by design: its digest above is the render's, not the tracked file's
        lock["render_exceptions"] = {path: excepted[path] for path in sorted(excepted)}
    if not source_repo:  # the tool source (the exact ttn-repo/ttn-dev-main remote) is pinned by its own commit
        lock["tools"] = tool_digests()
    return (json.dumps(lock, indent=2, sort_keys=True) + "\n").encode("utf-8")


# ---- drift, writing, CLI -----------------------------------------------------------------------------------------

def destination(root, path):
    """The destination of a repo-relative path, after an lstat of every component below the repo root: a symlink, a
    junction or other reparse point, or a non-directory parent is Unknown; so is a non-regular existing target."""
    root = Path(root)
    current = root
    parts = path.split("/")
    for number, part in enumerate(parts):
        current = current / part
        try:
            info = os.lstat(current)
        except FileNotFoundError:
            break
        except OSError as exc:
            raise Unknown("a destination path component could not be read") from exc
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & REPARSE:
            raise Unknown("a destination path includes a symlink or reparse point")
        last = number == len(parts) - 1
        if last and not stat.S_ISREG(info.st_mode):
            raise Unknown("a managed path is not a regular file")
        if not last and not stat.S_ISDIR(info.st_mode):
            raise Unknown("a destination parent is not a directory")
    dest = root.joinpath(*parts)
    if not inside(dest, root):
        raise Unknown("a destination resolves outside the repo")
    return dest


def drift(repo, entries, outputs, lock=None, earlier=None, stale_lock=False):
    """Rows (path, kind, code): DRIFT (a hand edit), STALE (unedited, but rendered at the lock's earlier pin: the
    legitimate result of a pin bump, which --write may overwrite) and ABSENT. Unknown for a managed path that is
    tracked or present as anything but a clean regular file. The tracked blob is compared byte for byte (S02 hashes
    it raw); only the worktree read is line-ending normalised. `earlier` (optional) returns (outputs, lock bytes) as
    the tracked lock's own pin renders them, or None: only a file byte-equal to that render is STALE, never a
    differing one. The tracked lock is compared with `lock`; it is STALE only when `stale_lock` and equal to the
    earlier lock, else a difference is DRIFT LOCK-DIFF."""
    rows = []
    baseline = []

    def before():
        if not baseline:
            baseline.append(earlier() if earlier is not None else None)
        return baseline[0]

    for path in (p for p in MANAGED if p in outputs):  # a vendored path has no generated output
        tracked = managed_blob(repo, entries, path)
        work = destination(repo, path)
        worktree = normalise(work.read_bytes()) if work.is_file() else None
        if tracked is None:
            if worktree is not None and worktree != outputs[path]:
                rows.append((path, "DRIFT", "GEN-DIFF-WORKTREE"))
            else:
                rows.append((path, "ABSENT", "GEN-ABSENT"))
            continue
        accepted = [outputs[path]]
        if tracked != outputs[path]:
            old = before()
            if old is None or tracked != old[0][path]:
                rows.append((path, "DRIFT", "GEN-DIFF"))
                continue
            accepted.append(old[0][path])
        stale = tracked != outputs[path]
        if worktree is None:  # tracked, but missing from the worktree
            rows.append((path, "ABSENT", "GEN-ABSENT"))
        elif worktree not in accepted:
            rows.append((path, "DRIFT", "GEN-DIFF-WORKTREE"))
        elif stale:
            rows.append((path, "STALE", "GEN-STALE"))
    if lock is not None:
        tracked = managed_blob(repo, entries, LOCK)
        destination(repo, LOCK)
        if tracked is not None and tracked != lock:
            old = before() if stale_lock else None
            if old is not None and tracked == old[1]:
                rows.append((LOCK, "STALE", "LOCK-STALE"))
            else:
                rows.append((LOCK, "DRIFT", "LOCK-DIFF"))
    return rows


def write_files(root, files, report=False):
    """Write every file through a temp file in its own directory, then os.replace each. Nothing is deleted: a
    failure names every leftover temp file. Every destination is re-checked for links just before it is written."""
    made = []  # every temp file this call created and has not yet replaced

    def left():
        return ", ".join(t.relative_to(root).as_posix() for t in made) or "none"

    staged = []
    for path, data in files.items():
        try:
            dest = destination(root, path)
            dest.parent.mkdir(parents=True, exist_ok=True)
            destination(root, path)
            temp = dest.with_name(f".{dest.name}.{os.getpid()}.tmp")
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
            descriptor = os.open(temp, flags, 0o666)
            made.append(temp)
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
        except (OSError, Unknown) as exc:
            raise Unknown(f"write failed {path} (leftover temporary files: {left()})") from exc
        staged.append((temp, dest, path))
    for temp, dest, path in staged:
        try:
            os.replace(temp, dest)
        except OSError as exc:
            raise Unknown(f"write failed {path} (leftover temporary files: {left()})") from exc
        made.remove(temp)
        if report:
            print(f"WROTE {path}")


def add_arguments(sub, rev_required):
    sub.add_argument("--repo", type=Path)
    sub.add_argument("--rev", required=rev_required, help="pinned Dev contract commit")
    sub.add_argument("--contract-repo", type=Path, default=DEFAULT_CONTRACT_REPO)
    sub.add_argument("--out", type=Path, help="output directory (new or empty); a new temp dir by default")
    sub.add_argument("--ttn-root", type=Path, help="TTN main repo root (T/), read-only; else env AI3_TTN_ROOT")
    sub.add_argument("--write", action="store_true", help="also write into the repo (otherwise never); refuses on drift")


def inside(child, parent):
    child, parent = os.path.normcase(os.path.realpath(child)), os.path.normcase(os.path.realpath(parent))
    return child == parent or child.startswith(parent + os.sep)


def nominally_inside(child, parent):
    """Inside by the path as written (no link followed), so a link cannot carry an --out in or out of the repo unseen."""
    child, parent = os.path.normcase(os.path.abspath(child)), os.path.normcase(os.path.abspath(parent))
    return child == parent or child.startswith(parent + os.sep)


def absolute_git_dir(repo):
    """The target's absolute git directory (`git rev-parse --absolute-git-dir`), or None when Git cannot say."""
    try:
        done = git_run(repo, "rev-parse", "--absolute-git-dir")
    except Unknown:
        return None
    text = decode(done.stdout).strip() if done.returncode == 0 else ""
    return Path(text) if text and Path(text).is_absolute() else None


def linked_below(path, base):
    """True when `path` or any folder of it below `base` that exists is a link, junction or other reparse point."""
    path, base = Path(os.path.abspath(path)), Path(os.path.abspath(base))
    for part in (*reversed(path.parents), path):
        if os.path.normcase(str(part)) in (os.path.normcase(str(base)), ) or not nominally_inside(part, base):
            continue
        try:
            info = os.lstat(part)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            return True
    return False


def run(args, repo, command, ttn_root, registry_ref=None):
    try:
        return _run(args, Path(repo), command, ttn_root, registry_ref)
    except Unknown as exc:
        print("UNKNOWN: " + str(exc), file=sys.stderr)
        return 2


def _run(args, repo, command, ttn_root, registry_ref=None):
    out = Path(os.path.abspath(args.out)) if args.out else None
    if out is not None:
        if inside(out, repo) or nominally_inside(out, repo):
            git_dir = absolute_git_dir(repo)
            if git_dir is None or not inside(out, git_dir) or not nominally_inside(out, git_dir) or linked_below(out, git_dir):
                raise Unknown("--out must be outside the target repo (or inside its git directory, never through a link)")
        if out.exists() and (not out.is_dir() or any(out.iterdir())):
            raise Unknown("--out must be a new or empty directory")
    outputs, notes, full, contract_sha, project_id, entries, earlier = render_all(
        repo, args.rev, args.contract_repo, ttn_root, registry_ref)
    files = dict(outputs)
    declared = read_project(repo, entries)
    excepted = render_exceptions(declared.get("render_exceptions"), repo)
    fresh_lock = lock_bytes(outputs, full, contract_sha, project_id, declared.get("vendored"),
                            is_tool_source(repo), excepted)
    if command == "lock":
        files[LOCK] = fresh_lock
    # Measured before anything is written: a hand edit must never be overwritten or hidden by --write. Both commands
    # compare the tracked lock with the fresh one; only `lock` (which writes the lock) may treat an earlier-pin lock
    # as stale, so `render --write` never moves the four files away from the lock.
    found = drift(repo, entries, outputs, fresh_lock, earlier, stale_lock=command == "lock")
    # `lock --write` writes the lock itself, so a lock that differs (LOCK-DIFF) is printed but never blocks it.
    # A declared render exception excuses only `lock --write`, and only for its own file: that file is never written
    # (never overwritten), and `render --write` keeps refusing it.
    # Only a DRIFT row is excused: an excepted file that is missing (or any other kind) is never swallowed, and
    # `lock --write` refuses it rather than record a digest over a file that is gone, and `render --write` refuses it
    # rather than recreate it (review 16, F0a).
    kinds = {path: kind for path, kind, _ in found}
    kept = excused(repo, entries, found, excepted) if command == "lock" else set()
    missing = [path for path in excepted if kinds.get(path) not in (None, "DRIFT")]  # `lock` and `render` alike
    can_write = args.write and not notes and not missing and not any(
        kind == "DRIFT" and not (command == "lock" and path == LOCK) and path not in kept
        for path, kind, _ in found)
    for path in missing if args.write else ():
        print(f"REFUSED {path} excepted file is not clean ({kinds[path]}); {command} --write will not recreate or record it")
    if can_write:
        files = {path: data for path, data in files.items() if path not in kept}
        for path in files:
            destination(repo, path)
    if out is None and not can_write:
        out = Path(tempfile.mkdtemp(prefix="repo-render-"))
    if out is not None:
        write_files(out, files)
        print(f"OUT {out}")
    print(f"SOURCE {full} {RENDERER_REVISION}")
    for path in sorted(files):
        print(f"FILE {path} {sha256(files[path])}")
    # TTN-approved for now: the contract-rules half is the fixed BASELINE pointer, with no selector.
    print("NOTE applicable_contract_rules: pointer, no selector")
    for field, code in notes:
        print(f"UNBOUND {field} {code}")
    if can_write:
        write_files(repo, files, report=True)  # the four outputs, and the lock beside them for `lock`
        found = [row for row in found if row[1] not in ("ABSENT", "STALE")
                 and not (command == "lock" and row[0] == LOCK) and row[0] not in kept]  # written just now
    for path, kind, code in found:
        print(f"{kind} {path} {code}")
    if notes:
        return 2
    return 1 if found else 0
