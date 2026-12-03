"""repo_render.py -- `repo.py render` and `repo.py lock` (AI 3.0, row ai3/C1b part 1). Python 3 stdlib only.

render: builds the managed instruction files for one repo from the Dev contract at a pinned commit plus the repo's own
        ops/project.json (both read from Git objects, never from a working tree), and writes them only into --out
        (a new temp dir by default). Into the repo only with --write. A generated file in the repo that differs from a
        fresh render is reported by reason code only (GEN-DIFF, GEN-DIFF-WORKTREE); no content is echoed.
lock:   render, then write ops/standard.lock.json (source commit, renderer and schema revision, per-file sha256).

Registry: the board commands come from ops/registry/projects.json as a committed blob at refs/remotes/origin/main of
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
DEFAULT_CONTRACT_REPO = Path(r"C:\Users\hudna\Dev\github\repos\dev-main")
PROJECT = "ops/project.json"
LOCK = "ops/standard.lock.json"
BASELINE = "ops/standard/BASELINE.md"
MANAGED = ("AGENTS.md", "CLAUDE.md", "GEMINI.md", BASELINE)
UNBOUND = "unbound"
ID = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*\Z")
SHA = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})\Z")
SAFE_PATH = re.compile(r"[A-Za-z0-9._/-]+\Z")
SAFE_COMMAND = re.compile(r"[A-Za-z0-9._/ =:\\-]+\Z")
UNSAFE_COMPONENT = re.compile(r'[<>:"\\|?*\x00-\x1f]')
APPROVED_LINE = "refs/remotes/origin/main"
REGISTRY = "ops/registry/projects.json"  # T/ops/registry/projects.json: owns the released board generator and validator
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
        raise Unknown("ops/project.json is not tracked in the target repo")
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
    if git(contract_repo, "cat-file", "-t", rev).decode().strip() != "commit":
        raise Unknown("the pin is not a commit in the contract repo")
    # The approved line (TTN ruling): the contract repo's refs/remotes/origin/main. The pin must be on it.
    if git_run(contract_repo, "rev-parse", "--verify", "--quiet", APPROVED_LINE + "^{commit}").returncode:
        raise Unknown("the contract repo has no refs/remotes/origin/main (the approved line)")
    if git_run(contract_repo, "merge-base", "--is-ancestor", rev, APPROVED_LINE).returncode:
        raise Unknown("the pin is not an ancestor of origin/main in the contract repo (not on the approved line)")
    if git_run(contract_repo, "cat-file", "-e", f"{rev}:{CONTRACT_PATH}").returncode:
        raise Unknown("the contract file is missing at the pin")
    raw = git(contract_repo, "cat-file", "blob", f"{rev}:{CONTRACT_PATH}")
    return rev, normalise(raw)


def read_registry_refs(ttn_root, ref=None):
    """(generator command, validator command) from ops/registry/projects.json, each None when the registry does not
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


def command_value(value):
    if isinstance(value, str) and value.strip() and SAFE_COMMAND.fullmatch(one_line(value)):
        return one_line(value)
    return None


TTN_REPO = "ttn-repo/ttn-dev-main"


def ttn_board(project_id, board_json, html, entries, refs):
    """(board source text, TTN-path text or None). A board the registry places in TTN, not tracked in the repo, is
    rendered as a path the reader can follow: `boards/x.html` in ttn-repo/ttn-dev-main (`T/boards/x.html`)."""
    rows = refs[2] if len(refs) > 2 else {}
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
    name = text_value(project, "display_name", notes)
    purpose = text_value(project, "purpose", notes)
    profile = text_value(project, "delivery_profile", notes)
    board_json = path_value(resolver(project, "board"))
    if board_json is None:
        notes.append(("board_json_path", "PROJECT-FIELD-ABSENT"))
    html = path_value(resolver(project, "board_html")) or path_value(resolver(project, "legacy_board"))
    essentials = text_value(project, "essentials", notes)
    board_json, board_html_ttn = ttn_board(project_id, board_json, html, entries, refs)
    # The commands come from the registered common release, never from the target's own project.json.
    generate, check = command_value(refs[0]), command_value(refs[1])
    for label, raw, value in (("board_generate_command", refs[0], generate), ("board_check_command", refs[1], check)):
        if value is None:
            notes.append((label, "REGISTRY-REF-ABSENT" if raw is None else "REGISTRY-REF-UNSAFE"))
    if html is None:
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
        f"- Board source {board_source} \u00b7 {board_html}.",
        f"- From the repo root, generate with `{generate or UNBOUND}` and check with `{check or UNBOUND}`.",
        "- Work from the active PR line. Refresh the head and check projected PR size before pushing.",
        "- Agents never write either Claude setup\u2019s settings files. Hook and mod activation belongs to the owner console.",
        "- Keep secret values in their designated files. Use only approved location references in docs and records.",
        "- Client shipments, destructive changes and external sends follow the existing owner authorization rules.",
        "",
        "## First-action rules for this project",
        "",
        f"- Project essentials: {essentials}",
        f"- Shared contract rules are pinned at Dev contract commit `{short_commit}`. Read [the baseline index]({BASELINE}) "
        "before acting; the full commit and file digests are in `ops/standard.lock.json`.",
    ]
    if "ops/local-instructions.md" in entries:
        lines.append("- Repo-specific exceptions: [local instructions](ops/local-instructions.md).")
    return ("\n".join(lines) + "\n").encode("utf-8")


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
        BASELINE: render_baseline(project, full, contract),
    }
    return outputs, notes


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
    return outputs, lock_bytes(outputs, old_full, sha256(old_contract), project["project_id"])


def lock_bytes(outputs, full, contract_sha, project_id):
    lock = {
        "digests": {path: sha256(outputs[path]) for path in sorted(outputs)},
        "project_id": project_id,
        "renderer_revision": RENDERER_REVISION,
        "schema_version": SCHEMA_VERSION,
        "source_commit": full,
        "source_path": CONTRACT_PATH,
        "source_sha256": contract_sha,
    }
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

    for path in MANAGED:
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


def run(args, repo, command, ttn_root, registry_ref=None):
    try:
        return _run(args, Path(repo), command, ttn_root, registry_ref)
    except Unknown as exc:
        print("UNKNOWN: " + str(exc), file=sys.stderr)
        return 2


def _run(args, repo, command, ttn_root, registry_ref=None):
    out = Path(os.path.abspath(args.out)) if args.out else None
    if out is not None:
        if inside(out, repo):
            raise Unknown("--out must be outside the target repo")
        if out.exists() and (not out.is_dir() or any(out.iterdir())):
            raise Unknown("--out must be a new or empty directory")
    outputs, notes, full, contract_sha, project_id, entries, earlier = render_all(
        repo, args.rev, args.contract_repo, ttn_root, registry_ref)
    files = dict(outputs)
    fresh_lock = lock_bytes(outputs, full, contract_sha, project_id)
    if command == "lock":
        files[LOCK] = fresh_lock
    # Measured before anything is written: a hand edit must never be overwritten or hidden by --write. Both commands
    # compare the tracked lock with the fresh one; only `lock` (which writes the lock) may treat an earlier-pin lock
    # as stale, so `render --write` never moves the four files away from the lock.
    found = drift(repo, entries, outputs, fresh_lock, earlier, stale_lock=command == "lock")
    # `lock --write` writes the lock itself, so a lock that differs (LOCK-DIFF) is printed but never blocks it.
    can_write = args.write and not notes and not any(
        kind == "DRIFT" and not (command == "lock" and path == LOCK) for path, kind, _ in found)
    if can_write:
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
                 and not (command == "lock" and row[0] == LOCK)]  # written just now
    for path, kind, code in found:
        print(f"{kind} {path} {code}")
    if notes:
        return 2
    return 1 if found else 0
