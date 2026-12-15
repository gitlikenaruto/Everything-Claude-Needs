"""Read-only repo checks and discoverable project actions for AI 3.0.

OVERLAY moves to ops/standard once C21 lands.
"""

import argparse
from bisect import bisect_left
from collections import defaultdict
from contextlib import contextmanager, suppress
from datetime import datetime, timezone
from functools import cached_property, lru_cache
import importlib.util
from io import BytesIO
import hashlib
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import posixpath
import re
import shlex
import shutil
import stat
import string
import subprocess
import sys
import tempfile
import time
from types import ModuleType, SimpleNamespace
import unicodedata
from urllib.parse import unquote, urlsplit


OFFLINE_RULES = ("S01", "S02", "S03", "S04", "S05", "S06", "S08", "S13")
RULE_IDS = tuple(f"S{number:02d}" for number in range(1, 16))
REPORT_ONLY_RULES = ("S14", "S15")  # warnings only: never an exit 1 on existing main content
# This file's folder as it was invoked: absolute, never resolved (and no `..` collapsed), so the checked loader's walk
# over the path (plain_path) sees a tools/ folder, or any folder above it, that is a junction or symlink. A resolved
# path would have swapped the link for its target before the check could see it.
HERE = Path(__file__).absolute().parent
# Live rules S07, S09-S12 (ai3/C1b part 2) live in a sibling module. It is code: it is never imported with this file (an
# offline check, a --help and a wrong argument never run it); a live rule loads it on demand, from a plain file inside
# this folder only (no link or reparse point on the path), and executes exactly the bytes it just read.
LIVE_RULE_IDS = frozenset({"S07", "S09", "S10", "S11", "S12"})
LIVE_UNAVAILABLE = "live rules module is not available as a regular unlinked file in the checker folder"
_live_loaded = []


def load_live():
    """The repo_live module, or None when its file is absent, linked, shared or does not run."""
    if _live_loaded:
        return _live_loaded[0]
    module = None
    path = HERE / "repo_live.py"
    try:
        source = read_bytes(path)
        candidate = ModuleType("repo_live")
        candidate.__file__ = str(path)
        sys.modules["repo_live"] = candidate
        try:
            exec(compile(source, str(path), "exec"), candidate.__dict__)
            module = candidate
        except BaseException:
            sys.modules.pop("repo_live", None)
            raise
    except Exception:  # a refused path (Unavailable) or a module that does not run: the live rules are then unknown
        module = None
    _live_loaded.append(module)
    return module


TTN_MAIN = Path(os.environ.get("USERPROFILE") or os.path.expanduser("~")) / "TTN"  # resolved at run time
TTN_REMOTE = "ttn-repo/ttn-dev-main"
PROJECT = "ops/project.json"
ACTIONS = "ops/actions.json"
CATALOG = "ops/catalog.json"
LOCK = "ops/standard.lock.json"
# TTN-side locations (the T/ root) are built from parts, one named constant each, so no copy of this tool holds a bare
# path that points into a repository that does not have it. Messages name them as T/<path>.
APPROVED_LINE = "refs/remotes/origin/main"  # the approved line of ttn-dev-main (the checker's own record)
REGISTRY = "/".join(("ops", "registry", "projects.json"))  # T/ops/registry/projects.json
STANDARD_DOC = "/".join(("docs", "ai3", "standard", "AI3-STANDARD.md"))  # T/docs/ai3/standard/AI3-STANDARD.md
PUT_LIVE_RECEIPTS = "/".join(("ledger", "put-live")) + "/"  # T/ledger/put-live/
MIGRATION = "docs/rules/claude-migration.md"
RECORDS = "/".join(("ledger", "codex-tasks")) + "/"  # T/ledger/codex-tasks/
RECORD_DATE = re.compile(r"(?:19|20)[0-9]{2}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])")  # a date-named level under RECORDS (ai3/C22)


def is_record_date(name):
    """True for a real calendar date folder name: the pattern, then strptime (it refuses 2026-02-31 and 2026-04-31)."""
    if not RECORD_DATE.fullmatch(name):
        return False
    try:
        datetime.strptime(name, "%Y-%m-%d")
    except ValueError:
        return False
    return True
RECORDS_GUIDE = "docs/records.md"
ACCEPTANCE = "docs/acceptance/index.md"
CASES = "docs/acceptance/cases/"
OVERLAY = (
    "README.md", "AGENTS.md", "CLAUDE.md", "GEMINI.md", "CODEX.md", ".gitignore",
    PROJECT, ACTIONS, CATALOG, "ops/local-instructions.md", LOCK,
    "ops/standard/BASELINE.md", "tools/repo.py", "tools/repo.ps1",
    "docs/index.md", "docs/owner.md", "docs/architecture.md",
    "docs/actions.md", RECORDS_GUIDE, "docs/rules/index.md",
    "docs/reference/catalog.md", "docs/security/locations.md", ACCEPTANCE,
    "automation/skills/README.md", "automation/agents/README.md",
    "automation/mods/README.md",
)
PRIVATE_PROBES = ("/".join(("codex-tasks-private", "x")), "/".join(("ledger", "codex-tasks-private", "x")))
CANONICAL_PROBE = RECORDS + "__repo_check_probe__/brief.md"
LEDGER_PROBE = "ledger/__repo_check_probe__/x"
MAP = "MAP.md"
SAFE_PATHS = frozenset(OVERLAY) | {MAP,
    REGISTRY, MIGRATION, "workspaces.json", "runtime/active.json", "Git index",
    *PRIVATE_PROBES, CANONICAL_PROBE, LEDGER_PROBE,
}
ID = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*\Z")
SHA = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})\Z")
DIGEST = re.compile(r"[a-f0-9]{64}\Z")
DEVICE = re.compile(r"(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[0-9¹²³]|LPT[0-9¹²³])\Z", re.I)
UNSAFE_PART = re.compile(r'[<>:"\\|?*\x00-\x1f]')
REPARSE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)

EXPECTED = {
    "S01": "Tracked Windows-safe overlay, indexes, links and anchors",
    "S02": "Exact instruction pointers, scoped rules and pinned outputs",
    "S03": "Resolved docs, actions, catalog, sister rows and operator route",
    "S04": "Canonical indexed records and private paths ignored",
    "S05": "Indexed field-specific owner acceptance cases",
    "S06": "Registered checkouts and canonically placed Git worktrees",
    "S08": "Tracked Codex paths and content free of protected-data patterns",
    "S13": "One MAP.md at the root that regenerates with no diff",
    "S14": "Stale format references: no root instruction or index names a path, tool or file extension the tracked tree lacks",
    "S15": "Durable main: no scratch, run output, temp, old or unused files tracked outside records areas",
}
REPAIR = {
    "S01": "Apply the approved project overlay and repair the docs links.",
    "S02": "Use the approved instruction release and have TTN verify its migration map.",
    "S03": "Repair the source manifests and regenerate the documented routes.",
    "S04": "Reconcile the index, ignore policy and fixed TTN record route.",
    "S05": "File the field-specific case and link its check in the acceptance index.",
    "S06": "Have TTN reconcile the registry, host paths and Git inventory in place.",
    "S08": "Have TTN inspect the private candidate and move protected data off the tracked route.",
    "S13": "Run `python tools/map-gen.py --repo . --write` and commit MAP.md.",
    "S14": "Fix the named reference in that file (or restore what it points at) in a reviewed change; hits are warnings, never failures.",
    "S15": "Move anything durable to its home and drop the rest from main in a reviewed change; nothing is deleted without the owner's yes.",
}


class Unavailable(Exception):
    """An observation could not be made with the required evidence."""


class InvalidDeclaration(Unavailable):
    """The indexed object is readable but violates its declaration format."""


def safe_ref(path):
    if path in SAFE_PATHS:
        return path
    key = hashlib.sha256(str(path).encode("utf-8", errors="surrogatepass")).hexdigest()[:16]
    return f"path-sha256:{key}"


def valid_component(part):
    return (part not in ("", ".", "..") and not part.endswith((" ", "."))
            and not UNSAFE_PART.search(part) and not DEVICE.fullmatch(part.split(".")[0].rstrip()))


def is_relative_path(path):
    return isinstance(path, str) and all(valid_component(part) for part in path.split("/"))


def under_prefix(path, prefix):
    """True when path sits under prefix, compared case-insensitively (S04 and S05 share this test)."""
    return len(path) >= len(prefix) and path[:len(prefix)].casefold() == prefix.casefold()


def plain_info(path):
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & REPARSE:
        raise Unavailable("path includes a symlink or reparse point")
    return info


def plain_path(path):
    for part in (*reversed(path.parents), path):
        plain_info(part)
    return path


def read_bytes(path):
    try:
        info = plain_path(path).lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise Unavailable("path is not an unshared regular file")
        with path.open("rb") as stream:
            opened = os.fstat(stream.fileno())
            if not os.path.samestat(info, opened) or opened.st_nlink != 1:
                raise Unavailable("file identity changed while opening")
            return stream.read()
    except OSError as exc:
        raise Unavailable("file is missing or unreadable") from exc


# The checker is distributed with these siblings (trusted_git, repo_render, map-gen). Each is loaded independently of the
# audited cwd and, like repo_live, only from a plain regular unlinked single-link file in this folder, executing exactly
# the bytes just read; a sibling that fails any of that leaves its name None (the rules that need it report UNKNOWN).
def _load_sibling(module_name, file_name, preset=None):
    path = HERE / file_name
    bytecode = sys.dont_write_bytecode
    try:
        sys.dont_write_bytecode = True
        source = read_bytes(path)
        module = ModuleType(module_name)
        module.__file__ = str(path)
        module.__dict__.update(preset or {})
        exec(compile(source, str(path), "exec"), module.__dict__)
        return module
    except (Unavailable, OSError, ImportError, SyntaxError):
        return None
    finally:
        sys.dont_write_bytecode = bytecode


trusted_git = _load_sibling("repo_trusted_git", "trusted_git.py")
# `render` and `lock` live in the sibling module (ai3/C1b part 1); without it `check` (S01-S08) still runs and they report UNKNOWN (exit 2).
# repo_render takes the trusted_git loaded (or refused: None) above; it never loads that file a second, unchecked time.
repo_render = _load_sibling("repo_render", "repo_render.py", {"PRELOADED_TRUSTED_GIT": trusted_git})
# S13 renders MAP.md with the sibling generator (T/tools/map-gen.py); without it the rule is UNKNOWN.
map_gen = _load_sibling("map_gen", "map-gen.py", {"PRELOADED_TRUSTED_GIT": trusted_git})  # the same module, never a second load


def decode(raw):
    try:
        return raw.decode("utf-8-sig")
    except UnicodeError as exc:
        raise Unavailable("text is not valid UTF-8") from exc


def json_object(raw):
    if trusted_git is None:
        raise Unavailable("trusted Git environment helper is unavailable")
    try:
        value = trusted_git.strict_json(decode(raw))
    except (ValueError, RecursionError) as exc:
        raise Unavailable("JSON is malformed or ambiguous") from exc
    if not isinstance(value, dict):
        raise Unavailable("JSON root is not an object")
    return value


# Variables a child may read beyond the trusted helper's ENV_ALLOW (which already keeps USERPROFILE, HOMEDRIVE, HOMEPATH,
# APPDATA and LOCALAPPDATA): the account name, which tools such as agent-bus's bus.py --selftest need. Never a secret;
# every other variable (tokens, keys, CLAUDE_*, MCP_*, GH_*, AWS_*) stays scrubbed. Names only, case-insensitive.
RUN_ENV_KEPT = frozenset({"USERNAME", "USERDOMAIN", "LOGNAME", "USER"})


def child_env():
    if trusted_git is None:
        raise Unavailable("trusted Git environment helper is unavailable")
    env = trusted_git.hardened_env()
    env.update({k: v for k, v in os.environ.items() if k.upper() in RUN_ENV_KEPT})
    for key in tuple(env):
        if key.upper() in {"HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE"}:
            env.pop(key)
    if os.name == "nt":
        dirs = [r"C:\Program Files\Git\cmd", r"C:\Program Files (x86)\Git\cmd",
                r"C:\Windows\System32", r"C:\Windows\System32\WindowsPowerShell\v1.0",
                r"C:\Program Files\nodejs", r"C:\Program Files\PowerShell\7",  # action launchers: node, npm, pwsh
                r"C:\Program Files\Git\bin"]  # action launcher: bash (Git for Windows), e.g. ttn-design-system verify
    else:
        dirs = ["/usr/bin", "/bin"]
    if os.name == "nt":
        env["COMSPEC"] = r"C:\Windows\System32\cmd.exe"
    env["PATH"] = os.pathsep.join(dirs)
    return env


def git(root, *args, fixture=False, input_data=None):
    """Run a local Git query, or an explicitly selected disposable fixture operation."""
    root = Path(root)
    if not root.is_absolute() or root == Path(root.anchor):
        raise Unavailable("Git requires a directory below the drive root")
    if PureWindowsPath(str(root)).drive.startswith("\\\\"):
        raise Unavailable("network-share Git roots are unavailable offline")
    env = child_env()
    if fixture:
        env["GIT_TEMPLATE_DIR"] = ""
    try:  # the shared runner ignores each machine's global exclusions, so the S04 probes measure checkout policy
        return trusted_git.run(root, *args, env=env, input_data=input_data)
    except trusted_git.NoTrustedGit as exc:
        raise Unavailable("trusted Git executable is unavailable") from exc
    except (OSError, subprocess.SubprocessError) as exc:
        raise Unavailable("local Git command could not complete") from exc


def git_output(root, *args, input_data=None):
    result = git(root, *args, input_data=input_data)
    if result.returncode:
        raise Unavailable("Git data is unavailable")
    return result.stdout


def discover_root(directory):
    raw = git_output(directory, "rev-parse", "--show-toplevel")
    root = Path(decode(raw).rstrip("\r\n"))
    if not root.is_absolute() or root == Path(root.anchor):
        raise Unavailable("Git did not identify a repository below the drive root")
    try:
        return plain_path(root)
    except OSError as exc:
        raise Unavailable("Git toplevel is unreadable") from exc


def index_files(root):
    index = {}
    for row in decode(git_output(root, "ls-files", "--stage", "-z")).split("\0"):
        if not row:
            continue
        meta, separator, path = row.partition("\t")
        fields = meta.split()
        if not separator or not path or len(fields) != 3 or not SHA.fullmatch(fields[1]):
            raise Unavailable("Git returned an incomplete index inventory")
        index.setdefault(path, []).append(tuple(fields))
    return index


def prove_ttn_root(root, pins=None):
    """The HEAD commit of `root` once it proves it is TTN's own repository (shared by Context.authority_revision and the
    CLAUDE.md exception ruling read of repo_render): `root` is the top of its own repository, its origin remote is
    TTN_REMOTE, and, when `pins` (the independently bound root commits) is given, its root commits equal them. Raises
    Unavailable with the reason."""
    if discover_root(root) != root:
        raise Unavailable("TTN binding is not its own repository root")
    origin = decode(git_output(root, "config", "--local", "--get", "remote.origin.url")).rstrip("\r\n")
    if origin_identity(origin, allow_slug=False) != origin_identity(TTN_REMOTE):
        raise Unavailable("TTN origin disagrees with the independent binding")
    revision = decode(git_output(root, "rev-parse", "--verify", "HEAD^{commit}")).strip()
    if not SHA.fullmatch(revision):
        raise Unavailable("TTN authority revision is unavailable")
    if pins is not None and set(decode(git_output(root, "rev-list", "--max-parents=0", revision)).splitlines()) != pins:
        raise Unavailable("TTN root commit disagrees with the independent binding")
    return revision


def ttn_root_reason(root):
    """None when `root` proves it is TTN's repository (prove_ttn_root), else the reason."""
    try:
        prove_ttn_root(Path(root))
    except (Unavailable, OSError) as exc:
        return str(exc)
    return None


if repo_render is not None:
    repo_render.ttn_proof = ttn_root_reason


class Context:
    def __init__(self, directory, mode, ttn_root, host_root, *, scanner_path=None, contract_repo=None, scratch_dir=None):
        self.root = directory
        self.scratch_dir = scratch_dir  # --scratch-dir: where the offline check makes its scratch folders (None: the OS temp folder)
        self.mode = mode
        self.index = {}
        self.git_error = None
        self.project = {}
        self.project_id = "unknown"
        self.project_error = None
        self.ttn_root = TTN_MAIN if ttn_root is None else ttn_root
        self._host_root = host_root
        self._contract_repo = contract_repo
        # registry_ref is only a flag: "HEAD" when --ttn-root or AI3_TTN_ROOT names the authority checkout, else None. It selects
        # which commit authority_line proves (that checkout's HEAD commit, or the one refs/remotes/origin/main names); the registry
        # and the rulings (repo_render.committed_ruling `ref`) are then read at that commit id, never at "HEAD" or a ref name.
        self.registry_ref = None
        self.observed_paths = set()
        self.blobs = {}
        self.public_id = "unknown"
        self.scanner_path = scanner_path
        self.observed_at = datetime.now(timezone.utc).isoformat()
        try:
            self.root = discover_root(directory)
            self.index = index_files(self.root)
        except Unavailable as exc:
            self.git_error = str(exc)
            return
        try:
            self.project = self.json(PROJECT)
            project_id = self.project.get("project_id")
            if not isinstance(project_id, str) or not ID.fullmatch(project_id):
                raise InvalidDeclaration("project declaration has no valid immutable ID")
            self.project_id = project_id
        except Unavailable as exc:
            self.project_error = "invalid" if isinstance(exc, InvalidDeclaration) else "unavailable"

    def git_run(self, directory, *args):
        """(exit code, stripped stdout text) of one trusted-Git query in another folder (live S11 reads each chat's own worktree)."""
        result = git(directory, *args)
        return result.returncode, decode(result.stdout).strip()

    @cached_property
    def host_root(self):
        root = self._host_root
        if root is None:
            try:
                profile = Path.home()
            except (RuntimeError, OSError) as exc:
                raise Unavailable("host profile cannot be resolved") from exc
            if os.name == "nt" and profile != TTN_MAIN.parent:
                raise Unavailable("host profile differs from the fixed TTN account binding")
            root = profile / "TTN-host"
        if not root.is_absolute() or PureWindowsPath(str(root)).drive.startswith("\\\\"):
            raise Unavailable("host authority must be on a local absolute path")
        return root

    def bytes(self, path):
        if not is_relative_path(path) or path not in self.index:
            raise Unavailable("required path is absent from the tracked checkout")
        self.observed_paths.add(path)
        return self.indexed_blob(path)

    def indexed_oid(self, path, *, include_symlink=False):
        entries = self.index[path]
        modes = {"100644", "100755", "120000"} if include_symlink else {"100644", "100755"}
        if len(entries) != 1 or entries[0][2] != "0" or entries[0][0] not in modes:
            raise Unavailable("tracked path has no single regular stage-zero entry")
        return entries[0][1]

    def indexed_blob(self, path):
        oid = self.indexed_oid(path)
        if oid not in self.blobs:
            self.blobs[oid] = git_output(self.root, "cat-file", "blob", oid)
        return self.blobs[oid]

    def text(self, path):
        return decode(self.bytes(path))

    def json(self, path):
        raw = self.bytes(path)
        try:
            return json_object(raw)
        except Unavailable as exc:
            raise InvalidDeclaration("indexed JSON is malformed or ambiguous") from exc

    @cached_property
    def contract_repo(self):
        """The independent source of the approved release (Dev's contract repo): --contract-repo, AI3_CONTRACT_REPO,
        else the host binding's `contract_repo`; None when none is bound (the release stays UNKNOWN)."""
        value = self._contract_repo
        if value is None:
            try:
                value = self.workspaces().get("contract_repo")
            except Unavailable:
                return None
        if value is None or value == "":
            return None
        try:
            return local_binding(str(value), self.ttn_root)
        except Unavailable:
            return None

    @cached_property
    def authority_revision(self):
        root = self.ttn_root
        if not root.is_absolute() or PureWindowsPath(str(root)).drive.startswith("\\\\"):
            raise Unavailable("TTN authority is not a bound local root")
        projects = self.workspaces().get("projects")
        workspace = projects.get("ttn-dev-main") if isinstance(projects, dict) else None
        rows = workspace.get("checkouts") if isinstance(workspace, dict) else None
        if not isinstance(rows, list):
            raise Unavailable("independent TTN checkout binding unavailable")
        pins = {row["root_commit"] for row in rows
                if isinstance(row, dict) and isinstance(row.get("root_commit"), str)
                and path_key(row.get("main_clone", "")) == path_key(root)
                and origin_identity(row.get("remote")) == origin_identity(TTN_REMOTE)}
        if len(pins) != 1 or not all(isinstance(pin, str) and SHA.fullmatch(pin) for pin in pins):
            raise Unavailable("independent TTN root-commit binding unavailable")
        revision = prove_ttn_root(root, pins)
        self._root_pins = pins
        return revision

    def prove_line(self, line):
        """The approved line is read only when its own root commit is the pinned one (HEAD is proven in authority_revision;
        refs/remotes/origin/main of a checkout could point at foreign history). Returns the proven commit id: the
        caller reads from that id, never from the ref again (the ref can move after the proof)."""
        pins = self._root_pins if self.authority_revision else None
        commit = decode(git_output(self.ttn_root, "rev-parse", "--verify", line + "^{commit}")).strip()
        if not SHA.fullmatch(commit):
            raise Unavailable("TTN approved line is unavailable")
        roots = set(decode(git_output(self.ttn_root, "rev-list", "--max-parents=0", commit)).splitlines())
        if roots != pins:
            raise Unavailable("TTN approved line has a root commit that disagrees with the independent binding")
        return commit

    def authority_line(self):
        """The one commit every registry, TTN-tree and release-render read of this check uses: the authority revision
        when --ttn-root or AI3_TTN_ROOT binds the check to that checkout's HEAD, else the commit refs/remotes/origin/main
        named when its root was proven. Resolved and proven once, then kept: no later read names the mutable ref."""
        if not hasattr(self, "_authority_line"):
            revision = self.authority_revision  # the binding is proven first
            if self.registry_ref is not None:
                self._authority_line = revision
            else:
                if git(self.ttn_root, "rev-parse", "--verify", "--quiet", APPROVED_LINE + "^{commit}").returncode:
                    raise Unavailable("TTN checkout has no refs/remotes/origin/main to read the registry from")
                self._authority_line = self.prove_line(APPROVED_LINE)
        return self._authority_line

    def authority_bytes(self, path):
        return git_output(self.ttn_root, "show", f"{self.authority_revision}:{path}")

    def registry(self):
        if not hasattr(self, "_registry"):
            # The binding is proven first (authority_revision raises Unavailable when it is not). The registry is a
            # committed blob, never the working file (ai3/C22 G2), read the way repo_render.read_registry_refs reads it: a
            # check bound by --ttn-root or AI3_TTN_ROOT reads that checkout's HEAD; a plain check reads
            # refs/remotes/origin/main of the bound checkout (the live TTN checkout's HEAD is never fast-forwarded).
            # Both branches read the blob the same way: its tree entry at the proven commit, and only as a regular file
            # (a symlink blob whose text happens to parse as JSON is refused for a bound check as for a plain one).
            line = self.authority_line()  # the proven commit id (the authority revision for a bound check), not a ref
            listed = decode(git_output(self.ttn_root, "ls-tree", "-z", line, "--", REGISTRY)).split("\0")[0]
            meta, _, path = listed.partition("\t")
            fields = meta.split()
            if len(fields) != 3 or path != REGISTRY:
                raise Unavailable("the registry is not committed at the authority line of the TTN checkout")
            if fields[1] != "blob" or fields[0] not in ("100644", "100755"):
                raise Unavailable("the registry is not a regular file at the authority line of the TTN checkout")
            self._registry = json_object(git_output(self.ttn_root, "cat-file", "blob", fields[2]))
        return self._registry

    def origin_slug(self):
        """OWNER/NAME of origin, read by the trusted Git; only a plain github.com remote (no port, no user but git)."""
        raw = decode(git_output(self.root, "config", "--local", "--get", "remote.origin.url")).rstrip("\r\n")
        identity = origin_identity(raw, allow_slug=False)
        if identity is None or identity[0] != "github.com":
            raise Unavailable("origin is not a plain github.com remote")
        return identity[1]

    def ttn_tree(self):
        """{path: blob id} of the regular files committed at the TTN authority line, the same source as the registry."""
        if not hasattr(self, "_ttn_tree"):
            line = self.authority_line()  # the binding and the line are proven first; the same commit the registry is read from
            tree = {}
            for row in decode(git_output(self.ttn_root, "ls-tree", "-r", "-z", line)).split("\0"):
                meta, _, path = row.partition("\t")
                fields = meta.split()
                if len(fields) == 3 and fields[1] == "blob" and fields[0] in ("100644", "100755"):
                    tree[path] = fields[2]
            self._ttn_tree = tree
        return self._ttn_tree

    def ttn_paths(self):
        return frozenset(self.ttn_tree())

    def ttn_file(self, path):
        oid = self.ttn_tree().get(path)
        if oid is None:
            raise Unavailable("file is not a regular committed file of the TTN checkout")
        return git_output(self.ttn_root, "cat-file", "blob", oid)

    def workspaces(self):
        if not hasattr(self, "_workspaces"):
            try:
                self._workspaces = json_object(read_bytes(self.host_root / "workspaces.json"))
            except Unavailable as exc:
                raise Unavailable("host binding workspaces.json is missing or unreadable (the registry is read through it): "
                                  + str(exc)) from exc
        return self._workspaces


def proven_authority_line(ttn_root=None, host_root=None, registry_ref=None):
    """Context.authority_line for the callers outside `check` (`render`, `lock`, ai3-overlay.py plan and apply): the one
    commit of the TTN checkout whose root commit the host binding (workspaces.json under host_root) proves. It is the
    checkout's HEAD when registry_ref is set (--ttn-root, AI3_TTN_ROOT), else the commit refs/remotes/origin/main names.
    Raises Unavailable when there is no ttn-dev-main binding, or the origin or root commit disagrees with it: the
    caller reads no registry then (UNKNOWN, exit 2). No target checkout is needed, and none is read."""
    ctx = Context.__new__(Context)  # only the authority fields: the proof never looks at the audited repo
    ctx.ttn_root = TTN_MAIN if ttn_root is None else Path(ttn_root)
    ctx._host_root = None if host_root is None else Path(host_root)
    ctx.registry_ref = registry_ref
    return ctx.authority_line()


class Check:
    def __init__(self, context, rule):
        self.ctx = context
        self.rule = rule
        self.results = []
        self.raw_paths = []  # the unhashed evidence paths of each row, never serialised

    def emit(self, status, observed, *paths):
        scope, subject = getattr(self.ctx, "scope_project", None), getattr(self, "subject", None)
        if self.rule == "S06" and scope is not None and subject is not None and scope not in subject:
            return  # S06 in a per-repo check: rows explicitly about other projects (or the whole host) belong to `check --host`;
            # a row with no subject (unreadable registry, Git error, unexpected error) is never dropped
        self.raw_paths.append(paths)
        if self.ctx.mode == "live":  # live text may carry remote words: no control characters, bounded length
            observed = re.sub(r"[\x00-\x1f\x7f]+", " ", str(observed))[:400]
        self.results.append({
            "project_id": "unknown", "rule_id": self.rule, "mode": self.ctx.mode,
            "status": status, "observed": observed,
            "expected": EXPECTED.get(self.rule, "Required live evidence"),
            "evidence": [safe_ref(p) for p in paths],
            "observation_time": self.ctx.observed_at,
            "repair_route": REPAIR.get(self.rule, "Run the later live checker from the approved release."),
        })

    def fail(self, observed, *paths):
        self.emit("fail", observed, *paths)

    def unknown(self, observed, *paths):
        self.emit("unknown", observed, *paths)

    def read(self, path, kind="text"):
        try:
            return getattr(self.ctx, kind)(path)
        except InvalidDeclaration as exc:
            self.fail(str(exc), path)
            return None
        except Unavailable as exc:
            self.unknown(str(exc), path)
            return None

    checked = True  # a rule that read nothing sets this False: its info row stands alone, with no pass beside it

    def finish(self):
        if self.checked and all(row["status"] == "info" for row in self.results):
            self.emit("pass", "Applicable checkout evidence agrees")
        return self.results


def exit_status(results):
    statuses = {result["status"] for result in results}
    if "fail" in statuses:
        return 1
    return 2 if "unknown" in statuses else 0


WRAPPED_EMPHASIS = re.compile(r"(_{1,2})([^\s_](?:[^_]*[^\s_])?)\1")
INTRAWORD_UNDERSCORES = re.compile(r"(?:[^_]|(?<=[^\W_])_+(?=[^\W_]))*")
def relative_link(source, url):
    try:
        info = urlsplit(url)
    except ValueError:
        raise Unavailable("link has an invalid destination") from None
    if info.scheme == "file" or re.match(r"^[A-Za-z]:[/\\]", url):
        raise Unavailable("link points at a machine-local absolute file")
    if info.scheme or info.netloc or info.path.startswith("/"):
        return None
    path = unquote(info.path)
    target = posixpath.normpath(posixpath.join(posixpath.dirname(source), path)) if path else source
    if target != "." and not is_relative_path(target):
        raise Unavailable("link leaves the checkout or has an unsafe destination")
    return target, unquote(info.fragment)


def link_target(ctx, target, anchor):
    if target in ctx.index:
        return target
    directory = "" if target == "." else target + "/"
    if any(path.startswith(directory) for path in ctx.index):
        if directory + "README.md" in ctx.index:
            return directory + "README.md"
        if not anchor:
            return None
    raise Unavailable("relative link does not resolve with exact tracked casing")


# --- the operator page: whole exact bytes, never a parsed reading -------------------------------------------

OWNER_PAGE = "docs/owner.md"
# The constant envelope of the generated page; only the URL varies (a restricted alphabet: no delimiters,
# whitespace, backslash, quote, backtick or ampersand, so no spelling can change what the Markdown renders).
OWNER_ENVELOPE = re.compile(rb"# Operator\n\n\[Published operator page\]\(([^\x00-\x20\x7f-\xff()<>\[\]\\\x60\"'&]+)\)\n")
OWNER_URL = re.compile(r"https://[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?(?::[0-9]{1,5})?(?:[/?#][A-Za-z0-9._~/%+=,;:@?#-]*)?")


def render_owner_link(url):
    """The one generated operator page: UTF-8, no BOM, LF endings, one final LF; only the URL varies."""
    return f"# Operator\n\n[Published operator page]({url})\n".encode("utf-8")


def operator_url_kind(url):
    if OWNER_URL.fullmatch(url):
        return "ok"
    try:
        info = urlsplit(url)
    except ValueError:
        return "unrepresentable"
    return "forbidden" if info.scheme.lower() != "https" or "@" in info.netloc else "unrepresentable"


def registered_operator_url(check):
    """The independently registered operator URL when it is safe to render, else None after the row saying why."""
    try:
        authority = registered_candidate(check.ctx)
    except Unavailable as exc:
        check.unknown(str(exc), OWNER_PAGE, REGISTRY)
        return None
    routes = authority.get("record_routes")
    url = routes.get("operator") if isinstance(routes, dict) else None
    if not isinstance(url, str) or not url:
        check.unknown("approved operator URL is unavailable", OWNER_PAGE, REGISTRY)
        return None
    kind = operator_url_kind(url)
    if kind == "forbidden":
        check.fail("registered operator URL is not a plain HTTPS destination", REGISTRY)
    elif kind != "ok":
        check.unknown("registered operator URL cannot be rendered safely", OWNER_PAGE, REGISTRY)
    return url if kind == "ok" else None


def check_owner_page(check):
    raw = check.read(OWNER_PAGE, "bytes")
    if raw is None:
        return
    url = registered_operator_url(check)
    envelope = OWNER_ENVELOPE.fullmatch(raw)
    if url is not None and raw != render_owner_link(url):
        if envelope:
            check.fail("operator URL differs from its registered destination", OWNER_PAGE, REGISTRY)
        else:
            check.fail("operator page is not the generated one-link page", OWNER_PAGE)
    elif url is None and not envelope:
        check.fail("operator page is not the generated one-link page", OWNER_PAGE)


def emphasis_free(title):
    """The heading text the renderer slugs, or None when underscores may be emphasis it removes: underscores inside
    a word stay (the slug keeps them); a title wholly wrapped in one or two underscore marks loses them."""
    if "_" not in title or INTRAWORD_UNDERSCORES.fullmatch(title):
        return title
    wrapped = WRAPPED_EMPHASIS.fullmatch(title)
    return wrapped[2] if wrapped and "_" not in wrapped[2] else None


# --- the closed Markdown reader: one grammar G, UNKNOWN by default (ai3/C1a-S03V2, DESIGN-S03-v2 section 2) ------
#
# Construction rule: every branch of the line classifier and of the inline tokenizer either emits a named
# production of G or raises Unmodelled(class); there is no `continue` past an unrecognized form and no `else: prose`.
# What is closed is the opener set. The only complements are T1 (text that is not an opener) and the known-HTML-element
# list below (A4/A5); both are pinned constants. The first byte G cannot place stops the reading for good.

MARKDOWN_WORK_LIMIT = 50_000_000  # characters inspected per reading; past it the reading stops (work-limit), never passes
TRIGGER = re.compile(r"www\.|://|mailto:|xmpp:|tel:|@", re.I)  # the pinned extended-autolink trigger list
ANCHOR_TAG = re.compile(r"""<a (?:id|name)="([A-Za-z0-9_.:-]+)"></a>""")
ANGLE_AUTOLINK = re.compile(r"<[A-Za-z][A-Za-z0-9+.-]{1,31}:[^\x00-\x20<>]*>")
EMAIL_AUTOLINK = re.compile(r"<[A-Za-z0-9.!#$%&'*+/=?^_`{|}\x7e-]+@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
                            r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*>")
BARE_TAG = re.compile(r"<(/?)([A-Za-z][A-Za-z0-9-]*)(\s*/)?>")
BARE_ATTRIBUTE_TAG = re.compile(r"<([A-Za-z][A-Za-z0-9-]*)(?:[ \t\n]+[A-Za-z_:][A-Za-z0-9_.:-]*)+[ \t\n]*/?>")
BARE_DESTINATION = re.compile(r"[A-Za-z0-9._\x7e/#%+=,;:@?!$*'-]*")
EXTERNAL_DESTINATION = re.compile(r"[A-Za-z0-9._\x7e/#%+=,;:@?!$*'&-]*")
HTML_TYPE1 = re.compile(r"<(?:pre|script|style|textarea)(?:[\s>]|$)", re.I)
HTML_TYPE6 = frozenset("""address article aside base basefont blockquote body caption center col colgroup dd details
dialog dir div dl dt fieldset figcaption figure footer form frame frameset h1 h2 h3 h4 h5 h6 head header hr html iframe
legend li link main menu menuitem nav noframes ol optgroup option p param search section summary table tbody td tfoot
th thead title tr track ul""".split())
KNOWN_HTML_ELEMENTS = frozenset("""a abbr acronym address applet area article aside audio b base basefont bdi bdo bgsound
big blink blockquote body br button canvas caption center cite code col colgroup data datalist dd del details dfn dialog
dir div dl dt em embed fieldset figcaption figure font footer form frame frameset h1 h2 h3 h4 h5 h6 head header hgroup hr
html i iframe image img input ins isindex kbd keygen label legend li link listing main map mark marquee math menu menuitem
meta meter multicol nav nextid nobr noembed noframes noscript object ol optgroup option output p param picture plaintext
pre progress q rb rp rt rtc ruby s samp script search section select slot small source spacer span strike strong style sub
summary sup svg table tbody td template textarea tfoot th thead time title tr track tt u ul var video wbr xmp""".split())
SAFE_PHRASING = frozenset("b i em strong code kbd sub sup small mark s u samp var del ins span br".split())
TAG_NAME = re.compile(r"</?([A-Za-z][A-Za-z0-9-]*)")
TAG_ALONE = re.compile(r"""</?[A-Za-z][A-Za-z0-9-]*(?:\s+[A-Za-z_:][A-Za-z0-9_.:-]*(?:\s*=\s*(?:[^\s"'=<>`]+|'[^']*'|"[^"]*"))?)*"""
                       r"""\s*/?>\s*$""")
HTML_BLOCK6 = re.compile(r"</?[A-Za-z0-9]+(?:[ \t>]|/>|\Z)")
FENCE_LINE = re.compile(r"(`{3,}|\x7e{3,})(.*)$")
TAB_AFTER_MARKER = re.compile(r"(?:[-*+]|[0-9]{1,9}[.)]|>) *\t")
EMPTY_MARKER = re.compile(r"(?:[-*+]|[0-9]{1,9}[.)])[ \t]*\Z")
ATX_BEGIN = re.compile(r"#{1,6}(?:[ \t]|$)")
THEMATIC = re.compile(r"(?:(?:\*[ \t]*){3,}|(?:-[ \t]*){3,}|(?:_[ \t]*){3,})$")
LIST_MARKER = re.compile(r"([-*+]|([0-9]{1,9})[.)])( +|$)")
TABLE_DELIMITER = re.compile(r"\|?[ \t]*:?-+:?[ \t]*(?:\|[ \t]*:?-+:?[ \t]*)*\|?[ \t]*$")
TASK_BOX = re.compile(r"\[[ xX]\] ")
EMOJI_CODE = re.compile(r":[a-z0-9_+-]+:")
DETAILS_LINE = re.compile(r"<details>|</details>|<summary>[^<>\[\]`&\\]*</summary>")
ENTITY = re.compile(r"&(?:#[0-9]{1,7}|#[xX][0-9A-Fa-f]{1,6}|[A-Za-z][A-Za-z0-9]{1,31});")
DEFINITION_START = re.compile(r"\[(?:[^\]\\]|\\.)*\]:", re.S)
DEFINITION_UNCLOSED = re.compile(r"\[(?:[^\]\\]|\\.)*\Z")
NEWLINE = chr(10)
CONTROL_CHARACTER = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
CODE_RUN = re.compile(r"`+")
ESCAPABLE = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}\x7e"


MATH_SPACE = re.compile(r"\s")
MATH_DIGIT = re.compile(r"\d")


def math_span(text):
    """True when `text` holds a `$..$` math span: an opening `$` not followed by whitespace and, after it, a closing
    `$` not preceded by whitespace and not followed by a digit. One linear pass: only the first possible opener matters
    (any later opener has fewer closers after it)."""
    opener = text.find("$")
    while opener != -1 and opener + 1 < len(text) and MATH_SPACE.match(text, opener + 1):
        opener = text.find("$", opener + 1)
    if opener == -1:
        return False
    closer = text.find("$", opener + 1)
    while closer != -1:
        if not MATH_SPACE.match(text, closer - 1) and not MATH_DIGIT.match(text, closer + 1):
            return True
        closer = text.find("$", closer + 1)
    return False


class Unmodelled(Exception):
    """A construct G does not place: the reading stops here. `line` is None until the reader knows where."""

    def __init__(self, cls, line=None):
        super().__init__(cls)
        self.cls = cls
        self.line = line


class MdLink(SimpleNamespace):
    """kind: link, image or clickable-image (the destination of a link whose label holds one image)."""


class Reading:
    """What the closed grammar read of one Markdown file. Everything here comes from blocks that closed before the
    stop; `complete` is True only when the reading reached the end of the file."""

    def __init__(self):
        self.links = []          # MdLink(kind, destination, label, line)
        self.anchors = []        # (kind "id" or "slug", value, line)
        self.tables = []         # one list of rows (lists of cell texts) per closed table
        self.visible_text = []   # source lines of closed paragraphs, headings, list items and table rows
        self.visible_at = []     # the source line number each visible_text entry starts at (blank lines count)
        self.stop = None         # None, or (line, class)
        self.complete = False
        self.work = 0            # characters inspected: deterministic, linear in the input

    def routes(self):
        """Destinations of the plain links with a non-empty label (never images or clickable images)."""
        return [link.destination for link in self.links if link.kind == "link" and link.label.strip()]

    def anchor_state(self, fragment):
        """"proven", "absent" (the reading is complete and the fragment is not there), "dup" (a duplicate slug),
        "unslugged" (a heading on the page has no modelled slug) or "unknown" (the reading stopped before the end and
        the fragment is not in the part read)."""
        ids = {value for kind, value, _line in self.anchors if kind == "id"}
        slugs = {}
        for kind, value, _line in self.anchors:
            if kind == "slug":
                slugs[value] = slugs.get(value, 0) + 1
        if fragment in ids or slugs.get(fragment) == 1:
            return "proven"
        if any(kind == "unslugged" for kind, _value, _line in self.anchors):
            return "unslugged"  # a heading G cannot slug may be the one the fragment names
        shared = {value for value, count in slugs.items() if count > 1}
        if fragment in shared or any(re.fullmatch(re.escape(value) + r"-[0-9]+", fragment) for value in shared):
            return "dup"
        return "absent" if self.complete else "unknown"


def stop_text(reading):
    """The one UNKNOWN row text for an incomplete reading: the line and the class, never the line's text."""
    return f"Markdown reader stopped at line {reading.stop[0]}: {reading.stop[1]}"


SPAN_MARK = "\x02"  # stands for one code span while emphasis is resolved (control characters never reach a title)


def heading_slug_of(title):
    """GitHub's slug of a heading title the reader already tokenized (no markup, entity, emoji or odd underscore).
    Code spans keep their text and are never emphasis; a code span written with a longer run or with a padded edge is
    not modelled."""
    spans = []

    def keep(found):
        content = found[2]
        if len(found[1]) > 1 or content[:1] == " " or content[-1:] == " ":
            raise Unmodelled("heading-code-span")
        spans.append(content)
        return SPAN_MARK

    text = re.sub(r"(`+)([^`]*)\1", keep, title) if "`" in title else title
    text = re.sub(r"\\([!-/:-@\[-`{-~])", r"\1", text)
    free = emphasis_free(text)
    pieces = (free if free is not None else text).split(SPAN_MARK)
    text = "".join(piece + (spans[at] if at < len(spans) else "") for at, piece in enumerate(pieces))
    return re.sub(r"[^\w\- ]", "", text.lower().strip()).replace(" ", "-")


def table_cells(row):
    """The cells of one GFM table row: split at unescaped pipes; an escaped pipe is a literal pipe in the cell."""
    text = row.strip()
    if text.startswith("|"):
        text = text[1:]
    if text.endswith("|") and not text.endswith("\\|"):
        text = text[:-1]
    cells, current, at = [], [], 0
    while at < len(text):
        if text[at] == "\\" and text[at + 1:at + 2] == "|":
            current.append("|")
            at += 2
        elif text[at] == "|":
            cells.append("".join(current))
            current = []
            at += 1
        else:
            current.append(text[at])
            at += 1
    cells.append("".join(current))
    return cells


class MarkdownReader:
    def __init__(self, text):
        self.text = text
        self.reading = Reading()
        self.line = 1
        self.work = 0
        self.para = None      # (kind, [lines], first line number, visible prefix such as a list marker)
        self.hidden = []      # spans of the last inline unit that render nothing (A3 anchors, A4/A5 tags, A6 comments)
        self.table = None     # {"count": columns, "rows": [cell lists], "line": first line}
        self.fence = None     # (character, length, content column)
        self.comment = None   # line where an open multi-line comment began
        self.details = False
        self.lists = []       # content columns of the open list items
        self.list_marks = []  # (marker column, kind) of each open item: a sibling item at the same column continues its list
        self.quote = False
        self.skip_row = False

    # -- accounting -----------------------------------------------------------------------------------------
    def tick(self, count=1):
        self.work += count
        if self.work > MARKDOWN_WORK_LIMIT:
            raise Unmodelled("work-limit")

    # -- inline tokenizer (T1-T8, A3-A6) ----------------------------------------------------------------------
    def inline(self, unit):
        """Tokenize one inline unit (paragraph, heading title or table cell) into (kind, destination, label) tokens;
        raises Unmodelled at the first thing G does not place. Returns (tokens, shape) where shape marks non-text."""
        runs = {}
        for run in CODE_RUN.finditer(unit):
            runs.setdefault(run.end() - run.start(), []).append(run.start())
        self.tick(len(unit))
        if "$" in unit:
            self.math_fault(unit)
        self.hidden = []
        tokens, shape = [], []
        at, size = 0, len(unit)
        while at < size:
            char = unit[at]
            if char == "`":
                at = self.code_span(unit, at, runs)
                shape.append("\x01")
            elif char == "\\":
                following = unit[at + 1:at + 2]
                at += 2 if following and following in ESCAPABLE else 1
                shape.append("e")
            elif char == "!" and unit[at + 1:at + 2] == "[":
                at = self.bracket(unit, at + 1, tokens, runs, image=True)
                shape.append("\x01")
            elif char == "[":
                at = self.bracket(unit, at, tokens, runs)
                shape.append("\x01")
            elif char == "<":
                after = self.angle(unit, at, tokens)
                shape.append("<" if after == at + 1 else "\x01")
                at = after
            else:
                shape.append(char)
                at += 1
        flat = "".join(shape)
        for word in re.split("[ \t" + NEWLINE + "]+", flat):  # ASCII whitespace only: NBSP, U+0085 and U+2028 stay inside the word
            found = TRIGGER.search(word)
            if found and "\x01" in word[found.start():]:
                raise Unmodelled("autolink-adjacent")
        return tokens, flat

    def math_fault(self, unit):
        """Markdig (advanced extensions) and GitHub render `$$` blocks and `$..$` spans as math, so a link or heading
        inside them is no link or heading: G does not model math, it stops. A lone `$5 ... $6` price stays text."""
        masked = re.sub(r"(`+).*?\1|\\.", lambda found: " " * len(found[0]), unit, flags=re.S)
        if re.search(r"^[ \t>]*\$\$", masked, re.M):
            raise Unmodelled("math-block")
        self.tick(len(masked))  # the scan counts toward the reader's work limit
        if math_span(masked):
            raise Unmodelled("math-inline")

    def stripped(self, unit):
        """The unit without the spans the last inline() call found hidden (they render nothing)."""
        pieces, last = [], 0
        for begin, end in self.hidden:
            pieces.append(unit[last:begin])
            last = end
        pieces.append(unit[last:])
        return "".join(pieces)

    def code_span(self, unit, at, runs):
        end = at
        while end < len(unit) and unit[end] == "`":
            end += 1
        width = end - at
        starts = runs.get(width, [])
        place = bisect_left(starts, end)
        self.tick(1)
        if place == len(starts):
            raise Unmodelled("unmatched-backtick")
        return starts[place] + width

    def angle(self, unit, at, tokens):
        """`<` at unit[at]: the index after the token it opens, or after a literal `<` (T8)."""
        following = unit[at + 1:at + 2]
        if not following or not (following.isalpha() or following in "/!?"):
            return at + 1
        found = ANCHOR_TAG.match(unit, at)
        if found:
            tokens.append(("anchor", found[1], ""))
            self.hidden.append((at, found.end()))
            return found.end()
        found = ANGLE_AUTOLINK.match(unit, at) or EMAIL_AUTOLINK.match(unit, at)
        if found:
            return found.end()
        found = BARE_TAG.match(unit, at)
        if found and (found[2].lower() in SAFE_PHRASING or found[2].lower() not in KNOWN_HTML_ELEMENTS):
            self.hidden.append((at, found.end()))
            return found.end()
        found = BARE_ATTRIBUTE_TAG.match(unit, at)
        if found and found[1].lower() not in KNOWN_HTML_ELEMENTS:
            self.hidden.append((at, found.end()))
            return found.end()
        if unit.startswith("<!--", at):
            close = unit.find("-->", at + 4)
            if not unit.startswith(("<!-->", "<!--->"), at) and close > 0:
                self.hidden.append((at, close + 3))
                return close + 3
            raise Unmodelled("inline-comment")
        name = TAG_NAME.match(unit, at)
        raise Unmodelled("inline-html:" + (name[1].lower() if name else unit[at:at + 2]))

    def bracket(self, unit, at, tokens, runs, image=False):
        """`[` at unit[at] (after the `!` of an image): T4 link, T5 image or T6 literal; the index after it."""
        probe, size = at + 1, len(unit)
        inner = None
        while True:
            self.tick(1)
            if probe >= size:
                raise Unmodelled("unclosed-bracket")
            char = unit[probe]
            if char == "`":
                probe = self.code_span(unit, probe, runs)
            elif char == "\\":
                probe += 2
            elif char == "\n" and unit[probe + 1:probe + 2] == "\n":
                raise Unmodelled("unclosed-bracket")
            elif char == "!" and unit[probe + 1:probe + 2] == "[" and not image and inner is None:
                sub = []
                probe = self.bracket(unit, probe + 1, sub, runs, image=True)
                if not sub or sub[-1][0] != "image":
                    raise Unmodelled("nested-bracket")
                inner = sub[-1]
            elif char == "[":
                raise Unmodelled("nested-bracket")
            elif char == "]":
                break
            elif char == "<":
                raise Unmodelled("html-in-label")
            else:
                probe += 1
        label = unit[at + 1:probe]
        if TRIGGER.search(label):
            raise Unmodelled("autolink-in-label")
        following = unit[probe + 1:probe + 2]
        if following == "(":
            cursor = probe + 2
            if unit[cursor:cursor + 1] == "<":
                end = unit.find(">", cursor)
                self.tick(max(end - cursor, 1) if end >= 0 else size - cursor)
                if end < 0 or any(c in unit[cursor + 1:end] for c in "<\\\n&"):
                    raise Unmodelled("dest-angle-odd")
                destination, cursor = unit[cursor + 1:end], end + 1
            else:
                found = BARE_DESTINATION.match(unit, cursor)
                destination, cursor = found[0], found.end()
            spaces = cursor
            while spaces < size and unit[spaces] in " \t":
                spaces += 1
            if spaces > cursor and unit[spaces:spaces + 1] == ")":
                cursor = spaces
            if unit[cursor:cursor + 1] == " " and unit[cursor + 1:cursor + 2] in ("\"", "'", "("):
                raise Unmodelled("link-title")
            if unit[cursor:cursor + 1] == "&" and re.match(r"https?://", unit[probe + 2:cursor]):
                found = EXTERNAL_DESTINATION.match(unit, cursor)
                cursor = found.end()
                destination = unit[probe + 2:cursor]
            if unit[cursor:cursor + 1] != ")":
                raise Unmodelled("dest-" + self.destination_fault(unit[cursor:cursor + 1]))
            if inner is not None:
                tokens.append(inner)
                tokens.append(("clickable-image", destination, label))
            else:
                tokens.append(("image" if image else "link", destination, label))
            return cursor + 1
        if following == "[":
            raise Unmodelled("reference-link")
        if image:
            raise Unmodelled("image-literal")
        if inner is not None:
            raise Unmodelled("image-in-literal-bracket")
        return probe + 1  # T6: literal brackets (G has no definitions, so no later line can turn them into a link)

    @staticmethod
    def destination_fault(char):
        if char == "(":
            return "paren"
        if char and char in " \t\n":
            return "space"
        if char == "\\":
            return "backslash"
        if char and ord(char) > 127:
            return "nonascii"
        if char == "&":
            return "amp"
        if char == "<":
            return "lt"
        return "punct" if char and char in "\"`[]{}|^" else "other"

    def heading_text(self, title):
        """Slug of an H-text title, or Unmodelled(heading-*) when its slug is not modelled."""
        _tokens, flat = self.inline(title)
        if re.search(r"[{}]", title):
            # Markdig's generic attributes drop a trailing `{...}` from the title, even one written inside a code span
            # (`## Use `{name}`` renders slug `use-`), so any brace in a heading title stops the reading.
            raise Unmodelled("heading-brace")
        if "\x01" in flat and re.search(r"[\[<!]", title.replace("`", "")):
            raise Unmodelled("heading-markup")
        plain = re.sub(r"`[^`]*`", "", title)
        if ENTITY.search(plain):
            raise Unmodelled("heading-entity")
        if TRIGGER.search(flat.replace("\x01", "")):
            raise Unmodelled("heading-autolink")
        if EMOJI_CODE.search(title):
            raise Unmodelled("heading-emoji")
        if any(unicodedata.category(char).startswith("M") for char in title):
            raise Unmodelled("heading-combining")
        bare = re.sub(r"\\[!-/:-@\[-`{-~]", "", plain)
        if "_" in bare and emphasis_free(bare) is None:
            raise Unmodelled("heading-underscore")
        for char in title:  # GitHub keeps connector punctuation and lowercases letters its own way: no guessed slug
            if (unicodedata.category(char) == "Pc" and char != "_") or len(char.lower()) != 1:
                return None
        return heading_slug_of(title)

    # -- block commits (only closed blocks reach the Reading) ---------------------------------------------------
    def commit_unit(self, tokens, line):
        for kind, destination, label in tokens:
            if kind == "anchor":
                self.reading.anchors.append(("id", destination, line))
            else:
                self.reading.links.append(MdLink(kind=kind, destination=destination, label=label, line=line))

    def close_paragraph(self):
        if self.para is None:
            return
        kind, lines, first, prefix = self.para
        self.para = None
        text = "\n".join(lines)
        if DEFINITION_START.match(text):
            raise Unmodelled("reference-definition", first)
        try:
            tokens, _flat = self.inline(text)
        except Unmodelled as stop:
            stop.line = stop.line or first
            raise
        if kind == "list" and any(token[0] == "link" and token[2] in ("x", "X", " ") for token in tokens):
            # Markdig turns a `[x]`, `[X]` or `[ ]` anywhere in a list item into a checkbox and drops the link after it;
            # GFM keeps the link unless the box starts the item and a space follows: a disagreement shrinks G.
            raise Unmodelled("task-box-label", first)
        self.commit_unit(tokens, first)
        shown = self.stripped(text).split("\n")
        shown[0] = prefix + shown[0]
        self.reading.visible_text.extend(shown)
        self.reading.visible_at.extend(first + offset for offset in range(len(shown)))

    def close_table(self):
        table, self.table = self.table, None
        if table is None:
            return
        pending, rows = [], []
        try:
            for row in table["rows"]:
                shown = []
                for cell in row[:table["count"]]:
                    tokens, _flat = self.inline(cell.strip())
                    pending.append(tokens)
                    shown.append(self.stripped(cell.strip()).strip())
                rows.append(shown)
        except Unmodelled as stop:
            stop.line = stop.line or table["line"]
            raise
        for tokens in pending:
            self.commit_unit(tokens, table["line"])
        self.reading.tables.append(rows)
        self.reading.visible_text.extend("| " + " | ".join(cell.replace("|", "\\|") for cell in row) + " |" for row in rows)
        self.reading.visible_at.extend(table["line"] + offset for offset in range(len(rows)))

    def close_blocks(self):
        self.close_paragraph()
        self.close_table()

    def add_heading(self, title, raw):
        slug = self.heading_text(title)
        if slug is None:
            self.reading.anchors.append(("unslugged", "", self.line))
        elif slug:
            self.reading.anchors.append(("slug", slug, self.line))
        self.reading.visible_text.append(raw)
        self.reading.visible_at.append(self.line)

    # -- the line classifier (B1-B10, A1, A2) ----------------------------------------------------------------
    @staticmethod
    def block_start(body, paragraph_open):
        found = FENCE_LINE.match(body)
        if found and not (found[1][0] == "`" and "`" in found[2]):
            return "fence"
        if ATX_BEGIN.match(body):
            return "atx"
        if body.startswith(">"):
            return "quote"
        if THEMATIC.match(body):
            return "rule"
        marker = LIST_MARKER.match(body)
        if marker and marker[3]:
            if not paragraph_open or not marker[2] or int(marker[2]) == 1:
                return "list"
            raise Unmodelled("list-interrupt")  # an ordered marker other than 1 cannot interrupt a paragraph, and is no text
        if body.startswith("<"):
            if body.startswith("<!--") or HTML_TYPE1.match(body) or body.startswith(("<?", "<!")):
                return "html"
            name = TAG_NAME.match(body)
            if name and name[1].lower() in HTML_TYPE6 and HTML_BLOCK6.match(body):
                return "html"
            if name and not paragraph_open and TAG_ALONE.match(body):
                return "html"
        return None

    def read(self):
        lines = self.text.split("\n")
        if self.text.endswith("\n"):
            lines.pop()
        lines = [line[:-1] if line.endswith("\r") else line for line in lines]
        try:
            if lines and lines[0].strip() == "---":
                raise Unmodelled("front-matter", 1)
            for number, raw in enumerate(lines):
                self.line = number + 1
                if self.skip_row:
                    self.skip_row = False
                    self.delimiter_row(raw)  # the delimiter row of the table whose header step() just read
                    continue
                self.step(raw, lines, number)
            self.line = len(lines) or 1
            self.close_blocks()
            if self.comment is not None:
                raise Unmodelled("comment-unclosed", self.comment)
            self.reading.complete = True
        except Unmodelled as stop:
            self.reading.stop = (stop.line or self.line, stop.cls)
            self.reading.complete = False
        self.reading.work = self.work
        return self.reading

    def delimiter_row(self, raw):
        """The delimiter row of a table passes the same line checks as any line, at the header's own (top-level) place."""
        self.tick(len(raw) + 1)
        if "\r" in raw:
            raise Unmodelled("bare-cr")
        if CONTROL_CHARACTER.search(raw):
            raise Unmodelled("control-char")
        lead = raw[:len(raw) - len(raw.lstrip(" \t"))]
        if "\t" in lead:
            raise Unmodelled("tab-indent")
        candidate = raw.strip(" \t")
        if len(lead) >= 4 or not ("-" in candidate and TABLE_DELIMITER.match(candidate)):
            raise Unmodelled("table-delimiter")
        if len(table_cells(candidate)) != self.table["count"]:
            raise Unmodelled("table-mismatch")

    @staticmethod
    def marker_kind(marker):
        return ("ordered", marker[1][-1]) if marker[2] else ("bullet", marker[1])

    def sibling_item(self, body, indent):
        """True when `body` is a list marker at the column and of the kind of an open item: it continues that list."""
        marker = LIST_MARKER.match(body)
        return bool(marker and marker[3] and (indent, self.marker_kind(marker)) in self.list_marks)

    @staticmethod
    def guard_table(body):
        """A delimiter row after a container's paragraph line is a table GFM opens and Markdig reads differently."""
        if "|" in body and "-" in body and TABLE_DELIMITER.match(body.strip(" \t")):
            raise Unmodelled("table-in-container")

    def step(self, raw, lines, number):
        self.tick(len(raw) + 1)
        if "\r" in raw:
            raise Unmodelled("bare-cr")
        if CONTROL_CHARACTER.search(raw):
            raise Unmodelled("control-char")
        if raw.startswith("\ufeff"):
            raise Unmodelled("bom")
        if raw.strip() == "" and raw.strip(" \t") != "":
            raise Unmodelled("unicode-space")  # only spaces and tabs make a blank line
        if self.fence:
            character, length, column = self.fence
            indent = len(raw) - len(raw.lstrip(" "))
            if column and raw.strip(" \t") and indent < column:
                raise Unmodelled("fence-in-list-dedent")
            if re.match(r" {0,3}" + re.escape(character) + "{" + str(length) + r",}[ \t]*\Z", raw[column:]):
                self.fence = None
            return
        if self.comment is not None:
            close = raw.find("-->")
            if close >= 0:
                if raw[close + 3:].strip(" \t"):
                    raise Unmodelled("comment-close-trailing")
                self.comment = None
            return
        if not raw.strip(" \t"):
            self.close_blocks()
            self.quote = False
            self.details = False
            return
        if self.details and not DETAILS_LINE.fullmatch(raw.strip(" \t")):
            raise Unmodelled("details-block-content")  # a type-6 block runs to the blank line: raw HTML
        lead = raw[:len(raw) - len(raw.lstrip(" \t"))]
        if "\t" in lead:
            raise Unmodelled("tab-indent")
        indent = len(lead)
        if TAB_AFTER_MARKER.match(raw.lstrip(" ")):
            raise Unmodelled("tab-after-marker")  # a tab between a marker and its content shifts the column: not modelled
        column = 0
        sibling = bool(self.lists) and self.sibling_item(raw.lstrip(" "), indent)
        if self.lists:
            body0 = raw.lstrip(" ")
            list_paragraph = self.para is not None and self.para[0] == "list"
            if indent >= self.lists[-1]:
                column = self.lists[-1]
            else:
                begin =self.block_start(body0, list_paragraph and not sibling)
                if list_paragraph and begin is None:
                    self.guard_table(body0)
                    self.para[1].append(body0)  # lazy continuation of a list paragraph
                    return
                while self.lists and indent < self.lists[-1]:
                    self.lists.pop()
                    self.list_marks.pop()
                column = self.lists[-1] if self.lists else 0
        rest = raw[column:]
        spaces = len(rest) - len(rest.lstrip(" "))
        body = rest.lstrip(" ")
        in_list = bool(self.lists) and column > 0
        paragraph_open = self.para is not None
        if spaces >= 4:
            if paragraph_open:
                self.guard_table(body)
                self.para[1].append(body)
                return
            if in_list:
                raise Unmodelled("indented-code-in-list")
            self.close_table()
            return  # indented code at the top level: inert
        if self.quote and not body.startswith(">"):
            if paragraph_open and self.block_start(body, True) is None:
                self.guard_table(body)
                self.para[1].append(body)
                return
            self.close_blocks()
            self.quote = False
            paragraph_open = False
        begin = self.block_start(body, paragraph_open and not sibling)
        if paragraph_open and re.fullmatch(r"=+[ \t]*|-+[ \t]*", body):
            kind, buffer, first, _prefix = self.para
            if kind != "top" or in_list:
                raise Unmodelled("setext-in-container")
            if len(buffer) != 1:
                raise Unmodelled("setext-multiline")
            self.para = None
            self.add_heading(buffer[0].strip(), buffer[0])
            return
        if begin != "list" and EMPTY_MARKER.match(body):
            raise Unmodelled("empty-list-item")
        if begin == "fence":
            if self.quote:
                raise Unmodelled("fence-in-quote")
            self.close_blocks()
            found = FENCE_LINE.match(body)
            self.fence = (found[1][0], len(found[1]), column)
            return
        if begin == "atx":
            if in_list or self.quote:
                raise Unmodelled("heading-in-container")
            self.close_blocks()
            title = body[len(body) - len(body.lstrip("#")):].strip(" \t")  # by hand: no backtracking regex
            stripped = title.rstrip("#")
            if stripped != title and (not stripped or stripped[-1] in " \t"):
                title = stripped.strip(" \t")
            self.add_heading(title, body)
            return
        if begin == "rule":
            self.close_blocks()
            return
        if begin == "quote":
            if in_list:
                raise Unmodelled("quote-in-list")
            depth, content = 0, body
            while True:
                depth += 1
                content = content[1:]
                if content.startswith("\t"):
                    raise Unmodelled("tab-after-marker")
                content = content[1:] if content.startswith(" ") else content
                if content.startswith("\t"):
                    raise Unmodelled("tab-after-marker")
                if len(content) - len(content.lstrip(" ")) < 4 and content.lstrip(" ").startswith(">"):
                    content = content.lstrip(" ")
                    continue
                break
            if depth > 1:
                raise Unmodelled("quote-nested")  # a level change is a new block: not modelled
            if not self.quote:
                self.close_blocks()
            self.quote = True
            if not content.strip(" \t"):
                self.close_blocks()
                return
            indented = len(content) - len(content.lstrip(" "))
            bare = content.lstrip(" ")
            if indented >= 4 or self.block_start(bare, self.para is not None) or bare.startswith("|"):
                raise Unmodelled("block-in-quote")
            if self.para is None:
                self.para = ("quote", [bare], self.line, "")
            else:
                self.guard_table(bare)
                self.para[1].append(bare)
            return
        if begin == "html":
            self.html_block(body, in_list)
            return
        if begin == "list":
            marker = LIST_MARKER.match(body)
            if len(marker[3]) > 4:
                raise Unmodelled("list-indented-code")
            self.close_blocks()
            content = body[marker.end():]
            if content.startswith("\t") or re.match(r"\[[ xX]\]\t", content):
                raise Unmodelled("tab-after-marker")
            if not content.strip(" \t"):
                raise Unmodelled("empty-list-item")  # B7: an empty item is outside G
            self.lists.append(column + spaces + marker.end())
            self.list_marks.append((column + spaces, self.marker_kind(marker)))
            prefix = body[:marker.end()]
            if TASK_BOX.match(content):
                prefix, content = prefix + content[:4], content[4:]
            if self.block_start(content, False):
                raise Unmodelled("block-in-list-item")
            self.para = ("list", [content.strip()], self.line, prefix)
            return
        if self.table is not None:
            row = table_cells(body)
            if len(row) > self.table["count"]:
                raise Unmodelled("table-extra-cells")  # GFM drops the cell, Markdig renders it: a disagreement shrinks G
            self.table["rows"].append(row)
            return
        if "|" in body and number + 1 < len(lines):
            candidate = lines[number + 1].strip(" \t")
            if "-" in candidate and TABLE_DELIMITER.match(candidate):
                if paragraph_open:
                    raise Unmodelled("table-after-para")
                if in_list or self.quote:
                    raise Unmodelled("table-in-container")
                if "|" not in candidate:
                    raise Unmodelled("table-setext")  # a pure-dash delimiter is a setext underline in GFM
                head, delimiter = table_cells(body), table_cells(candidate)
                if len(head) != len(delimiter):
                    raise Unmodelled("table-mismatch")
                self.table = {"count": len(head), "rows": [head], "line": self.line}
                self.skip_row = True
                return
        if not paragraph_open and body.startswith("["):
            if DEFINITION_START.match(body) or DEFINITION_UNCLOSED.match(body):
                raise Unmodelled("reference-definition")
        if paragraph_open:
            self.guard_table(body)
            self.para[1].append(body)
        else:
            self.para = ("list" if in_list else "top", [body], self.line, "")

    def html_block(self, body, in_list):
        if body.startswith("<!--"):
            if in_list:
                raise Unmodelled("comment-in-list")
            self.close_blocks()
            close = body.find("-->", 2)
            if close >= 0:
                if body[close + 3:].strip(" \t"):
                    raise Unmodelled("comment-close-trailing")
            else:
                self.comment = self.line
            return
        if HTML_TYPE1.match(body):
            raise Unmodelled("html-block-1")
        if body.startswith("<?"):
            raise Unmodelled("html-block-3")
        if body.startswith("<![CDATA["):
            raise Unmodelled("html-block-5")
        if body.startswith("<!"):
            raise Unmodelled("html-block-4")
        if DETAILS_LINE.fullmatch(body.strip()):
            self.close_blocks()
            self.details = True
            return
        name = TAG_NAME.match(body)
        if name and name[1].lower() in HTML_TYPE6:
            raise Unmodelled("html-block-6:" + name[1].lower())
        raise Unmodelled("html-block-7:" + (name[1].lower() if name else "?"))


def read_markdown(text):
    """Read one Markdown file with the closed grammar G into a Reading (see MarkdownReader)."""
    return MarkdownReader(text).read()


@lru_cache(maxsize=128)
def read_cached(text):
    """read_markdown for the rules, which read the same page for links, routes and anchors."""
    return read_markdown(text)


def anchor_evidence_for(check, resolved, anchors):
    """The Reading of a link target, read once per check (None when the file cannot be read: that row is UNKNOWN)."""
    if resolved not in anchors:
        try:
            anchors[resolved] = read_cached(check.ctx.text(resolved))
        except Unavailable as exc:
            check.unknown(str(exc), resolved)
            anchors[resolved] = None
    return anchors[resolved]


OVERLAY_TEMPLATES = "docs/ai3/standard/templates/overlay/"  # unrendered: ai3-overlay.py copies them to a repo's root


def rendered_layout(ctx):
    """The paths the overlay gives a repo: the standard overlay plus every template, at its place in the repo."""
    if not hasattr(ctx, "_rendered_layout"):
        ctx._rendered_layout = set(OVERLAY) | {p[len(OVERLAY_TEMPLATES):] for p in ctx.index if p.startswith(OVERLAY_TEMPLATES)}
    return ctx._rendered_layout


def check_template_link(check, source, url, note):
    """A link in an overlay template is checked where the template lands (its path below the templates folder) and
    against the rendered layout, not this checkout's index: a template-placeholder destination is outside the reader's
    grammar (the reading stops there: an UNKNOWN row), and a target the overlay would not create still fails. Anchors in templates are not checked."""
    try:
        parsed = relative_link(source[len(OVERLAY_TEMPLATES):], url)
    except Unavailable as exc:
        check.fail(str(exc), source)
        return
    if parsed is None:
        if url.startswith("/") and not url.startswith("//"):
            note("root-relative link cannot be verified")
        return
    target = parsed[0]
    layout = rendered_layout(check.ctx)
    if target != "." and target not in layout and not any(path.startswith(target + "/") for path in layout):
        check.fail("overlay template link does not resolve in the rendered layout", source)


def check_links(check, source, body, anchors=None):
    """Validate exactly the links the closed reader read from the closed blocks of the page, so a FAIL is a link the
    renderer would draw. An incomplete reading adds one UNKNOWN row naming the stop line and class. It emits rows
    only; navigation is proven separately by route_targets."""
    if anchors is None:
        anchors = {}
    reading = read_cached(body)
    if not reading.complete:
        check.unknown(stop_text(reading), source)
    reported = set()

    def note(reason):
        if reason not in reported:
            reported.add(reason)
            check.unknown(reason, source)

    template = source.startswith(OVERLAY_TEMPLATES)
    for link in reading.links:
        url = link.destination
        if template:
            check_template_link(check, source, url, note)
            continue
        try:
            parsed = relative_link(source, url)
            if parsed is None:
                if url.startswith("/") and not url.startswith("//"):
                    note("root-relative link cannot be verified")
                continue
            target, anchor = parsed
            resolved = link_target(check.ctx, target, anchor)
        except Unavailable as exc:
            check.fail(str(exc), source)
            continue
        if anchor and resolved and resolved.lower().endswith(".md"):
            evidence = anchor_evidence_for(check, resolved, anchors)
            state = evidence.anchor_state(anchor) if evidence is not None else "proven"
            if state == "absent":
                check.fail("relative Markdown anchor does not exist", source, resolved)
            elif state == "dup":
                check.unknown("relative Markdown anchor cannot be proven: duplicate heading slug", source, resolved)
            elif state == "unslugged":
                check.unknown("relative Markdown anchor cannot be proven: a heading on the page has no modelled slug",
                              source, resolved)
            elif state == "unknown":
                check.unknown("relative Markdown anchor cannot be proven: " + stop_text(evidence), source, resolved)


def route_targets(check, source, text, anchors):
    """(routes, complete): tracked files the plain links of the closed blocks really point at, each target resolved
    and each fragment proven, and whether the reader reached the end of the text."""
    routes = set()
    reading = read_cached(text)
    for url in reading.routes():
        try:
            parsed = relative_link(source, url)
            if parsed is None:
                continue
            target, anchor = parsed
            resolved = link_target(check.ctx, target, anchor)
            if resolved is None:
                continue
            check.ctx.indexed_oid(resolved)
        except (Unavailable, KeyError):
            continue
        if anchor:
            evidence = anchor_evidence_for(check, resolved, anchors) if resolved.lower().endswith(".md") else None
            if evidence is None or evidence.anchor_state(anchor) != "proven":
                continue
        routes.add(resolved)
    return routes, reading.complete


def release_rows(ctx):
    """(status, observed, paths) rows for the pinned release, computed once per checkout. The lock must exist; its
    source commit must be on the approved line of the independent contract repo; a second render of the managed
    outputs from that commit must equal the tracked outputs and the tracked lock byte for byte (the standard's
    "a second render must produce identical bytes"). No bound source, or evidence that cannot be read, is UNKNOWN."""
    if hasattr(ctx, "_release_rows"):
        return ctx._release_rows
    rows = _release_rows(ctx)
    ruling = claude_md_exception(ctx)
    if ruling:  # the one named line, in S01 and S02 alike, whether or not the release could be rendered
        rows = rows + [("info", f"{CLAUDE_EXCEPTION} ({ruling})", ("CLAUDE.md",))]
    for reason in getattr(ctx, "_claude_exception_why", ()):  # a declared exception that was refused: say why (still a DRIFT)
        rows = rows + [("info", f"named exception refused: {reason}", ("CLAUDE.md",))]
    ctx._release_rows = rows
    return rows


CLAUDE_EXCEPTION = "named exception: CLAUDE.md kept by design"


def claude_md_exception(ctx):
    """The one CLAUDE.md exception (AI3-STANDARD S01): an ops/project.json `render_exceptions` entry that
    repo_render.exception_entries honours (CLAUDE.md, a reason, its `repo` equal to the origin remote, a ruling
    committed in the TTN root's docs/handoffs/RULES.md whose text names that repo: the same test `lock --write` applies), and
    CLAUDE.md is tracked. Returns the ruling id, or None. It excuses a DRIFT of CLAUDE.md (repo_render.excused) and
    S02's pointer and digest checks of CLAUDE.md; never a missing file, a STALE row or the lock."""
    if not hasattr(ctx, "_claude_exception"):
        ruling, ctx._claude_exception_why = None, []
        declared = ctx.project.get("render_exceptions") if isinstance(ctx.project, dict) else None
        if repo_render is not None and declared and "CLAUDE.md" in ctx.index:
            try:
                # the host binding must exist and the TTN root match the independently bound checkout and root commit;
                # the ruling is read at the commit that proof names, never at a ref by name (as render and lock do)
                line = ctx.authority_line()
            except Unavailable as exc:
                ctx._claude_exception_why.append("TTN root not proven: " + str(exc))
            else:
                entry = repo_render.exception_entries(declared, ctx.root, ctx.ttn_root, line,
                                                      ctx._claude_exception_why).get("CLAUDE.md")
                ruling = entry["ruling"] if entry else None
        ctx._claude_exception = ruling
    return ctx._claude_exception


def _release_rows(ctx):
    if LOCK not in ctx.index:
        return [("fail", "the repository has no tracked release lock: no approved release is pinned", (LOCK,))]
    if repo_render is None:
        return [("unknown", "release renderer is unavailable", (LOCK,))]
    contract = ctx.contract_repo
    if contract is None:
        return [("unknown", "no independent release source is bound (--contract-repo, AI3_CONTRACT_REPO or the host binding)", (LOCK,))]
    try:
        pin = ctx.json(LOCK).get("source_commit")
    except Unavailable as exc:
        return [("fail", "release lock is malformed: " + str(exc), (LOCK,))]
    if not isinstance(pin, str) or not SHA.fullmatch(pin):
        return [("fail", "release lock has no full source commit", (LOCK,))]
    try:
        line = ctx.authority_line()  # the renderer reads the registry at the commit this check has proven, never a ref
    except Unavailable as exc:
        return [("unknown", "the TTN registry commit could not be proven, so the release is not rendered: " + str(exc), (LOCK,))]
    try:
        outputs, notes, full, contract_sha, project_id, entries, earlier = repo_render.render_all(
            ctx.root, pin, contract, ctx.ttn_root, line)
        excepted = repo_render.render_exceptions(ctx.project.get("render_exceptions"), ctx.root, ctx.ttn_root, line)
        lock = repo_render.lock_bytes(outputs, full, contract_sha, project_id, ctx.project.get("vendored"),
                                       repo_render.is_tool_source(ctx.root), excepted)
        found = repo_render.drift(ctx.root, entries, outputs, lock, earlier)
    except repo_render.Mismatch as exc:
        return [("fail", "pinned release is not the approved release: " + str(exc), (LOCK,))]
    except repo_render.Unknown as exc:
        return [("unknown", "release evidence unavailable: " + str(exc), (LOCK,))]
    # The one CLAUDE.md exception excuses only its DRIFT row (never a missing file); release_rows adds its named line.
    if claude_md_exception(ctx):
        kept = repo_render.excused(ctx.root, entries, found, excepted)
        found = [row for row in found if row[0] not in kept]
    tools = pinned_tool_rows(ctx)
    if found or tools:
        return [("fail", f"release re-render differs from the tracked output ({code})", (path,))
                for path, _kind, code in found] + tools
    if notes:
        return [("unknown", "release re-render left project fields unbound", (PROJECT,))]
    return [("info", f"release {full[:12]} verified by an independent render from the approved line", (LOCK,))]


def pinned_tool_rows(ctx):
    """Fail rows for a pinned app repo whose own tool copies are not the pinned bytes: each tool the tracked lock pins
    must be one stage-zero regular tracked file whose index blob AND working bytes equal the pinned digest (a missing
    file, a link or other non-regular file, or any difference is a FAIL naming the path). The tool source (TTN's own
    repo, pinned by its commit) carries no tool digests and is skipped."""
    if repo_render.is_tool_source(ctx.root):
        return []
    try:
        pinned = ctx.json(LOCK).get("tools")
    except Unavailable:
        pinned = None
    expected = ["tools/" + name for name in repo_render.TOOL_SET]
    if not isinstance(pinned, dict) or sorted(pinned) != sorted(expected):
        return [("fail", "release lock does not pin the complete approved tool set", (LOCK,))]
    rows = []
    for path in expected:
        digest = pinned[path]
        if isinstance(digest, str) and digest.startswith("sha256:"):  # the written form; the older bare 64-hex form still reads
            digest = digest[len("sha256:"):]
        reason = None
        if path not in ctx.index:
            reason = "pinned tool copy is missing from the index"
        else:
            try:
                blob = ctx.indexed_blob(path)
            except Unavailable:
                blob = None
                reason = "pinned tool copy is not one regular tracked file"
            if blob is not None and hashlib.sha256(blob).hexdigest() != digest:
                reason = "pinned tool copy in the index differs from the pinned digest"
        if reason is None:
            try:
                work = repo_render.destination(ctx.root, path)
            except repo_render.Unknown:
                reason = "pinned tool copy in the working tree is a link or not a regular file"
            else:
                if not work.is_file():
                    reason = "pinned tool working copy is missing or not a regular file"
                elif hashlib.sha256(work.read_bytes()).hexdigest() != digest:
                    reason = "pinned tool working copy differs from the pinned digest"
        if reason:
            rows.append(("fail", f"release tool pin: {reason} ({path})", (path,)))
    return rows


def check_release(check):
    for status, observed, paths in release_rows(check.ctx):
        check.emit(status, observed, *paths)


RECORDS_WARNING = "records area (history, report-only): "


def guarded_reader(ctx):
    """A reader for hand files: the text of an indexed path, or None when it is absent or Unavailable (unmerged entry,
    symlink, non-regular entry, non-UTF-8). S13 reports an unreadable ops/map.json; report-only readers stay silent."""
    def read(path):
        try:
            return ctx.text(path) if path in ctx.index else None
        except Unavailable:
            return None
    return read


def records_area_list(ctx):
    """Records areas of this checkout: the generator's fixed roots, handoff and handoffs folders and ops/map.json "records_areas"."""
    if map_gen is None:
        return []

    read = guarded_reader(ctx)
    paths = set(ctx.index)
    folders = {"/".join(p.split("/")[:end]) for p in paths for end in range(1, len(p.split("/")))}
    return map_gen.records_areas(paths, folders, map_gen.hand_file(read))


def vendored(ctx):
    """(reason, matcher) from ops/project.json "vendored": {"upstream", "paths", "reason"}, or None. The matcher says
    whether a repository path is vendored upstream material; a malformed declaration declares nothing."""
    if not hasattr(ctx, "_vendored"):
        value = ctx.project.get("vendored") if isinstance(ctx.project, dict) else None
        block = repo_render.vendored_block(value) if repo_render is not None else None
        ctx._vendored = None
        if block:  # one matcher, shared with the renderer, the lock and the overlay (repo_render.is_vendored_path)
            ctx._vendored = (block["reason"], lambda path: repo_render.is_vendored_path(block, path))
    return ctx._vendored


def is_vendored(ctx, path):
    declared = vendored(ctx)
    return bool(declared and declared[1](path))


def demote_vendored_findings(check):
    """S01/S02 findings whose every evidence path is vendored upstream material become named exceptions carrying the
    declared reason, not failures (TTN orchestrator ruling, 2026-12-03). MAP.md (S13) is still required."""
    declared = vendored(check.ctx)
    if not declared:
        return
    for row, paths in zip(check.results, check.raw_paths):
        if row["status"] in ("fail", "unknown") and paths and all(declared[1](p) for p in paths):
            row["status"] = "info"
            row["observed"] = "named exception (vendored upstream): " + declared[0] + " | " + row["observed"]


def demote_records_findings(check):
    """S01 findings (fail or unknown) in files inside a records area become report-only warn rows, as S15's are:
    those files are history, never a reason to fail (TTN orchestrator ruling, 2026-12-02, OI-20261203-dec2-23)."""
    areas = records_area_list(check.ctx)
    for row, paths in zip(check.results, check.raw_paths):
        # the row belongs to the file it was found in (its first evidence path), not to what that file points at
        if row["status"] in ("fail", "unknown") and paths and any(
                paths[0] == area or paths[0].startswith(area + "/") for area in areas):
            row["status"] = "warn"
            row["observed"] = RECORDS_WARNING + row["observed"]


# Templates hold links that resolve in the repo they are copied to, not here (ttn orchestrator dec 3rd's ruling, 2026-12-04).
# The overlay templates are the exception: check_links resolves their links where the render puts them (OVERLAY_TEMPLATES,
# ttn orchestrator dec 7th's ruling), so a link the render would not create still fails; any other template is skipped.
TEMPLATES = "docs/ai3/standard/templates/"


def s01_skips(path):
    """True for a template whose links only resolve in the repo it is copied to (not an overlay template)."""
    return path.startswith(TEMPLATES) and not path.startswith(OVERLAY_TEMPLATES)


def check_s01(check):
    ctx = check.ctx
    spellings = {}
    anchor_cache = {}
    for path in sorted(ctx.index):
        if not is_relative_path(path):
            check.fail("indexed path contains a Windows-unsafe component", path)
            continue
        for parent in (*reversed(PurePosixPath(path).parents), PurePosixPath(path)):
            name = parent.as_posix()
            prior = spellings.setdefault(name.casefold(), name)
            if prior != name:
                check.fail("indexed path or parent differs only by casing", prior, name)
        if path.startswith("docs/") and path.lower().endswith(".md") and not s01_skips(path):
            body = check.read(path)
            if body is not None:
                check_links(check, path, body, anchor_cache)
    if ctx.project_error or not ctx.project.get("delivery_profile"):
        check.unknown("delivery profile or project declaration is unavailable", PROJECT)
    optional = ctx.project.get("required_indexes", [])
    if not isinstance(optional, list) or not all(is_relative_path(item) for item in optional):
        check.fail("declared indexes have unsafe or invalid paths", PROJECT)
        optional = []
    for path in sorted(set(OVERLAY) | set(optional)):
        if path not in ctx.index:
            check.fail("standard overlay path is absent from the tracked index", path)
        elif any(meta[0] not in {"100644", "100755"} or meta[2] != "0" for meta in ctx.index[path]):
            check.fail("standard overlay path is not a regular stage-zero file", path)
    demote_records_findings(check)
    demote_vendored_findings(check)
    check_release(check)


AGENT_ROUTES = (
    "docs/index.md", "docs/owner.md", "docs/actions.md", "docs/rules/index.md",
    ACCEPTANCE, "docs/reference/catalog.md", RECORDS_GUIDE,
)
FIRST_RULE_LINES = (
    r"tools[/]repo[.]py\s+list", r"tools[/]repo[.]py\s+check\s+--offline",
    r"board\s+source", r"generate.+check", r"active\s+pr\s+line",
    r"settings\s+files", r"owner\s+console", r"secret\s+values",
    r"destructive\s+changes", r"first-action\s+rules",
)
INSTRUCTIONS = {"AGENTS.md", "AGENTS.override.md", "CLAUDE.md", "GEMINI.md", "CODEX.md"}
PINNED_OUTPUTS = {"AGENTS.md", "CLAUDE.md", "GEMINI.md", "CODEX.md", "ops/standard/BASELINE.md"}
# The CODEX.md pointer bytes are spelled once, in repo_render.CODEX_POINTER (owner, 2026-12-05: CODEX.md joins GEMINI.md).
CODEX_POINTER = getattr(repo_render, "CODEX_POINTER", None)


def agents_routes_to_claude(ctx):
    """True when AGENTS.md names CLAUDE.md in its first 15 prose lines, so a reader of AGENTS.md reaches the CLAUDE.md
    kept by design (the route condition of the TTN orchestrator ruling, 2026-12-03, now one S02 check of its own)."""
    try:
        reading = read_cached(ctx.text("AGENTS.md"))
        head = "\n".join(text for text, at in zip(reading.visible_text, reading.visible_at) if at <= 15)
    except Unavailable:
        return False
    return re.search(r"(?<![\w/.-])CLAUDE\.md\b", head) is not None


ROOT_RULES_REF = "origin/main:CLAUDE.md"


def root_rules_regressions(check):
    """Under the CLAUDE.md exception the file is accepted with no byte comparison, so a copy with rules deleted would
    pass. Warn (non-fatal) for each non-blank line of origin/main:CLAUDE.md that the local file no longer has; a line
    set, not byte equality, so adding rules stays green. No origin/main ref (offline, fixture repos): one info line."""
    try:
        base = decode(git_output(check.ctx.root, "show", ROOT_RULES_REF)).replace("\r\n", "\n")
    except Unavailable:
        check.emit("info", "CLAUDE.md rule-loss comparison skipped: no " + ROOT_RULES_REF + " ref", "CLAUDE.md")
        return
    local = check.read("CLAUDE.md")
    if local is None:
        return
    have = set(local.replace("\r\n", "\n").split("\n"))
    for number, line in enumerate(base.split("\n"), 1):
        if line.strip() and line not in have:
            check.emit("warn", f"CLAUDE.md lacks line {number} of {ROOT_RULES_REF}: {line.strip()[:80]}", "CLAUDE.md")


def check_root_instructions(check):
    ctx = check.ctx
    for path, expected in (("CLAUDE.md", (b"@AGENTS.md\n",)),
                           ("GEMINI.md", (b"@./AGENTS.md\n",))):
        if is_vendored(ctx, path):
            continue  # vendored upstream material: no router shim is required
        observed = check.read(path, "bytes")
        if observed is not None and observed not in expected:
            if path == "CLAUDE.md" and claude_md_exception(ctx):  # its named line comes with the release rows
                if not agents_routes_to_claude(ctx):
                    check.fail("CLAUDE.md is kept by design but AGENTS.md does not route to it in its first lines",
                               "AGENTS.md", path)
                root_rules_regressions(check)
            else:
                check.fail("root instruction pointer has extra or different bytes", path)
    if not is_vendored(ctx, "CODEX.md"):
        if "CODEX.md" not in ctx.index:
            check.fail("root CODEX.md pointer is missing", "CODEX.md")
        else:
            observed = check.read("CODEX.md", "bytes")
            if CODEX_POINTER is None:
                check.unknown("CODEX.md pointer bytes unavailable: repo_render.py did not load", "CODEX.md")
            elif observed is not None and observed != CODEX_POINTER:
                check.fail("root CODEX.md pointer has extra or different bytes", "CODEX.md")
    body = None if is_vendored(ctx, "AGENTS.md") else check.read("AGENTS.md")
    if body is not None:
        content = "\n".join(read_cached(body).visible_text)
        anchors = {}
        check_links(check, "AGENTS.md", body, anchors)
        routes, _complete = route_targets(check, "AGENTS.md", body, anchors)
        for path in AGENT_ROUTES:
            if path not in routes:
                check.fail("root instructions omit a required route", "AGENTS.md", path)
        for number, pattern in enumerate(FIRST_RULE_LINES, 1):
            if not re.search(pattern, content, re.I):
                check.fail(f"root instructions omit first-action requirement {number}", "AGENTS.md")
        if "{{" in content or re.search(r"(?m)^\s*!\[", content):
            check.fail("root instructions have unresolved template placeholders or image-only routes", "AGENTS.md")
        if ctx.project_id != "unknown" and not re.search(r"\bProject ID\s+\x60?" + re.escape(ctx.project_id) + r"(?![\w-])", content, re.I):
            check.fail("root instructions do not identify the declared project", "AGENTS.md", PROJECT)
        if len(content.splitlines()) > 40:
            check.emit("pass", "root instruction line budget exceeded (advisory)", "AGENTS.md")


def check_instruction_scopes(check):
    ctx = check.ctx
    scopes = ctx.project.get("component_scopes")
    registered = set()
    if scopes is None or ctx.project_error:
        check.unknown("declared component scopes are unavailable", PROJECT)
    elif isinstance(scopes, list):
        for scope in scopes:
            path = scope.get("path") if isinstance(scope, dict) else scope
            if is_relative_path(path):
                registered.add(path)
            else:
                check.fail("component scope is invalid or outside the checkout", PROJECT)
    else:
        check.fail("component scopes must be a list of checkout paths", PROJECT)
    folded = {p.casefold() for p in ctx.index}
    for path in sorted(ctx.index):
        name = PurePosixPath(path).name
        parent = posixpath.dirname(path)
        canonical = next((n for n in INSTRUCTIONS if n.casefold() == name.casefold()), None)
        if canonical and canonical != name:
            check.fail("Windows instruction lookup resolves a noncanonical spelling of " + canonical, path)
        if not canonical:
            continue
        if (parent and scopes is not None and parent not in registered) or (not parent and canonical == "AGENTS.override.md"):
            check.fail("instruction override or nested entry is outside a declared scope", path)
        client = {"CLAUDE.md": "Claude (TTN and Dev profiles)", "GEMINI.md": "Gemini", "CODEX.md": "Codex (pointer to AGENTS.md)"}.get(canonical, "Codex")
        override = posixpath.join(parent, "AGENTS.override.md").casefold()
        shadowed = canonical == "AGENTS.md" and override in folded
        entry = "superseded by AGENTS.override.md" if shadowed else "effective checkout entry"
        scope = "component scope" if parent else "root scope"
        check.emit("info", f"{client}: {canonical} is {entry} at {scope}", path)


def check_instruction_pins(check):
    ctx = check.ctx
    check_release(check)
    pin = check.read(LOCK, "json") if LOCK in ctx.index else None
    if pin is not None:
        if not isinstance(pin.get("source_commit"), str) or not SHA.fullmatch(pin["source_commit"]):
            check.fail("lock file has no full source commit", LOCK)
        if not pin.get("renderer_revision") or not pin.get("schema_version"):
            check.fail("lock file does not bind both renderer and schema revisions", LOCK)
        digests = pin.get("digests")
        if not isinstance(digests, dict) or not {p for p in PINNED_OUTPUTS if not is_vendored(ctx, p)} <= digests.keys():
            check.fail("lock file does not pin all required instruction outputs", LOCK)
        if isinstance(digests, dict):
            for path, digest in sorted(digests.items()):
                if not is_relative_path(path) or not isinstance(digest, str) or not DIGEST.fullmatch(digest):
                    check.fail("lock file has an unsafe target or invalid digest", LOCK)
                    continue
                if path == "CLAUDE.md" and claude_md_exception(ctx):
                    continue  # kept by design: the lock pins the render's digest, the release rows excuse its drift
                if is_vendored(ctx, path):
                    continue  # vendored upstream material is not ours to pin
                data = check.read(path, "bytes")
                if data is not None and hashlib.sha256(data).hexdigest() != digest:
                    check.fail("tracked instruction output differs from its pinned digest", LOCK, path)
    if ctx.project_id == "ttn-dev-main" or STANDARD_DOC in ctx.index:
        migration = check.read(MIGRATION)
        if migration is not None and not all(re.search(pattern, migration, re.I) for pattern in
                                              (r"\bcommit\b", r"\bdigest\b|\bsha-?256\b", r"\blines?\b",
                                               r"\bdestination\b", r"\bread[- ]back\b")):
            check.fail("TTN migration map lacks source, destination or read-back evidence", MIGRATION)


def check_s02(check):
    check_root_instructions(check)
    check_instruction_scopes(check)
    check_instruction_pins(check)
    demote_records_findings(check)  # a dated record named like agents.md is history, not a stray entry file
    demote_vendored_findings(check)


ACTION_ID = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*\Z")


def action_rows(manifest):
    rows = manifest.get("actions")
    if not isinstance(rows, list):
        raise Unavailable("action manifest must declare an actions list")
    return rows


def action_declaration(row):
    if not isinstance(row, dict) or not isinstance(row.get("id"), str) or not ACTION_ID.fullmatch(row["id"]):
        raise Unavailable("action has an invalid ID")
    cwd = row.get("cwd", row.get("working_directory"))
    if cwd != "." and not is_relative_path(cwd):
        raise Unavailable("action working directory must be checkout-relative")
    argv = row.get("command", row.get("argv"))
    if isinstance(argv, str) and argv and not any(c.isspace() for c in argv):
        argv = [argv]
    arguments = row.get("arguments", row.get("args"))
    if arguments is None and "argv" in row:
        arguments = []  # argv already includes the arguments.
    if (not isinstance(argv, list) or not argv or not argv[0]
            or not isinstance(arguments, list)
            or not all(isinstance(part, str) and "\0" not in part for part in argv + arguments)):
        raise Unavailable("action needs a literal command vector and argument list")
    if (not row.get("owner") or not isinstance(row.get("prerequisites"), list)
            or not row.get("effects", row.get("effect"))
            or not row.get("success_check", row.get("success"))):
        raise Unavailable("action lacks owner, prerequisites, effects or success check")
    return cwd, argv + arguments


def action_entry(ctx, cwd, operand, execute):
    entry = posixpath.normpath(posixpath.join(cwd, operand.replace("\\", "/")))
    if not is_relative_path(entry) or entry not in ctx.index:
        raise Unavailable("action entry point is not a tracked checkout file")
    indexed = ctx.bytes(entry)
    path = ctx.root / entry
    if execute:
        if read_bytes(path) != indexed:
            raise Unavailable("action entry point differs from the verified index bytes")
    else:
        info = plain_path(path).lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise Unavailable("action entry point is not an unshared regular file")
    return path


RUNNER_MODULES = frozenset({"pytest", "unittest"})


def interpreter_operand(interpreter, options):
    operands = iter(options)
    if interpreter in {"powershell", "pwsh"}:
        for flag in map(str.lower, operands):
            if flag in {"-file", "-f"}:
                return next(operands, "")
            if flag in {"-executionpolicy", "-version"}:  # both take an operand (ai3/C1a-R15)
                next(operands, None)
            elif flag not in {"-nologo", "-noprofile", "-noninteractive", "-sta", "-mta", "-help"}:
                raise Unavailable("interpreter command entry point is unavailable for offline validation")
    elif interpreter in {"python", "python3", "py", "node", "bash", "sh", "ruby", "cmd"}:
        python = interpreter in {"python", "python3", "py"}
        for arg in operands:
            if python and arg == "-m":
                # a test runner module has no script file to find; any other module stays unavailable (ttn orchestrator dec 3rd's ruling, 2026-12-04)
                if next(operands, "") in RUNNER_MODULES:
                    return None
                raise Unavailable("interpreter module or command entry point is unavailable for offline validation")
            if python and arg in {"-W", "-X", "--check-hash-based-pycs"}:
                next(operands, None)
            elif arg == "--":
                return next(operands, "")
            elif not arg.startswith("-"):
                return arg
            elif arg not in {"-h", "--help", "-v", "-V", "--version"} and not (
                python and re.fullmatch(r"-(?:[bBdEIOPRqsSuvVx]+|[WX].+|3(?:\.\d+)?)", arg)
                or interpreter in {"bash", "sh"} and re.fullmatch(r"-[enux]+", arg)
            ):
                raise Unavailable("interpreter module or command entry point is unavailable for offline validation")
    return None


def action_target(ctx, cwd, argv, *, execute=False):
    path = ctx.root if cwd == "." else ctx.root / cwd
    try:
        if cwd != "." and not any(name.startswith(cwd + "/") for name in ctx.index):
            raise Unavailable("action working directory is absent from the index")
        if execute and not plain_path(path).is_dir():
            raise Unavailable("action working directory is not a directory")
        executable = argv[0]
        if "/" in executable or "\\" in executable or PureWindowsPath(executable).drive:
            executable = str(action_entry(ctx, cwd, executable, execute))
        else:
            if not ACTION_ID.fullmatch(executable):
                raise Unavailable("action launcher must name one executable")
            trusted_dirs = child_env()["PATH"].split(os.pathsep)
            if executable.lower() in {"python", "python3", "python.exe"}:
                executable = sys.executable
            else:
                executable = shutil.which(executable, path=os.pathsep.join(trusted_dirs))
                if executable and Path(executable).parent not in map(Path, trusted_dirs):
                    executable = None
            if executable is None:
                raise Unavailable("action launcher is unavailable on this host")
        if os.name == "nt" and Path(executable).suffix.casefold() in {".bat", ".cmd"}:
            raise Unavailable("Windows batch actions must explicitly declare their interpreter")
        script = interpreter_operand(PureWindowsPath(argv[0]).stem.lower(), argv[1:])
        if script is not None:
            action_entry(ctx, cwd, script, execute)
        return path, [executable, *argv[1:]]
    except OSError as exc:
        raise Unavailable("action working directory or entry point is unavailable") from exc


def check_actions(check):
    manifest = check.read(ACTIONS, "json")
    if manifest is None:
        return
    try:
        rows = action_rows(manifest)
    except Unavailable as exc:
        check.fail(str(exc), ACTIONS)
        return
    seen = set()
    for row in rows:
        try:
            cwd, argv = action_declaration(row)
        except Unavailable as exc:
            check.fail(str(exc), ACTIONS)
            continue
        if row["id"] in seen:
            check.fail("action ID is repeated", ACTIONS)
        seen.add(row["id"])
        try:
            action_target(check.ctx, cwd, argv)
        except Unavailable as exc:
            if "unavailable" in str(exc):
                check.unknown(str(exc), ACTIONS)
            else:
                check.fail(str(exc), ACTIONS)


def check_catalog(check):
    ctx = check.ctx
    catalog = check.read(CATALOG, "json")
    if catalog is None:
        return
    entries = catalog.get("entries")
    if not isinstance(entries, list):
        check.fail("catalog needs an entries list", CATALOG)
        return
    seen = set()
    for row in entries:
        if not isinstance(row, dict) or not all(row.get(field) for field in ("id", "kind", "source", "trigger", "scope")):
            check.fail("catalog capability lacks an ID, kind, source, trigger or scope", CATALOG)
            continue
        if not isinstance(row["id"], str) or row["id"] in seen:
            check.fail("catalog capability ID is invalid or repeated", CATALOG)
            continue
        seen.add(row["id"])
        source = row["source"]
        path = source.get("path") if isinstance(source, dict) else source
        if not is_relative_path(path):
            check.unknown("catalog source is not a checkout path verifiable offline", CATALOG)
        else:
            try:
                link_target(ctx, path, "")
            except Unavailable:
                check.fail("catalog source does not resolve to a tracked path", CATALOG, path)
        if row["kind"] not in ("hook", "mod"):
            continue
        active = row.get("status") in ("active", "verified-active") or row.get("active") is True
        if row.get("activation") != "owner-console":
            check.fail("hook or mod lacks the owner-console activation route", CATALOG)
        receipt = row.get("receipt", row.get("receipt_route"))
        if active and (not is_relative_path(receipt) or not receipt.startswith(PUT_LIVE_RECEIPTS)):
            check.fail("active hook or mod lacks a scoped activation receipt route", CATALOG)
        elif active:
            try:
                data = decode(ctx.authority_bytes(receipt))
                # C1b: installed activation requires independent account and release read-back.
                try:
                    proof = json_object(data.encode())
                except Unavailable:
                    proof = {}
                if not proof:
                    proof = {key: case_value(data, label) for key, label in (
                        ("id", r"(?:component|capability)(?:[ _-]+id)?"), ("account", "account"),
                        ("digest", r"(?:release[ _-]+)?(?:digest|sha256|revision)"))}
                fields = {"id": row["id"], "account": row.get("account"),
                          "digest": row.get("digest") or row.get("revision")}
                if any(not value or not proof.get(key) for key, value in fields.items()):
                    check.unknown("activation receipt lacks component, account or revision evidence", CATALOG, receipt)
                elif any(proof[k] != value for k, value in fields.items()):
                    check.fail("activation receipt disagrees with the declared component, account or digest", CATALOG, receipt)
            except Unavailable:
                check.unknown("claimed activation receipt is unavailable", CATALOG, receipt)


def registry_projects(context):
    projects = context.registry().get("projects")
    if not isinstance(projects, dict) or not projects:
        raise Unavailable("project registry has no project bindings")
    return projects


def check_sister_rows(check, rendered):
    ctx = check.ctx
    try:
        project = registered_candidate(ctx)
        if not isinstance(project, dict):
            raise Unavailable("project has no registered sister authority")
        edges = project.get("sister_projects", [])
        shareable = ctx.project.get("sister_projects", [])
        if not isinstance(edges, list) or not isinstance(shareable, list):
            raise Unavailable("sister authority has invalid relationship data")
        registered = {(edge["project_id"], edge["relationship"]) for edge in edges if isinstance(edge, dict)}
        desired = {(edge["project_id"], edge["relationship"]) for edge in shareable if isinstance(edge, dict)}
        if len(registered) != len(edges) or len(desired) != len(shareable):
            raise Unavailable("sister authority has incomplete or repeated edges")
        if not desired <= registered:
            check.fail("project shares an unregistered sister relationship", REGISTRY, PROJECT)
    except (Unavailable, KeyError, TypeError) as exc:
        check.unknown("registered sister relationships cannot be observed", REGISTRY)
        return
    table = []
    empty = 0
    stray = 0
    reading = read_cached(rendered)
    for line in reading.visible_text:
        # A sister project written as a bullet outside the table: only "same repo" bullets (in-repo projects) may sit
        # there, so a bullet naming a project ID that does not say so is an unchecked sister row (review 16, F7).
        if not line.lstrip().startswith("|") and re.match(r"\s*[-*]\s+.*\([a-z0-9]+(?:-[a-z0-9]+)*\)", line) \
                and "same repo" not in line.lower():
            stray += 1
    for rows in reading.tables:
        # only the table headed "Sister project" holds sister rows; other catalog tables (e.g. agents) do not
        if not rows or rows[0][0].strip("\x60").casefold() != "sister project":
            continue
        for row in rows[1:]:
            cells = [cell.strip("\x60") for cell in row]
            if len(cells) < 3:
                continue
            if cells[0] == "No registered sister projects visible to this audience":
                empty += 1
            elif ID.fullmatch(cells[1]) and cells[2]:
                table.append((cells[1], cells[2]))
    if stray or len(table) != len(set(table)) or set(table) != desired or empty != int(not desired):
        check.fail("rendered sister rows differ from the approved visible relationships", "docs/reference/catalog.md", REGISTRY)


def render_action_shim(root=None):
    """The run-time shim: it finds tools/repo.py beside itself, so no host path is stored (root is ignored)."""
    return """# Runs tools/repo.py from this folder; no host path is stored in this file.
$launcher = Get-Command py.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $launcher) {
    [Console]::Error.WriteLine('Python launcher py.exe is unavailable.')
    exit 2
}

& $launcher.Source -3 -I (Join-Path $PSScriptRoot 'repo.py') @args
exit $LASTEXITCODE
"""


def render_literal_shim(root):
    """The older literal-path shim (TTN's own main checkout, for the delete guard); still accepted by the check."""
    target =str(root / "tools" / "repo.py").replace("'", "''")
    shim = str(root / "tools" / "repo.ps1").replace("'", "''")
    return f"""# TTN installs this literal runner in its main checkout to satisfy the delete guard.
if ($MyInvocation.MyCommand.Path -ne '{shim}') {{
    [Console]::Error.WriteLine('This shim belongs to the main TTN checkout. Run local tools/repo.py directly from this worktree.')
    exit 2
}}

$launcher = Get-Command py.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $launcher) {{
    [Console]::Error.WriteLine('Python launcher py.exe is unavailable.')
    exit 2
}}

& $launcher.Source -3 -I '{target}' @args
exit $LASTEXITCODE
"""


def check_action_shim(check):
    body = check.read("tools/repo.ps1")
    if body is None:
        return
    body = body.replace("\r\n", "\n")
    if body == render_action_shim():
        return
    invocation = re.search(r"(?m)^& \$launcher\.Source -3 -I '((?:[^'\r\n]|'')+)' @args$", body)
    target = Path(invocation[1].replace("''", "'")) if invocation else None
    if not target or not target.is_absolute() or body != render_literal_shim(target.parent.parent):
        check.fail("shim differs from its approved literal rendering", "tools/repo.ps1")
        return
    try:
        registered_candidate(check.ctx)
        host = check.ctx.workspaces()["projects"][binding_project(check.ctx)]
        observed = path_key(check.ctx.root)
        clones = set()
        for row in host["checkouts"]:
            clone = local_binding(row["main_clone"], check.ctx.ttn_root)
            paths = [clone, local_binding(row["path"], check.ctx.ttn_root)]
            paths.extend(local_binding(path, check.ctx.ttn_root) for path in row.get("worktrees", []))
            if observed in {path_key(path) for path in paths}:
                clones.add(clone)
        if not clones:
            raise Unavailable("literal shim location lacks an approved checkout binding")
        if not any(body == render_literal_shim(clone) for clone in clones):
            check.fail("shim differs from the registered main checkout rendering", "tools/repo.ps1", "workspaces.json")
    except (Unavailable, KeyError, TypeError):
        check.unknown("cannot verify the shim target against a trusted checkout binding", "tools/repo.ps1")


ROLES = {"operations"}  # ops/project.json "role": absent means a project, app or deliverable


def project_role(ctx):
    role = ctx.project.get("role")
    return role if isinstance(role, str) else None


def check_s03(check):
    if "role" in check.ctx.project and project_role(check.ctx) not in ROLES:
        check.fail("ops/project.json role must be absent (a project) or \"operations\"", PROJECT)
    if not is_vendored(check.ctx, "AGENTS.md"):  # vendored root instructions carry no router shim
        check_action_shim(check)
    try:
        agents = check.ctx.text("AGENTS.md")
    except Unavailable:
        agents = ""  # a missing or unreadable file is reported by the rules that need it
    reading = read_cached(agents)
    pending = re.search(r"(?m)^- Board source: pending \(([^)\r\n]+)\)\.", "\n".join(reading.visible_text))
    if pending:  # the registry names no board yet: a named UNKNOWN, never a pass and never a failure
        check.unknown("named: board pending (" + pending[1] + ")", "AGENTS.md")
    elif not reading.complete:  # no negative claim from a partial reading: the stop is this rule's own UNKNOWN
        check.unknown(stop_text(reading), "AGENTS.md")
    index = check.read("docs/index.md")
    if index is not None:
        anchors = {}
        check_links(check, "docs/index.md", index, anchors)
        routes, _complete = route_targets(check, "docs/index.md", index, anchors)
        if not {path for path in routes if path.lower().endswith(".md") and path != "docs/index.md"}:
            check.fail("docs index has no tracked guide routes", "docs/index.md")
    for guide in ("docs/actions.md", RECORDS_GUIDE, "docs/rules/index.md"):
        body = check.read(guide)
        if body is not None:
            check_links(check, guide, body)
    check_owner_page(check)
    check_actions(check)
    check_catalog(check)
    rendered = check.read("docs/reference/catalog.md")
    if rendered is not None:
        check_links(check, "docs/reference/catalog.md", rendered)
        check_sister_rows(check, rendered)


def intentional_ignores(check):
    """Reasons for the ignore entries ops/project.json declares as intentional ("intentional_ignores": [{"pattern",
    "reason"}]): only a pattern that really is a line of an indexed .gitignore counts, so a declaration cannot
    excuse an ignore the repository does not have."""
    declared = check.ctx.project.get("intentional_ignores")
    if not isinstance(declared, list):
        return []
    lines = set()
    for path in (p for p in check.ctx.index if posixpath.basename(p) == ".gitignore"):
        try:
            lines.update(line.strip() for line in check.ctx.text(path).splitlines())
        except Unavailable:
            continue
    return [item["reason"] for item in declared if isinstance(item, dict) and isinstance(item.get("pattern"), str)
            and isinstance(item.get("reason"), str) and item["pattern"].strip() in lines]


def ignore_probe(check, policy_root, path, expected, excused=(), why=None):
    result = git(policy_root, "check-ignore", "--no-index", "-q", "--", path)
    if result.returncode not in (0, 1):
        check.unknown("Git ignore probe returned no decision", ".gitignore", path)
    elif (result.returncode == 0) != expected:
        if excused:
            check.emit("info", "named exception (intentional ignore): " + "; ".join(excused), ".gitignore", path)
        else:
            check.fail(why or ("private probe is addable" if expected else "canonical new brief is ignored"), ".gitignore", path)


def check_record_pair(check, job, files, spelling=RECORDS):
    # files hold canonical-prefix names; spelling is the prefix case the index actually uses for them.
    task = RECORDS + job + "/task.json"
    brief = RECORDS + job + "/brief.md"
    if task not in files:
        history = getattr(check, "history", {})
        # A legacy-history entry names the job folder or, for a job under a date level, the DATE folder (ai3/C22).
        listed = history.get(("S04", RECORDS + job)) or (history.get(("S04", RECORDS + job.split("/", 1)[0])) if "/" in job else None)
        if listed:  # a named legacy-history entry: a warning that names the list, never a pass
            check.emit("warn", "recording status is unavailable without a task or independent receipt" + history_note(listed), task)
            return
        # C1b: historical material alone cannot identify an independently recorded task.
        check.unknown("recording status is unavailable without a task or independent receipt", task)
        return
    data = check.read(spelling + task[len(RECORDS):], "json")
    if data is None:
        return
    if data.get("job_id", job.rsplit("/", 1)[-1]) != job.rsplit("/", 1)[-1]:  # a job under a date level names itself by its folder
        check.fail("indexed task ID disagrees with its canonical directory", task)
    status = data.get("status")
    if status in ("recorded", "published"):
        if brief not in files:
            check.fail("accepted record lacks its indexed brief", task, brief)
        # C1b: the recording commit and file digests come from an independent receipt.
        check.unknown("independent TTN recording receipt awaits verification", task)
    elif status in ("pending in outbox", "pending"):
        # C1b: verify the request, payload and target against the recoverable host bundle.
        check.unknown("independent outbox recovery evidence awaits verification", task)
    elif {"recording", "recording_commit", "recorded_commit", "recording_sha"} & data.keys():
        check.fail("indexed recording claim has a missing or unrecognized status", task)


def scratch_reason(exc):
    return f" ({exc})" if isinstance(exc, Unavailable) and str(exc) else ""


def ignore_scratch(root, given=None):
    """The folder the ignore-policy scratch repository is made in: the OS temp folder, or `given` (--scratch-dir)."""
    if given is not None:
        return named_scratch(root, given)
    # tempfile.gettempdir() can write a probe before returning its selected directory.
    configured = tempfile.tempdir or next((os.environ[k] for k in ("TMPDIR", "TEMP", "TMP") if os.getenv(k)), None)
    path = os.fsdecode(configured or (Path.home().joinpath("App" + "Data", "Local", "Temp") if os.name == "nt" else "/tmp"))
    if not Path(path).is_absolute():
        raise Unavailable("ignore policy scratch requires an absolute path")
    scratch = host_path(path, root)
    if scratch.is_relative_to(root):
        raise Unavailable("ignore policy scratch must be outside the audited checkout")
    return scratch


def named_scratch(root, given):
    """--scratch-dir: an absolute, existing, plain directory (no link, junction or reparse point) that is outside the audited
    checkout's working tree or inside that repository's git directory; anything else is Unavailable with the reason."""
    path = Path(os.fspath(given))
    if not path.is_absolute():
        raise Unavailable("scratch directory must be an absolute path")
    try:
        info = path.lstat()
    except OSError as exc:
        raise Unavailable("scratch directory must be an existing directory") from exc
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & REPARSE:
        raise Unavailable("scratch directory is a link or reparse point")
    if not stat.S_ISDIR(info.st_mode):
        raise Unavailable("scratch directory must be an existing directory")
    try:
        real, tree = path.resolve(strict=True), Path(root).resolve(strict=True)
    except OSError as exc:
        raise Unavailable("scratch directory must be an existing directory") from exc
    if real.is_relative_to(tree):
        git_dir = decode(git_output(root, "rev-parse", "--absolute-git-dir")).strip()
        if not git_dir or not real.is_relative_to(Path(git_dir).resolve()):
            raise Unavailable("scratch directory must be outside the audited checkout or inside its git directory")
    return real


@contextmanager
def ignore_policy(check):
    """A scratch repository holding only the indexed .gitignore files: (its root, the folders that hold one)."""
    ctx = check.ctx
    with tempfile.TemporaryDirectory(prefix="repo-ignore-", dir=ignore_scratch(ctx.root, getattr(ctx, "scratch_dir", None))) as folder:
        policy_root = Path(folder)
        fixture_git(policy_root, "init", "-q")
        policy_dirs = set()
        for path in (p for p in ctx.index if posixpath.basename(p) == ".gitignore"):
            if not is_relative_path(path) or any(p.casefold() in {".git", "git~1", ".git~1"} for p in path.split("/")):
                check.fail("unsafe ignore-file path in index", path)
                continue
            raw = check.read(path, "bytes")
            if raw is not None:
                fixture_write(policy_root, path, raw)
                if "/" in path:
                    policy_dirs.add(posixpath.dirname(path))
        yield policy_root, policy_dirs


def check_ignore_policy(check):
    with ignore_policy(check) as (policy_root, policy_dirs):
        for parent in sorted(policy_dirs):
            ignore_probe(check, policy_root, parent + "/codex-tasks-private/x", True)
        for path in (*PRIVATE_PROBES, "a/b/c/codex-tasks-private/x", ".env", "a/.env.local",
                     "a/secrets/x", ".ops-local/x", ".claude/worktrees/x", ".claude-ttn/worktrees/x"):
            ignore_probe(check, policy_root, path, True)
        if project_role(check.ctx) == "operations":
            ignore_probe(check, policy_root, CANONICAL_PROBE, False, intentional_ignores(check))
        else:  # OI-20261203-dec2-31: an app repo keeps no ledger; its briefs live in ttn-dev-main ledger/<project-id>/codex-tasks/
            ignore_probe(check, policy_root, LEDGER_PROBE, True,
                         why="ledger/ is not ignored; Codex briefs of this repo live in ttn-dev-main ledger/<project-id>/codex-tasks/")


# Obvious placeholders are not secrets (ttn orchestrator dec 7th's ruling, 2026-12-06): empty, `<...>`, changeme, xxx,
# lowercase your-...-key words, and the upper-case MY_.../YOUR_... names (letters only, so a token with digits fails);
# with main's forms (split of #75): placeholder, empty, MY.../MY_KEY..., and lowercase my-<key word> names.
ENV_PLACEHOLDER = re.compile(r"<[^<>]*>|(?i:change-?me)|your[-_ ](?:[a-z]+[-_ ])*(?:key|token|secret|password|value|here)"
                             r"|\.\.\.|[xX]{3,}|\*{3,}|placeholder|empty"
                             r"|(?:MY|YOUR)(?:_[A-Z]{1,20})*(?:_?\.\.\.)?"
                             r"|my[-_](?:api[-_]?key|key|token|value|username|user|email|id|url|host)(?:[-_]?\.\.\.)?"
                             r"|my(?:[-_]?\.\.\.)")


def env_example_state(raw):
    """ok when every non-comment line is KEY= with an empty value or a placeholder (ENV_PLACEHOLDER); real when any
    value looks real; unreadable otherwise. A value is never returned or printed."""
    if raw is None:
        return "unreadable"
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return "unreadable"
    state = "ok"
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = re.sub(r"^export\s+", "", line).partition("=")
        if not sep or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]*", key.strip()):
            state = "unreadable" if state == "ok" else state
            continue
        value = re.sub(r"\s+#.*\Z", "", value.strip()).strip().strip("\"'").strip()
        if value and not ENV_PLACEHOLDER.fullmatch(value):
            return "real"
    return state


def ledger_cutover(ctx):
    """(sha, why): the AI 3.0 cutover commit (ops/project.json `ai3_cutover`, else the commit that first added the lock),
    or (None, reason) when none can be found. A declared `ai3_cutover` that is not a commit fails closed."""
    declared = ctx.project.get("ai3_cutover")
    try:
        if declared is not None:
            if isinstance(declared, str) and re.fullmatch(r"[0-9a-fA-F]{7,40}", declared):
                result = git(ctx.root, "rev-parse", "--verify", "--quiet", declared + "^{commit}")
                if not result.returncode and result.stdout.strip():
                    chosen = decode(result.stdout).strip()
                    first = decode(git_output(ctx.root, "log", "--diff-filter=A", "--format=%H", "--reverse", "--", LOCK)).split()
                    if first and git(ctx.root, "merge-base", "--is-ancestor", chosen, first[0]).returncode:
                        return None, f"ai3_cutover {declared} is later than the commit that first added {LOCK}"
                    return chosen, ""
            return None, f"ai3_cutover {declared} is not a commit in this repo"
        found = decode(git_output(ctx.root, "log", "--diff-filter=A", "--format=%H", "--reverse", "--", LOCK)).split()
    except (Unavailable, OSError):
        return None, "no git history to find the cutover"
    return (found[0], "") if found else (None, "no cutover commit found (" + LOCK + " was never added)")


def ledger_history(ctx):
    """(history paths, cutover sha8 or reason): casefolded tracked ledger/ paths that existed at the cutover and were
    never added again after it (a file deleted and re-added after the cutover is new)."""
    sha, why = ledger_cutover(ctx)
    if not sha:
        return set(), why
    try:
        listed = git_output(ctx.root, "ls-tree", "-r", "--name-only", "-z", sha, "--", "ledger/")
        added = git_output(ctx.root, "log", "--diff-filter=A", "--name-only", "-z", "--format=", sha + "..HEAD", "--", "ledger/")
    except Unavailable:
        return set(), "cutover tree is unreadable"
    again = {decode(p).casefold() for p in added.split(b"\0") if p}
    return {decode(p).casefold() for p in listed.split(b"\0") if p} - again, sha[:8]


def check_s04(check):
    ctx = check.ctx
    check.history = legacy_history_state(check)
    try:
        check_ignore_policy(check)
    except (Unavailable, OSError, RuntimeError) as exc:
        check.unknown("independent ignore policy scratch or Git evidence is unavailable" + scratch_reason(exc), ".gitignore")
    guide = check.read(RECORDS_GUIDE)
    if guide is not None and RECORDS not in guide:
        check.fail("records guide omits the canonical Codex task authority", RECORDS_GUIDE)
    records = defaultdict(set)
    operations = project_role(ctx) == "operations"
    history, cutover = ledger_history(ctx) if not operations else (set(), "")
    kept = 0
    for path in ctx.index:
        parts = path.casefold().split("/")
        if not operations and parts[0] == "ledger" and path.casefold() in history:
            kept += 1  # history from before the cutover (OI-20261203-dec2-31, ttn orchestrator dec 7th's ruling)
            continue
        if not operations and parts[0] == "ledger":
            check.fail("ledger/ is tracked in a repo that is not an operations repo; Codex briefs live in ttn-dev-main "
                       "ledger/<project-id>/codex-tasks/ (OI-20261203-dec2-31)"
                       + ("; added after cutover " + cutover if re.fullmatch(r"[0-9a-f]{8}", cutover) else "; " + cutover + ", so any tracked ledger path fails"),
                       path)
            continue
        private = (bool({"codex-tasks-private", "secrets"}.intersection(parts)) or parts[0] == ".ops-local"
                   or parts[:2] in ([".claude", "worktrees"], [".claude-ttn", "worktrees"]))
        if private or any(p == ".env" or p.startswith(".env.") for p in parts):
            if parts[-1] == ".env.example" and not private:
                state = env_example_state(check.read(path, "bytes"))
                if state == "real":
                    check.fail("tracked example holds a value (not value-free)", path)
                elif state != "ok":
                    check.unknown("tracked example cannot be read as KEY= lines", path)
            else:
                check.fail("private path is already tracked", path)
        if under_prefix(path, RECORDS):
            # The prefix is tested before the remainder, so an unsafe remainder is a FAIL here, never a skip.
            if not is_relative_path(path):
                check.fail("record path has an unsafe component", path)
                continue
            if not path.startswith(RECORDS):
                check.fail("record path spells the canonical prefix with non-canonical case", path)
            tail = path[len(RECORDS):].split("/")
            if len(tail) > 2 and is_record_date(tail[0]):
                # ai3/C22: a date level (dev-main's ledger/codex-tasks/<date>/<job>/) is not a job; each job folder under it
                # is judged by the rule a top-level job gets. Direct files in a date folder keep it a job of its own.
                records[path[:len(RECORDS)], tail[0] + "/" + tail[1]].add(RECORDS + path[len(RECORDS):])
            elif len(tail) > 1:
                records[path[:len(RECORDS)], tail[0]].add(RECORDS + path[len(RECORDS):])
    if kept:
        check.emit("info", f"{kept} ledger/ history files from before cutover {cutover}, kept per OI-20261203-dec2-31", "ledger/")
    for (spelling, job), files in sorted(records.items()):
        check_record_pair(check, job, files, spelling)


CASE_FIELDS = {
    "input ID": r"input[ _-]+id",
    "affected field": r"(?:affected[ _-]+)?field",
    "check command": r"(?:executable[ _-]+)?check[ _-]+command|action[ _-]+id",
    "expected result": r"expected[ _-]+result",
}


def case_value(lines, label):
    """The value of one case field, read from the visible lines of a closed-block reading."""
    for line in lines:
        line = line.replace("**", "").replace("__", "").strip()
        named = re.match(r"^(?:[-*]\s+)?(?:" + label + r")\s*:\s*(\S.*)$", line, re.I)
        cell = re.match(r"^\|\s*(?:" + label + r")\s*\|\s*([^|]+)\|", line, re.I)
        match = named or cell
        if match and match[1].strip().strip("\x60").strip():
            return match[1].strip()
    return None


def check_s05(check):
    index = check.read(ACCEPTANCE)
    targets = None
    if index is not None:
        anchors = {}
        check_links(check, ACCEPTANCE, index, anchors)
        targets, _complete = route_targets(check, ACCEPTANCE, index, anchors)
    for path in sorted(check.ctx.index):
        if (not under_prefix(path, CASES) or not path.lower().endswith(".md")
                or PurePosixPath(path).parent.as_posix().casefold() != CASES.rstrip("/").casefold()
                or PurePosixPath(path).name.casefold() == "readme.md"):  # the folder's README explains cases; it is not one
            continue
        if not path.startswith(CASES):
            check.fail("acceptance case path spells the canonical prefix with non-canonical case", path)
        if targets is not None and path not in targets:
            check.fail("acceptance case is not linked by its index", path, ACCEPTANCE)
        body = check.read(path)
        if body is None:
            continue
        visible = read_cached(body).visible_text
        for field, label in CASE_FIELDS.items():
            value = (case_value(visible, label) or "").strip("\x60 ").strip()
            valid = value.casefold() not in {"", "pending", "tbd", "todo", "unknown", "n/a", "none", "..."}
            valid = valid and bool(re.search(r"[A-Za-z0-9]", value)) and not re.search(r"\{\{|^<[^>]+>$|^\[(?:pending|tbd)\]$", value, re.I)
            if field == "input ID":
                valid = valid and bool(re.fullmatch(r"(?:OI|D)[A-Za-z0-9-]*\d[A-Za-z0-9-]*", value))
            if field == "check command" and valid:
                try:
                    tokens = [token.strip("\"'") for token in shlex.split(value, posix=False)]
                except ValueError:
                    tokens = []
                if not tokens:
                    valid = False
                else:
                    try:
                        action = declared_actions(check.ctx).get(value) if len(tokens) == 1 and ACTION_ID.fullmatch(value) else None
                        action_target(check.ctx, *(action or (".", tokens)))
                    except Unavailable as exc:
                        if "unavailable" in str(exc):
                            check.unknown("acceptance check target is unavailable", path)
                        else:
                            valid = False
            if not valid:
                check.fail("acceptance case does not name " + field, path)
        check_links(check, path, body)


def local_binding(value, ttn_root):
    if not isinstance(value, str) or not value.strip():
        raise Unavailable("host binding has an empty path")
    if PureWindowsPath(value).drive.startswith("\\\\") or ".." in PureWindowsPath(value).parts:
        raise Unavailable("external or traversing host binding is unavailable offline")
    profile_prefix = "%USERPROFILE%"
    if value[:len(profile_prefix)].casefold() == profile_prefix.casefold():
        tail = value[len(profile_prefix):]
        if tail and not tail.startswith(("/", "\\")):
            raise Unavailable("host binding has an invalid profile-relative path")
        value = str(ttn_root.parent) + tail
    if os.name != "nt" and PureWindowsPath(value).drive:
        raise Unavailable("Windows host binding cannot be observed on this host")
    path = Path(value)
    if not path.is_absolute():
        path = ttn_root / path
    path = Path(os.path.abspath(path))
    if not path.is_absolute() or path == Path(path.anchor):
        raise Unavailable("host binding is not a directory below the drive root")
    return path


def host_relative(path, ttn_root):
    """A host path as an actionable, machine-independent text: %USERPROFILE%\\... under the profile, else the last two parts."""
    try:
        profile = Path(os.path.abspath(Path(ttn_root).parent))
        target = Path(os.path.abspath(path))
        return "%USERPROFILE%\\" + "\\".join(target.relative_to(profile).parts)
    except (ValueError, OSError, TypeError):
        parts = Path(str(path)).parts[-2:]
        return "<outside profile>\\" + "\\".join(parts)


def host_path(value, ttn_root):
    path = local_binding(value, ttn_root)
    try:
        if not plain_path(path).is_dir():
            raise Unavailable("host binding is not a directory")
        return path.resolve(strict=True)
    except OSError as exc:
        raise Unavailable("host-bound directory is missing or unreadable") from exc


def path_key(path):
    # The standard validates paths for Windows even when fixture tests run elsewhere.
    return str(path).replace("\\", "/").rstrip("/").casefold()


def origin_identity(value, *, allow_slug=True):
    if not isinstance(value, str) or not value:
        return None
    if not allow_slug and re.search(r"[\x00-\x20\x7f\\]", value):
        return None
    value = value.strip()
    if allow_slug and re.fullmatch(r"[^/:@\s]+/[^/:@\s]+", value):
        host, path = "github.com", value
    else:
        ssh = re.fullmatch(r"git@([^:/\s]+):([^/\s]+/[^/\s]+)", value)
        if ssh:
            host, path = ssh.groups()
        else:
            try:
                parsed = urlsplit(value)
                host = parsed.hostname
                port = parsed.port
                if host and port is not None and port != {"https": 443, "ssh": 22}.get(parsed.scheme):
                    host = f"{host}:{port}"
            except ValueError:
                return None
            if not host or parsed.scheme not in ("https", "ssh") or parsed.query or parsed.fragment or parsed.password:
                return None
            if not allow_slug and parsed.username not in ((None, "git") if parsed.scheme == "ssh" else (None,)):
                return None
            path = parsed.path.strip("/")
    path = path.removesuffix(".git")
    return (host.casefold(), path.casefold()) if re.fullmatch(r"[^/:@\s]+/[^/:@\s]+", path) else None


def worktree_paths(root):
    records = decode(git_output(root, "worktree", "list", "--porcelain", "-z")).strip("\0").split("\0\0")
    entries = [row.partition("\0")[0] for row in records]
    if any(not row.startswith("worktree ") for row in entries):
        raise Unavailable("Git worktree inventory has no path")
    return [row.removeprefix("worktree ") for row in entries]


def git_common_dir(root):
    raw = decode(git_output(root, "rev-parse", "--path-format=absolute", "--git-common-dir")).rstrip("\r\n")
    if not Path(raw).is_absolute():
        raise Unavailable("Git common directory is not an absolute path")
    return host_path(raw, root)


def checkout_inventory(check, projects, workspaces):
    ctx = check.ctx
    inventory = []
    for project_id, record in sorted(projects.items()):
        check.subject = {project_id} if isinstance(project_id, str) else set()
        if not isinstance(project_id, str) or not ID.fullmatch(project_id) or not isinstance(record, dict):
            check.unknown("project registry contains an unusable binding", REGISTRY)
            continue
        if isinstance(record.get("archived"), dict):  # a named UNKNOWN, never a failure
            check.unknown(f"{project_id} is archived: its remote is read-only or gone", REGISTRY)
            continue
        host = workspaces.get(project_id)
        rows = host.get("checkouts") if isinstance(host, dict) else None
        remotes = record.get("repos")
        shared = ctx.workspaces().get("shared_checkout")
        if host is None and isinstance(shared, dict) and shared.get(project_id) in workspaces:
            continue  # lives inside another project's repository: that project's bound checkout is its evidence (ttn orchestrator dec 3rd's ruling, 2026-12-04)
        if not isinstance(rows, list) or not isinstance(remotes, list) or not remotes:
            check.unknown("registered project lacks checkout or remote evidence", REGISTRY, "workspaces.json")
            continue
        expected = {origin_identity(repo.get("expected_remote")) for repo in remotes if isinstance(repo, dict)}
        if None in expected or not expected:
            check.unknown("project remote bindings cannot be interpreted", REGISTRY)
            continue
        if not rows:
            check.unknown("registered project has no observed checkout", REGISTRY, "workspaces.json")
        bound = {origin_identity(r.get("remote")) for r in rows if isinstance(r, dict)}
        if expected - bound:
            check.unknown("registered repository has no host binding", REGISTRY, "workspaces.json")
        for row in rows:
            if not isinstance(row, dict):
                check.unknown("host checkout binding is malformed", "workspaces.json")
                continue
            bound_remote = origin_identity(row.get("remote"))
            if bound_remote not in expected:
                check.fail("host checkout lacks an approved remote binding", REGISTRY, "workspaces.json")
                continue
            try:
                checkout = host_path(row.get("path"), ctx.ttn_root)
                clone = host_path(row.get("main_clone", row.get("path")), ctx.ttn_root)
                common = clone / ".git"
                if git_common_dir(clone) != common or (checkout != clone and git_common_dir(checkout) != common):
                    check.fail("declared main clone does not own the checkout's Git common directory", "workspaces.json")
                    continue
            except Unavailable as exc:
                check.unknown(str(exc), "workspaces.json")
                continue
            inventory.append((project_id, checkout, clone, row, expected))
    check.subject = set()  # the whole host
    if set(workspaces) - set(projects):
        check.fail("host workspace has an unregistered project binding", REGISTRY, "workspaces.json")
    return inventory


def checkout_worktrees(check, item, roots):
    project_id, checkout, clone, row, expected = item
    ctx = check.ctx
    check.subject = {project_id}
    try:
        actual_root = discover_root(checkout)
        if path_key(actual_root) != path_key(checkout):
            check.fail("host checkout path is nested inside a different Git root", "workspaces.json")
        origin = origin_identity(decode(git_output(checkout, "config", "--get", "remote.origin.url")).rstrip("\r\n"),
                                 allow_slug=False)
        if origin is None:
            check.unknown("checkout origin is unavailable", REGISTRY, "workspaces.json")
        elif origin not in expected or (row.get("remote") and origin != origin_identity(row["remote"])):
            check.fail("observed checkout origin disagrees with its binding", REGISTRY, "workspaces.json")
    except Unavailable as exc:
        check.unknown(str(exc), "workspaces.json")
    try:
        git_paths = worktree_paths(checkout)
    except Unavailable as exc:
        check.unknown(str(exc), "workspaces.json")
        return set()
    expected_paths = {path_key(clone), path_key(checkout)}
    lexical_paths = set(expected_paths)  # approved paths by name only, for a worktree whose directory is missing (ai3/C1a-R14)
    listed = row.get("worktrees")
    if not isinstance(listed, list):
        check.unknown("host binding does not list expected worktrees", "workspaces.json")
    else:
        for raw in listed:
            try:
                lexical_paths.add(path_key(local_binding(raw, ctx.ttn_root)))
            except Unavailable:
                pass
            try:
                expected_paths.add(path_key(host_path(raw, ctx.ttn_root)))
            except Unavailable as exc:
                check.unknown(str(exc), "workspaces.json")
    observed = set()
    listed_by_git = getattr(check, "git_listed", None)
    if listed_by_git is None:
        listed_by_git = check.git_listed = defaultdict(set)
    for raw in git_paths:
        try:
            listed_by_git[project_id].add(path_key(host_path(raw, ctx.ttn_root)))
        except (Unavailable, ValueError, OSError):
            pass
        if not Path(raw).is_absolute():
            check.unknown("Git worktree inventory includes a non-absolute path", "workspaces.json")
            continue
        try:
            key = path_key(host_path(raw, ctx.ttn_root))
        except Unavailable as exc:
            try:
                unapproved = path_key(local_binding(raw, ctx.ttn_root)) not in lexical_paths
            except Unavailable:
                unapproved = False
            check.unknown(str(exc), "workspaces.json")  # the directory could not be observed: repo mode stays UNKNOWN
            if unapproved:  # and a missing directory does not excuse a worktree no binding approves (host report: FAIL)
                check.subject = set()
                check.fail("Git lists a worktree outside approved host bindings: " + host_relative(raw, ctx.ttn_root),
                           "workspaces.json")
                check.subject = {project_id}
            continue
        if key not in expected_paths:
            check.subject = set()  # host report only (`check --host`): a job or scratch worktree is not this repo's fault
            check.fail("Git lists a worktree outside approved host bindings: " + host_relative(raw, ctx.ttn_root),
                       "workspaces.json")
            check.subject = {project_id}
            continue
        if key in observed:
            check.fail("Git inventory repeats a canonical worktree", "workspaces.json")
        observed.add(key)
        for owner, parent in roots:
            check.subject = {project_id, owner}  # a nested checkout concerns both the nested project and the clone's owner
            if key.startswith(parent + "/") and owner != project_id:
                text = ("Git worktree is nested inside a foreign project clone: " + host_relative(raw, ctx.ttn_root)
                        + " (clone of " + owner + ")")
                entry = getattr(check, "legacy", {}).get(project_id)
                try:
                    listed = entry is not None and path_key(host_path(entry["path"], ctx.ttn_root)) == key
                except Unavailable:
                    listed = False
                if listed:  # a named legacy entry: a warning with its board row, never a pass and never a FAIL
                    check.emit("warn", text + f" [legacy_nested, board row {entry['board_row']}, move ticket "
                               f"{entry['move_ticket']}]", "workspaces.json", REGISTRY)
                else:
                    check.fail(text, "workspaces.json", REGISTRY)
            if key != path_key(clone) and key.startswith(parent + "/") and owner == project_id:
                # ttn orchestrator dec 3rd's ruling, 2026-12-04: Claude Code's own worktrees go in the clone's .claude/worktrees
                allowed = key.startswith(parent + "/.claude/worktrees/") or (
                    owner == "ttn-dev-main" and key.startswith(parent + "/.claude-ttn/worktrees/"))
                if not allowed:
                    check.fail("Git worktree is inside a clone outside the TTN harness exception: "
                               + host_relative(raw, ctx.ttn_root), "workspaces.json")
        check.subject = {project_id}
    if expected_paths - observed:
        check.unknown("a registered checkout or worktree could not be observed in Git", "workspaces.json")
    return observed


LEGACY_NESTED = "ops/registry/legacy-nested.json"
LEGACY_HISTORY = "ops/registry/legacy-history.json"


def gained_since_main(current, root, path, key):
    """Members of `current` that origin/main's committed copy of `path` (list under `key`) does not hold: a shrink-only
    list can lose entries, never gain them. None when the comparison cannot be made (origin/main is not fetched or Git
    failed), so the caller reports UNKNOWN, the module's convention for an unverifiable gate. Empty when origin/main
    resolves but the file is not on it yet (its first commit is reviewed, not compared). Members are hashable keys
    (a path, or a (rule, path) pair)."""
    try:
        git_output(root, "rev-parse", "--verify", "--quiet", "origin/main^{commit}")
    except Unavailable:
        return None
    try:
        raw = git_output(root, "show", "origin/main:" + path)
    except Unavailable:
        try:
            git_output(root, "cat-file", "-e", "origin/main^{commit}")
            if not git_output(root, "ls-tree", "origin/main", "--", path).strip():
                return []  # the file is not on origin/main yet
        except Unavailable:
            pass
        return None
    try:
        base = {item_key(item) for item in json_object(raw).get(key, [])}
    except (Unavailable, KeyError, TypeError):
        return None
    return sorted(current - base)


def repinned_since_main(entries, root, path):
    """(rule, path) keys of `entries` whose `blob` pin is not the pin origin/main holds for that (rule, path); where
    origin/main holds no pin (the list or the entry is new), the pin must equal the blob of that path at origin/main, so a
    waived file edited in the PR cannot be re-pinned to its new blob. A path not on origin/main yet has nothing to compare.
    None when origin/main cannot be read."""
    try:
        git_output(root, "rev-parse", "--verify", "--quiet", "origin/main^{commit}")
    except Unavailable:
        return None
    try:
        held = {item_key(e): e.get("blob") for e in json_object(git_output(root, "show", "origin/main:" + path)).get("entries", [])
                if isinstance(e, dict) and "rule" in e}
    except (Unavailable, KeyError, TypeError):
        held = {}  # no list on origin/main yet: only the file's own blob there can vouch for a pin
    moved = []
    for entry in entries:
        if "blob" not in entry:
            continue
        key = (entry["rule"], entry["path"])
        expected = held.get(key)
        if not expected:
            try:
                expected = decode(git_output(root, "rev-parse", "--verify", "--quiet", "origin/main:" + entry["path"])).strip()
            except Unavailable:
                continue
        if expected and entry["blob"] != expected:
            moved.append(key)
    return sorted(moved)


def item_key(item):
    if isinstance(item, dict):
        return (item["rule"], item["path"]) if "rule" in item else item["path"]
    return item


def legacy_history_state(check):
    """{(rule, path): entry} of the checked repo's committed ops/registry/legacy-history.json, entries `{path, rule,
    reason, ruling}`. Shrink-only like legacy_nested: an entry not on origin/main's copy FAILs and is not honoured (ttn
    orchestrator dec 3rd's ruling, 2026-12-04)."""
    ctx = check.ctx
    if LEGACY_HISTORY not in ctx.index:
        return {}
    try:
        entries = ctx.json(LEGACY_HISTORY).get("entries", [])
    except (Unavailable, InvalidDeclaration):
        check.fail("the legacy-history list is unreadable", LEGACY_HISTORY)
        return {}
    fields = ("path", "rule", "reason", "ruling")
    if not isinstance(entries, list) or not all(isinstance(e, dict) and all(isinstance(e.get(f), str) and e[f] for f in fields)
                                                for e in entries):
        check.fail("every legacy-history entry needs path, rule, reason and ruling", LEGACY_HISTORY)
        return {}
    gained = gained_since_main({(e["rule"], e["path"]) for e in entries}, ctx.root, LEGACY_HISTORY, "entries")
    if gained is None:  # unverifiable: nothing is honoured and the row says so
        check.unknown("origin/main's legacy-history list cannot be read (is origin/main fetched?); no entry is honoured", LEGACY_HISTORY)
        return {}
    moved = repinned_since_main(entries, ctx.root, LEGACY_HISTORY) or []
    gained = sorted(set(gained) | set(moved))
    if gained:
        check.fail("the legacy-history list gained entries or re-pointed a blob pin compared with origin/main: " + ", ".join(f"{r} {p}" for r, p in gained), LEGACY_HISTORY)
    return {(e["rule"], e["path"]): e for e in entries if (e["rule"], e["path"]) not in gained}


def pinned_history(check, path, oid):
    """The S08 legacy-history entry for `path` while the indexed blob is the one reviewed (its `blob` pin); a changed file,
    or an entry with no pin, is not honoured, so a hit in it FAILs (review of ttn ai3 11, 2026-12-04)."""
    entry = getattr(check, "history", {}).get(("S08", path))
    return entry if entry and oid and entry.get("blob") == oid else None


def history_note(entry):
    return f" [legacy-history, {entry['ruling']}: {entry['reason']}]"


def legacy_nested_state(check):
    """{project_id: entry} of the host binding's valid `legacy_nested` entries. The allowed ids are committed in
    ttn-dev-main (LEGACY_NESTED, read at the authority revision) and can only shrink: a host entry outside the committed
    set FAILs, and so does a committed set that gained an id compared with origin/main (ttn orchestrator dec 2nd's ruling,
    2026-12-04)."""
    ctx = check.ctx
    entries = ctx.workspaces().get("legacy_nested", [])
    try:
        allowed = set(json_object(ctx.authority_bytes(LEGACY_NESTED)).get("ids", []))
    except Unavailable:
        allowed = set()
    gained = gained_since_main(allowed, ctx.ttn_root, LEGACY_NESTED, "ids")
    check.subject = set()
    if gained is None:  # unverifiable: no id is honoured
        check.unknown("origin/main's legacy-nested set cannot be read (is origin/main fetched?); no id is honoured", LEGACY_NESTED)
        allowed = set()
        gained = []
    if gained:
        check.fail("the committed legacy-nested set gained ids compared with origin/main: " + ", ".join(gained),
                   LEGACY_NESTED)
    if not isinstance(entries, list):
        check.fail("host legacy_nested must be a list", "workspaces.json")
        return {}
    valid = {}
    for entry in entries:
        fields = ("project_id", "path", "board_row", "move_ticket")
        if not isinstance(entry, dict) or not all(isinstance(entry.get(f), str) and entry[f] for f in fields):
            check.fail("host legacy_nested entry needs project_id, path, board_row and move_ticket", "workspaces.json")
            continue
        check.subject = {entry["project_id"]}
        if entry["project_id"] not in allowed:
            check.fail(f"host legacy_nested entry {entry['project_id']} is not in the committed set", "workspaces.json", LEGACY_NESTED)
            continue
        valid[entry["project_id"]] = entry
    check.subject = None
    return valid


def binding_project(ctx, workspaces=None):
    """The project whose host checkout holds this repository: a project that lives inside another project's repository
    (host `shared_checkout`, e.g. ai3 inside ttn-dev-main) is checked out as that repository (ttn orchestrator dec 3rd's
    ruling, 2026-12-04)."""
    if workspaces is None:
        workspaces = ctx.workspaces().get("projects", {})
    shared = ctx.workspaces().get("shared_checkout")
    owner = shared.get(ctx.project_id) if isinstance(shared, dict) else None
    return owner if owner in workspaces else ctx.project_id


def check_s06(check):
    ctx = check.ctx
    ctx.authority_revision  # a missing or unverifiable TTN binding stays UNKNOWN (it raises Unavailable here)
    check.subject = None
    try:
        projects = registry_projects(ctx)
    except (Unavailable, InvalidDeclaration) as exc:
        check.fail("project registry is unreadable or empty: " + str(exc), REGISTRY)
        return
    check.legacy = legacy_nested_state(check)
    check.subject = {ctx.project_id}
    if ctx.project_id not in projects:
        check.unknown("checked project has no registry entry", REGISTRY)
    workspaces = ctx.workspaces().get("projects")
    if not isinstance(workspaces, dict) or not workspaces:
        raise Unavailable("host registry has no workspace bindings")
    inventory = checkout_inventory(check, projects, workspaces)
    roots = {(project, path_key(clone)) for project, _, clone, _, _ in inventory}
    owners = defaultdict(set)
    observed_here = set()
    here = binding_project(ctx, workspaces)
    for item in inventory:
        for path in checkout_worktrees(check, item, roots):
            owners[path].add(item[0])
            if item[0] == here:
                observed_here.add(path)
    check.subject = {p for projects_at_path in owners.values() if len(projects_at_path) > 1 for p in projects_at_path}
    if any(len(projects_at_path) > 1 for projects_at_path in owners.values()):
        check.fail("a canonical worktree is registered to more than one project", "workspaces.json", REGISTRY)
    check.subject = {ctx.project_id}
    git_here = getattr(check, "git_listed", {}).get(here, set())
    # Git lists this checkout under the registered clone: it is a real worktree of the project even when the host
    # binding does not name it; only `check --host` reports the unbound worktree (it is not a per-repo FAIL).
    if path_key(ctx.root) not in observed_here and path_key(ctx.root) not in git_here:
        check.unknown("checked repository is absent from its registered Git worktrees: "
                      + host_relative(ctx.root, ctx.ttn_root), "workspaces.json")


# An address ends in a known top-level domain. Code and file names that look like one (`app.route`, `x.md`, `a.py`,
# `b.json`) end in no TLD on this list, so they are not read as addresses; a reserved test domain (RFC 2606) is skipped
# by email_lookalike. A real address under a TLD missing here is the cost of that precision; extend the list.
MAIL_TLDS = ("com", "net", "org", "edu", "gov", "mil", "int", "biz", "info", "name", "pro", "io", "co", "ai", "app", "dev",
             "me", "us", "uk", "ca", "au", "nz", "ie", "de", "fr", "es", "it", "nl", "be", "ch", "at", "se", "no", "dk", "fi",
             "pl", "pt", "ru", "eu", "jp", "cn", "kr", "in", "br", "mx", "ar", "za", "tv", "cc", "ly", "xyz", "online", "shop",
             "store", "tech", "email", "site", "cloud", "page", "world", "today", "space", "live", "link", "club")
EMAIL_LOCAL = r"[\w.!#$%&'*+/=?^\x60{|}~-]"
EMAIL_PATTERN = re.compile(
    rf"(?i)(?<!{EMAIL_LOCAL})(?={EMAIL_LOCAL}*[^\W_])({EMAIL_LOCAL}+)@"
    rf"([a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:{'|'.join(MAIL_TLDS)}))(?![\w-])"
)
TEST_DOMAINS = ("example.com", "example.org", "example.net")
POINTER_NAMES = {"AGENTS.md", "CLAUDE.md", "GEMINI.md", "CODEX.md"}
CLIENT_PATTERNS = (
    # NANP with separators or a + prefix, never inside a longer alphanumeric or hyphenated identifier (an ID, a SID).
    ("phone-nanp", re.compile(r"(?<![\w-])(?:\+1[ .-]?)?(?:\([2-9]\d{2}\)[ .-]?|[2-9]\d{2}[ .-])\d{3}[ .-]\d{4}(?![\w-])")),
    ("phone-international", re.compile(r"(?<!\w)\+\d{1,3}(?:[ -]\d{2,4}){2,4}(?!\d)")),
    ("order-amazon", re.compile(r"(?<!\d)\d{3}-\d{7}-\d{7}(?!\d)")),
    ("order-labelled", re.compile(r"(?i)\border(?:[ _-]+(?:id|number|no\.?)\s*[:=]?\s*|\s*#\s*)[a-z]*[- ]?\d{5,}\b")),
)


GIT_HOSTS = ("github.com", "gitlab.com", "bitbucket.org")
GIT_URL_REST = re.compile(r"(?::[<\w.\x60\"'-]|/[\w.-]+/)")


def email_lookalike(match):
    local, domain = (part.lower() for part in match.groups())
    bare = local.lstrip("/\x60'\"(")  # a quote, a code-span tick or the slashes of `ssh://` before the name
    return (
        domain.endswith((".invalid", ".example", ".test"))
        or any(domain == test or domain.endswith("." + test) for test in TEST_DOMAINS)
        or domain == "users.noreply.github.com"
        or (bare == "noreply" and domain == "anthropic.com")
        # git@host:owner/repo, git@host:<owner>/<repo>, `git@host:` and ssh://git@host/owner/repo are URL forms, not
        # mailboxes (ttn orchestrator dec 3rd's ruling, 2026-12-04); a bare git@host or one followed by prose stays a finding
        or (bare == "git" and domain in GIT_HOSTS and GIT_URL_REST.match(match.string, match.end()) is not None)
        or match[2] in POINTER_NAMES
    )


S08_ALLOWLIST = "ops/s08-allowlist.json"


def digits(value):
    return re.sub(r"\D", "", value)


def phone_digits(value):
    """Digits of a phone value with a leading country code 1 dropped from an 11-digit number, so `+1 212-555-0147`
    and `(212) 555-0147` are the same number."""
    found = digits(value)
    return found[1:] if len(found) == 11 and found.startswith("1") else found


def own_email(match, allow):
    """An address the business owns: an allowlisted exact address, or any address at an allowlisted domain."""
    local, domain = (part.lower() for part in match.groups())
    return (f"{local}@{domain}" in allow["emails"]
            or any(domain == own or domain.endswith("." + own) for own in allow["domains"]))


def client_data_reasons(text, allow=None):
    """Protected-data reasons in text. `allow` (from ops/s08-allowlist.json) names the business's own domains,
    exact addresses and phone numbers; only those hits pass, any other email or phone stays a finding."""
    allow = allow or {"domains": (), "emails": (), "phones": ()}
    reasons = set()
    for code, pattern in CLIENT_PATTERNS:
        if code.startswith("phone-"):
            hit = any(phone_digits(match[0]) not in allow["phones"] for match in pattern.finditer(text))
        else:
            hit = pattern.search(text) is not None
        if hit:
            reasons.add(code)
    if any(not email_lookalike(match) and not own_email(match, allow) for match in EMAIL_PATTERN.finditer(text)):
        reasons.add("email-token")
    return reasons


def s08_allowlist(check):
    """The business's own domains, addresses and phone numbers from ops/s08-allowlist.json (never customer values),
    or None when the repository has none. A malformed file is a fail and allows nothing."""
    if S08_ALLOWLIST not in check.ctx.index:
        return None
    data = check.read(S08_ALLOWLIST, "json")
    names = ("domains", "emails", "phones")
    if data is None or set(data) - set(names) or not all(
            isinstance(data.get(n, []), list) and all(isinstance(v, str) and v.strip() for v in data.get(n, []))
            for n in names):
        check.fail("S08 allowlist is malformed: only lists of domains, emails and phones are allowed", S08_ALLOWLIST)
        return None
    return {"domains": tuple(d.strip().lower().lstrip("@") for d in data.get("domains", [])),
            "emails": frozenset(e.strip().lower() for e in data.get("emails", [])),
            "phones": frozenset(phone_digits(v) for v in data.get("phones", []))}


def scan_record(raw, allow=None):
    try:
        text = raw.decode("utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig")
    except UnicodeError as exc:
        raise Unavailable("tracked record cannot be decoded for a complete content scan") from exc
    if "\0" in text:
        raise Unavailable("tracked record contains an unscannable binary region")
    return client_data_reasons(text, allow)


SCANNER_DIGEST = "a071d26e62f6bc9737f6a449fcfdcb1a9a13ac8367e4267275b33150b9cbb2f5"
SCANNER_TIMEOUT_SECONDS = 60
SCANNER_CATEGORIES = frozenset("""
slack-bot slack-user slack-app jwt supabase-secret supabase-pub anthropic openai github-pat google-api aws-akid
pem-private pg-uri-passwd assigned-secret cloudflare-token bearer-40char signed-url lan-url-token env-file-tracked
""".split())
SCANNER_SCOPE = re.compile(r"=== scanned ([0-9]{1,12}) file\(s\) from Git blobs on stdin ===")
SCANNER_TOTAL = re.compile(r"([0-9]{1,12}) MATCH\(ES\) -- values withheld by design:")
SCANNER_HIT = re.compile(r"  \[([a-z][a-z0-9-]{0,31})\] ([0-9]+\.(?:blob|name)):[0-9]+")
SCANNER_UNREAD = re.compile(r"  \[.*\] ([0-9]+\.(?:blob|name))")


def index_record_bodies(root, oids):
    if not oids:
        return {}
    requests = "".join(oid + "\n" for oid in oids).encode("ascii")
    stream = BytesIO(git_output(root, "cat-file", "--batch", input_data=requests))
    bodies = {}
    for oid in oids:
        expected = oid.encode("ascii")
        header = stream.readline().rstrip(b"\n").split(b" ")
        if header == [expected, b"missing"]:
            continue
        if len(header) != 3 or header[:2] != [expected, b"blob"] or not re.fullmatch(rb"[0-9]{1,18}", header[2]):
            raise Unavailable("Git returned invalid indexed record coverage")
        size = int(header[2])
        body = stream.read(size)
        if len(body) != size or stream.read(1) != b"\n":
            raise Unavailable("Git returned an incomplete indexed record blob")
        bodies[oid] = body
    if stream.read(1):
        raise Unavailable("Git returned unexpected indexed record data")
    return bodies


# The scanner source is read ONCE, hashed, and then executed from those same bytes (astra round 3, scanner pin race: a second open of the
# path after the hash ran whatever the path held by then). The bootstrap reads "<n>\n<n bytes of source>" from stdin, leaves the rest of
# stdin (the blob payload) to the scanner, and runs the source as __main__ with the scanner's own argv.
SCANNER_BOOTSTRAP = (
    "import sys\n"
    "stream = sys.stdin.buffer\n"
    "size = int(stream.readline())\n"
    "source = stream.read(size)\n"
    "label = sys.argv[1]\n"
    "sys.argv = [label] + sys.argv[2:]\n"
    "exec(compile(source, label, 'exec'), {'__name__': '__main__', '__file__': label})\n")


def scan_secret_records(check, members, records):
    scanner = check.ctx.scanner_path or HERE / "secret-scan.py"
    try:
        source = scanner.read_bytes().replace(b"\r\n", b"\n")
    except OSError as exc:
        check.unknown(f"credential scanner could not be read ({type(exc).__name__})", *records)
        return
    if check.ctx.scanner_path is None and hashlib.sha256(source).hexdigest() != SCANNER_DIGEST:
        check.unknown("bundled credential scanner differs from the checker release pin")
        return

    manifest = [[name, len(raw), False] for name, _, raw in members]
    payload = b"".join([str(len(source)).encode("ascii"), b"\n", source,
                        json.dumps(manifest).encode("ascii"), b"\n", *(raw for _, _, raw in members)])
    try:
        result = subprocess.run([sys.executable, "-I", "-c", SCANNER_BOOTSTRAP, str(scanner), "--stdin-blobs"], cwd=check.ctx.root,
                                capture_output=True, env=child_env(), input=payload, timeout=SCANNER_TIMEOUT_SECONDS)
    except (OSError, subprocess.TimeoutExpired) as exc:
        check.unknown(f"credential scanner could not complete ({type(exc).__name__})", *records)
        return
    if result.returncode not in (0, 1):
        check.unknown(f"credential scanner not trusted (exit {result.returncode})", *records)
        return

    # Opaque member IDs keep candidate filenames out of scanner output and attribute both members to one record.
    paths = {name: path for name, path, _ in members}
    statuses = result.stdout.decode("utf-8", errors="replace").splitlines()
    scope = [match[1] for line in statuses if (match := SCANNER_SCOPE.fullmatch(line))]
    hits = [match for line in statuses if (match := SCANNER_HIT.fullmatch(line))]
    diagnostics = [line for line in statuses if line.startswith("  [") and not SCANNER_HIT.fullmatch(line)]
    if result.returncode == 0:
        if "NO CREDENTIAL MATCHES." not in statuses or scope != [str(len(members))] or hits or diagnostics:
            check.unknown("credential scanner exit 0 lacks a complete clean summary", *records)
        elif len(members) == 2 * len(records):
            check.emit("pass", f"credential scanner clean over {len(records)} record(s) in 1 batch(es)")
        return

    totals = [match[1] for line in statuses if (match := SCANNER_TOTAL.fullmatch(line))]
    if not hits or totals != [str(len(hits))] or any(hit[2] not in paths for hit in hits):
        check.unknown("credential scanner exit 1 without valid match evidence", *records)
        return
    reasons = defaultdict(set)
    for hit in hits:
        reasons[paths[hit[2]]].add(hit[1] if hit[1] in SCANNER_CATEGORIES else "credential-pattern")
    for path, codes in sorted(reasons.items()):
        check.fail("credential scanner found indexed material (" + ", ".join(sorted(codes)) + ")", path)
    if scope != [str(len(members))]:
        check.unknown("credential scanner coverage is incomplete", *records)
    elif diagnostics:
        affected = [paths.get(match[1]) if (match := SCANNER_UNREAD.fullmatch(line)) else None for line in diagnostics]
        check.unknown("credential scanner reported incomplete coverage", *(records if None in affected else sorted(set(affected))))


def registered_candidate(ctx):
    record = registry_projects(ctx).get(ctx.project_id)
    if not isinstance(record, dict):
        raise Unavailable("project has no independent registry binding")
    origin = origin_identity(decode(git_output(ctx.root, "config", "--local", "--get", "remote.origin.url")).rstrip("\r\n"),
                             allow_slug=False)
    if not origin or not any(origin_identity(repo.get("expected_remote")) == origin
                             for repo in record.get("repos", []) if isinstance(repo, dict)):
        raise Unavailable("candidate origin lacks an independent project binding")
    if record.get("visibility") == "public":
        ctx.public_id = ctx.project_id
    return record


def env_filename(name):
    return name == ".env" or name.startswith(".env.") or name.endswith(".env")


# An internal route or a machine-local path. A bare "file://" is not one: an app may say it opens over file://.
EXPORT_LOCATOR = re.compile(r"(?:https?://[\w.-]+\.slack\.com/archives/|file:/{2,3}(?:[A-Za-z]:|/?home/|/?Users/)|"
                            r"[A-Z]:[\\/]Users[\\/]|(?:^|[ (/])(?:T/)?owner/(?:inbox|words|secret-locations))", re.I | re.M)
# The exact overlay set (never a whole folder: a product's own files under ops/ are its own).
EXPORT_OVERLAY_FILES = frozenset({
    "MAP.md", "AGENTS.md", "CLAUDE.md", "GEMINI.md", "CODEX.md", "ops/project.json", "ops/map.json", "ops/actions.json",
    "ops/catalog.json", "ops/local-instructions.md", "ops/standard.lock.json", "ops/s08-allowlist.json",
    "tools/repo.py", "tools/repo.ps1", "tools/repo_render.py", "tools/trusted_git.py", "tools/map-gen.py",
    "tools/board.py", "tools/board_schema.json"})
EXPORT_OVERLAY_PREFIXES = ("ops/standard/", "ops/registry/", "docs/rules/", "automation/")
EXPORT_OVERLAY_FOLDED = frozenset(name.casefold() for name in EXPORT_OVERLAY_FILES)  # a case variant is the same path on Windows
EXPORT_OVERLAY_PREFIXES_FOLDED = tuple(prefix.casefold() for prefix in EXPORT_OVERLAY_PREFIXES)
CHECKSUM_LINE = re.compile(r"(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{128})[ \t]+\*?(.+)\Z")


def allowlist_paths(text):
    """The paths a list file names: a checksum line ("<sha256>  <path>") or a bare path per line; # lines are notes."""
    paths = []
    for line in text.splitlines():
        line = re.sub(r"\s+#.*\Z", "", line.strip()).strip()  # a trailing comment needs whitespace before the #
        if line and not line.startswith("#"):
            found = CHECKSUM_LINE.match(line)
            paths.append(found[1].strip() if found else line)
    return paths


SUPPORT_ANCHOR = re.compile(r"([^:#?\\\s]+)#([a-z0-9][a-z0-9_-]*)")


def heading_slug(title):
    """The GitHub-flavoured slug of a heading: lower case, punctuation dropped, spaces to hyphens."""
    title = re.sub(r"\s+#+\s*\Z", "", title.strip()).lower()
    return re.sub(r"[^\w\- ]", "", title).replace(" ", "-")


def txt_title(line):
    """A .txt title line: short, not indented, no closing period, and ALL-CAPS or Title Case (every word capitalised)."""
    words = line.split()
    return (bool(words) and len(line.strip()) <= 40 and not line.startswith((" ", "\t")) and not line.rstrip().endswith(".")
            and (line.isupper() or all(w[0].isupper() for w in words if w[0].isalpha())) and any(w[0].isalpha() for w in words))


def heading_slugs(path, text):
    """Slugs of the headings in a shipped file: Markdown ATX headings outside fences and setext headings; in a .txt
    file also a lone title line followed by an underline (=== or ---) or by a blank line."""
    slugs, lines, fenced = set(), text.splitlines(), False
    first = next((i for i, x in enumerate(lines) if x.strip()), -1)
    for number, line in enumerate(lines):
        if re.match(r" {0,3}(?:\x60{3,}|~{3,})", line):
            fenced = not fenced
            continue
        if fenced or not line.strip():
            continue
        atx = re.match(r" {0,3}#{1,6}[ \t]+(.+?)\s*\Z", line)
        following = lines[number + 1].strip() if number + 1 < len(lines) else ""
        if atx:
            slugs.add(heading_slug(atx[1]))
        elif re.fullmatch(r"[=-]{2,}", following):
            slugs.add(heading_slug(line))
        elif path.lower().endswith(".txt") and not following and txt_title(line) and (
                number == first or (not lines[number - 1].strip() and any(x.strip() for x in lines[number + 1:]))):
            slugs.add(heading_slug(line))
    return slugs


def check_support_anchor(check, support):
    """A registered support route of the form `<shipped file>#<anchor>` holds when that tracked file has the heading."""
    found = SUPPORT_ANCHOR.fullmatch(support)
    if found is None or not is_relative_path(found[1]):
        check.fail("registered support route is not a URL, an address or an in-package anchor", REGISTRY)
        return
    path, anchor = found[1], found[2]
    if path not in check.ctx.index:
        check.fail("registered support route names a file that is not tracked", path)
        return
    body = check.read(path)
    if body is None:
        return
    if path.lower().endswith(".md"):  # a positive claim from Markdown comes from the closed reader, never raw lines
        reading = read_cached(body)
        state = reading.anchor_state(anchor)
        if state == "absent":
            check.fail("shipped file lacks the registered support anchor", path)
        elif state == "unknown":
            check.unknown("registered support anchor cannot be proven: " + stop_text(reading), path)
        elif state in ("dup", "unslugged"):
            check.unknown("registered support anchor cannot be proven: duplicate or unmodelled heading slug", path)
    elif anchor not in heading_slugs(path, body):
        check.fail("shipped file lacks the registered support anchor", path)


def is_anchor_route(support):
    return isinstance(support, str) and "://" not in support and "@" not in support and SUPPORT_ANCHOR.fullmatch(support) is not None


def check_allowlist_export(check, export):
    """The allowlist form of client_export: {"allowlist": <tracked list file>, "script": <tracked export script>,
    "out": <git-ignored folder>}. The handover is built only from the script, from the listed tracked paths, never
    from an overlay file, and into a folder Git ignores (ttn orchestrator ruling, 2026-12-03)."""
    ctx = check.ctx
    names = {key: export.get(key) for key in ("allowlist", "script", "out")}
    if not all(is_relative_path(value) for value in names.values()):
        check.fail("allowlist export needs safe relative allowlist, script and out paths", PROJECT)
        return
    for key in ("script", "allowlist"):
        if names[key] not in ctx.index:
            check.fail(f"export {key} is absent from the tracked index", names[key])
    listed = check.read(names["allowlist"]) if names["allowlist"] in ctx.index else None
    entries = []
    for entry in allowlist_paths(listed or ""):
        if entry.endswith("/"):  # a directory entry stands for every tracked file under it, and needs at least one
            found = sorted(p for p in ctx.index if p.startswith(entry)) if is_relative_path(entry.rstrip("/")) else []
            if not found:
                check.fail("allowlist names a path that is not tracked", names["allowlist"])
            entries += found
        else:
            entries.append(entry)
    for path in entries:
        if not is_relative_path(path) or path not in ctx.index:
            check.fail("allowlist names a path that is not tracked", names["allowlist"])
            continue
        if path.casefold() in EXPORT_OVERLAY_FOLDED or path.casefold().startswith(EXPORT_OVERLAY_PREFIXES_FOLDED):
            check.fail("allowlist includes an overlay path", path)
        if any(part.casefold() in {"codex-tasks-private", ".ops-local", "secrets"} or env_filename(part.casefold())
               for part in path.split("/")):
            check.fail("private material is on the export allowlist", path)
        if path.lower().endswith((".md", ".html", ".json")) and path in ctx.index:
            body = check.read(path)
            if body and EXPORT_LOCATOR.search(body):
                check.fail("export contains an internal route or machine locator", path)
    try:
        with ignore_policy(check) as (policy_root, _dirs):
            result = git(policy_root, "check-ignore", "--no-index", "-q", "--", names["out"] + "/x")
            if result.returncode not in (0, 1):
                check.unknown("Git ignore probe returned no decision", ".gitignore", names["out"])
            elif result.returncode == 1:
                check.fail("export out folder is not git-ignored", ".gitignore", names["out"])
    except (Unavailable, OSError, RuntimeError) as exc:
        check.unknown("independent ignore policy scratch or Git evidence is unavailable" + scratch_reason(exc), ".gitignore")


def export_expected(ctx, record):
    """True when the repo must declare a client export (delivered, or not an internal profile): offline S08's own test."""
    return bool(record.get("delivered")) or ctx.project.get("delivery_profile") not in {"internal", "internal-only"}


def check_export(check):
    ctx = check.ctx
    try:
        record = registered_candidate(ctx)
    except Unavailable as exc:
        record = {}
        check.unknown(str(exc), REGISTRY)
    export = ctx.project.get("client_export")
    if isinstance(export, dict) and isinstance(export.get("allowlist"), str):
        check_allowlist_export(check, export)
        if is_anchor_route(record.get("record_routes", {}).get("support")):
            check_support_anchor(check, record["record_routes"]["support"])
        return
    if export is None:
        if export_expected(ctx, record):
            check.unknown("client export inventory and allowlist unavailable", PROJECT)
        return
    if not isinstance(export, dict) or not is_relative_path(export.get("root")):
        check.fail("invalid client export root", PROJECT)
        return
    allow = export.get("allowlist")
    if not isinstance(allow, list):
        check.unknown("client export allowlist unavailable", PROJECT)
        return
    if not all(is_relative_path(p) for p in allow):
        check.fail("invalid client export allowlist", PROJECT)
        return
    prefix = export["root"] + "/"
    observed = {p[len(prefix):] for p in ctx.index if p.startswith(prefix)}
    for name in sorted(observed ^ set(allow)):
        check.fail("export inventory differs from its allowlist", prefix + name)
    for name in sorted(observed):
        parts = name.casefold().split("/")
        if any(part in {"codex-tasks-private", ".ops-local", "secrets"} or env_filename(part) for part in parts):
            check.fail("private material is included in the client export", prefix + name)
            continue
        if name.lower().endswith((".md", ".html", ".json")):
            body = check.read(prefix + name)
            if body and EXPORT_LOCATOR.search(body):
                check.fail("export contains an internal route or machine locator", prefix + name)
    support = record.get("record_routes", {}).get("support")
    if not support:
        check.unknown("registered client support route unavailable", REGISTRY)
    elif is_anchor_route(support):
        check_support_anchor(check, support)
    else:
        readme = check.read(prefix + "README.md")
        reading = read_cached(readme) if readme is not None else None
        if reading is not None and support not in reading.routes():
            if reading.complete:
                check.fail("export omits the registered support route", prefix + "README.md")
            else:  # the route may sit after the stop: a negative claim needs the whole file
                check.unknown(stop_text(reading), prefix + "README.md")
    if ctx.mode != "live":
        check.unknown("independent client release and audience identity evidence unavailable offline", PROJECT)


RELEASE_PAGES = 10  # live S08 reads up to this many pages of 100 releases


def live_s08(check, probe):
    """Live client release and audience identity evidence (ai3/S08-LIVE-EVIDENCE), read-only through `gh api`.

    Release: the latest GitHub release, else the latest tag, else none published (a FAIL for a delivered project).
    Audience: the repository's visibility and its collaborators, compared with the logins declared in
    ops/project.json `client_export.audience`; a login with access that is not declared FAILs by count and index number only: no
    login is written to a file or printed. A public repository with a finite declared audience FAILs from the visibility and the
    declaration alone, even when a later query errors. Without a declaration, or when `gh` is refused, the answer is UNKNOWN with
    the reason, never a PASS."""
    ctx = check.ctx
    try:
        record = registered_candidate(ctx)
    except (Unavailable, AttributeError, OSError, RuntimeError) as exc:
        raise Unavailable("registry read failed, so delivery state is unknown") from exc
    export = ctx.project.get("client_export")
    if export is None:
        if export_expected(ctx, record):
            raise Unavailable("client export declaration unavailable in ops/project.json")
        return  # offline S08 treats this repo as having no client export and says nothing; live adds nothing
    remote = probe.remote(ctx)
    repo = probe.gh("api", f"repos/{remote}")
    if not isinstance(repo, dict) or not isinstance(repo.get("private"), bool):
        raise Unavailable("repository reply has no boolean private flag, so its visibility is unknown")
    visibility = "private" if repo["private"] else "public"
    declared = export.get("audience") if isinstance(export, dict) else None
    finite = isinstance(declared, list) and all(isinstance(d, str) and d.strip() for d in declared)
    public_fail = "public repository cannot match a finite audience allowlist"
    try:
        live_s08_queries(check, probe, ctx, record, remote, visibility, declared, finite, public_fail)
    except Exception:
        if visibility == "public" and finite and not any(r["observed"].startswith(public_fail) for r in check.results):
            check.fail(f"{public_fail}; public repository", PROJECT)  # visibility + declaration are enough: a later query error cannot hide it
        raise


def safe_tag(value):
    """A release or tag name from the remote, only when it looks like one."""
    return value if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9._+-]{1,64}", value) else "(name not shown)"


def safe_day(value):
    found = re.match(r"\d{4}-\d{2}-\d{2}", value) if isinstance(value, str) else None
    return found[0] if found else "(date not shown)"


def live_s08_queries(check, probe, ctx, record, remote, visibility, declared, finite, public_fail):
    releases, truncated, release_unknown = [], False, None
    for page in range(1, RELEASE_PAGES + 1):  # a published release can sit behind a full page of drafts
        listed = probe.gh("api", f"repos/{remote}/releases?per_page=100" + (f"&page={page}" if page > 1 else ""))
        if not isinstance(listed, list):
            release_unknown = "releases reply is not a list, so published releases are unknown"
            break
        releases = [r for r in listed if isinstance(r, dict) and not r.get("draft")]  # a draft is not published
        if releases or len(listed) < 100:
            break
        truncated = page == RELEASE_PAGES
    if release_unknown is None and truncated and not releases:
        release_unknown = f"only draft releases on the first {RELEASE_PAGES} full pages, so published releases are unknown"
    if release_unknown is not None:
        check.unknown(release_unknown, PROJECT)  # reported, but the audience checks below still run (B6)
    else:
        tags = None
        if releases:
            found = f"latest release {safe_tag(releases[0].get('tag_name'))} published {safe_day(releases[0].get('published_at'))}"
        else:
            tags = probe.gh("api", f"repos/{remote}/tags?per_page=1")
            found = f"no release; latest tag {safe_tag(tags[0].get('name'))}" if tags else "no release or tag published"
        delivered = bool(record.get("delivered"))
        if delivered and not releases:
            check.fail(f"delivered project has no published client release ({found})", PROJECT)
        else:  # nothing published and not delivered: nothing was checked, so it is not a pass
            check.emit("pass" if releases or tags else "info", f"client release evidence: {found}", PROJECT)
    people = probe.gh("api", f"repos/{remote}/collaborators?per_page=100")
    if not isinstance(people, list) or len(people) >= 100:
        raise Unavailable("collaborator list is unreadable or may be truncated at 100")
    logins = {str(p.get("login")).casefold() for p in people}
    evidence = f"{visibility} repository, {len(logins)} identities with access"
    if not finite:
        check.unknown(f"audience allowlist not declared in ops/project.json client_export.audience; {evidence}", PROJECT)
        return
    if visibility == "public":
        check.fail(f"{public_fail}; {evidence}", PROJECT)
        return
    ordered = sorted(logins)
    allowed = {d.strip().casefold() for d in declared}
    extra = [number for number, login in enumerate(ordered, 1) if login not in allowed]
    if extra:
        numbers = ", ".join(f"#{n}" for n in extra)
        check.fail(f"{len(extra)} collaborators not on the audience list: {numbers}; {evidence}", PROJECT)
    else:
        check.emit("pass", f"audience identity matches the {len(declared)} declared; {evidence}", PROJECT)


def check_indexed_records(check):
    ctx = check.ctx
    records = [p for p in sorted(ctx.index) if p.casefold().startswith(RECORDS)]
    if not records:
        check.emit("pass", "credential and client-data scope contains 0 records")
        return

    entries = {}
    for path in records:
        if env_filename(posixpath.basename(path).casefold()):
            check.fail("tracked environment file", path)
            continue
        try:
            entries[path] = ctx.indexed_oid(path, include_symlink=True)
        except Unavailable as exc:
            check.unknown(str(exc), path)
    try:
        bodies = index_record_bodies(ctx.root, dict.fromkeys(entries.values()))
    except Unavailable as exc:
        check.unknown(str(exc), *entries)
        entries, bodies = {}, {}

    members = []
    allow = s08_allowlist(check)
    for number, path in enumerate(records):
        members.append((f"{number}.name", path, path.encode("utf-8")))
        reasons = client_data_reasons(path, allow)
        raw = bodies.get(entries.get(path))
        if raw is not None:
            members.append((f"{number}.blob", path, raw))
            try:
                reasons.update(scan_record(raw, allow))
            except Unavailable as exc:
                listed = pinned_history(check, path, entries.get(path))
                if listed:  # an undecodable run log in reviewed history: a warning naming the list, never a pass
                    check.emit("warn", str(exc) + history_note(listed), path)
                else:
                    check.unknown(str(exc), path)
        elif path in entries:
            check.unknown("indexed record blob is unavailable", path)
        if reasons:
            observed = "client-data pattern present in indexed name or content (" + ", ".join(sorted(reasons)) + ")"
            listed = pinned_history(check, path, entries.get(path))
            if listed:  # reviewed history (ttn orchestrator dec 3rd's ruling, 2026-12-04): a warning, never a pass
                check.emit("warn", observed + history_note(listed), path)
            else:
                check.fail(observed, path)
    scan_secret_records(check, members, records)


def check_s08(check):
    check.history = legacy_history_state(check)
    try:
        check_indexed_records(check)
    except Exception as exc:
        reason = str(exc) if isinstance(exc, Unavailable) else f"unexpected {type(exc).__name__} while scanning indexed records"
        check.unknown(reason)
    check_export(check)


def check_s13(check):
    """MAP present and current: the indexed MAP.md equals what the generator renders from the indexed paths."""
    if map_gen is None:
        raise Unavailable("tools/map-gen.py is missing or unusable")
    ctx = check.ctx

    unreadable = []

    def read(path):
        try:
            return ctx.text(path) if path in ctx.index else None
        except Unavailable as exc:
            if path == map_gen.HAND:  # an indexed hand file that cannot be read is not an absent one
                unreadable.append(str(exc))
            return None
    if MAP not in ctx.index:
        check.fail("MAP.md is missing at the repository root", MAP)
        return
    current = check.read(MAP)
    rendered = map_gen.render(set(ctx.index), read)
    if unreadable:
        check.unknown(f"indexed {map_gen.HAND} cannot be read, so the map cannot be compared: {unreadable[0]}", MAP)
    elif map_gen.stale_pointers(rendered):
        check.fail("ops/map.json routes to a path that does not exist (stale pointer)", MAP)
    else:
        problem = map_gen.map_problem(current, rendered, map_gen.declared_generator(read), set(ctx.index))
        if current is not None and problem:
            check.fail(problem, MAP)


SCRATCH_SEGMENT = re.compile(r"(?i)(?:scratch|tmp|temp|(?:_|.*-)scratch.*)\Z")
DATED_RECORD = re.compile(r"(?i)(?:^|[^0-9])\d{4}-\d{2}-\d{2}(?:[^0-9]|$)|\.log\Z|\.out\.txt\Z|-watch\.txt\Z")
APPROVED_MAIN = "refs/remotes/origin/main"
RECORD_SEGMENT = re.compile(r"(?i)(?:ledger|evidence|runs?|logs?)\Z")
SCRATCH_FILE = re.compile(r"(?i).*(?:\.out\.txt|-watch\.txt|\.log|\.tmp|\.bak|~)\Z")
S15_LISTED = 200


def scratch_paths(paths, areas):
    """Tracked paths that look like scratch, run output or temp; a records area (ledger/, archive/, ...) holds
    dated evidence and is never flagged."""
    found = []
    for path in sorted(paths):
        if any(path.startswith(area + "/") for area in areas):
            continue
        parts = path.split("/")
        if any(SCRATCH_SEGMENT.match(part) for part in parts[:-1]) or SCRATCH_FILE.match(parts[-1]):
            found.append(path)
    return found


def new_record_paths(ctx):
    """Dated, run, ledger, evidence or log files newly added (index against the approved main ref, else HEAD)."""
    areas = records_area_list(ctx)
    added = set()  # no commit to compare with: nothing can be called new
    for base in (APPROVED_MAIN, "HEAD"):
        # Only git's own "no such ref" (rev-parse --verify --quiet: exit 1, silent) moves on to the next base. It is
        # asked without a ^{commit} peel: peeled, a ref naming a missing object (a broken repo) answers exactly like an
        # absent ref; unpeeled, it passes here and the diff against it fails. Any other failure, of this read or of the
        # diff against a base that exists, is missing evidence (UNKNOWN), never "nothing was added".
        known = git(ctx.root, "rev-parse", "--verify", "--quiet", base)
        if known.returncode == 1 and not known.stdout.strip() and not known.stderr.strip():
            continue
        if known.returncode:
            raise Unavailable("Git could not say whether the comparison commit exists, so new record files are not known")
        result = git(ctx.root, "diff", "--cached", "--name-only", "--diff-filter=A", "-z", base, "--")
        if result.returncode:
            raise Unavailable("Git could not list the files added since the comparison commit, so new record files are not known")
        added = {p for p in result.stdout.decode("utf-8", "replace").split("\0") if p}
        break
    found = []
    for path in sorted(added & set(ctx.index)):
        parts = path.split("/")
        if (any(path.startswith(area + "/") for area in areas) or any(RECORD_SEGMENT.match(p) for p in parts[:-1])
                or DATED_RECORD.search(parts[-1])):
            found.append(path)
    return found


def emit_ledger_top_level(check):
    """C21 2b (report-only, S15): a tracked ledger/<top> in neither ops/map.json "ledger_lanes" nor "ledger_frozen" is a
    warning. Top-level entries only (a loose file directly under ledger/ is a stray top-level entry); the inner
    <date>-<chat>/ shape is not checked. A repo with no tracked ledger/ is silent; one with a ledger but neither key gets
    one info note and no check (not a failure). An unreadable ops/map.json reads as absent, so it gets that same one
    info note: never a fail or unknown here, because S13 already reports the unreadable map."""
    ctx = check.ctx
    tops = {path.split("/")[1] for path in ctx.index if path.startswith("ledger/")}
    if not tops or map_gen is None:
        return
    hand = map_gen.hand_file(guarded_reader(ctx))
    lanes, frozen = hand.get("ledger_lanes"), hand.get("ledger_frozen")
    if not isinstance(lanes, list) and not isinstance(frozen, list):
        check.emit("info", "ledger top-level check skipped: ops/map.json has neither ledger_lanes nor ledger_frozen", "ledger/")
        return
    known = {str(name) for name in (lanes if isinstance(lanes, list) else []) + (frozen if isinstance(frozen, list) else [])}
    unlisted = sorted(tops - known)
    for top in unlisted[:S15_LISTED]:
        check.emit("warn", f"ledger/{top}: ledger top-level entry in neither ledger_lanes nor ledger_frozen of ops/map.json "
                   "(new records go in a lane; the folder is added to one list or moved)", f"ledger/{top}")
    if len(unlisted) > S15_LISTED:
        check.emit("warn", f"{len(unlisted) - S15_LISTED} more ledger top-level entries not listed")


def check_s15(check):
    """Durable main (report-only): warn, with file paths, about tracked scratch, run output or temp files."""
    if map_gen is None:
        raise Unavailable("tools/map-gen.py is missing or unusable")
    ctx = check.ctx
    found = scratch_paths(set(ctx.index), records_area_list(ctx))
    for path in found[:S15_LISTED]:
        check.emit("warn", f"{path}: looks like scratch, run output or temp; main keeps only durable files", path)
    if len(found) > S15_LISTED:
        check.emit("warn", f"{len(found) - S15_LISTED} more scratch-like tracked paths not listed")
    emit_ledger_top_level(check)
    if project_role(ctx) != "operations":
        for path in new_record_paths(ctx)[:S15_LISTED]:
            check.emit("warn", f"FAIL-candidate (S15): {path} is a dated, run, ledger, evidence or log file added to a "
                       "repo whose ops/project.json does not declare role operations; tools/pinned-merge.py refuses it "
                       "(exit 4); existing history stays marked as history in MAP.md", path)


S14_FILES = ("CLAUDE.md", "AGENTS.md", "GEMINI.md", "CODEX.md", "docs/index.md", "docs/records.md", "docs/reference/catalog.md")
S14_BACKTICK = re.compile(r"`([^`\n]+)`")
S14_LINK = re.compile(r"\]\(\s*<?([^)\s>]+)")
S14_PATH = re.compile(r"[\w.\-]+(?:/[\w.\-]+)*/?\Z")
S14_EXT = re.compile(r"\*?\.([A-Za-z][A-Za-z0-9]{1,4})\Z")
S14_FILE_EXTS = frozenset("md py json html ps1 sh txt yml yaml toml csv js ts pptx docx xlsx pdf".split())
S14_LISTED = 200


def s14_references(text):
    """(line number, kind, token) for backticked and link-target tokens, skipping fenced code."""
    fenced = False
    for number, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith(("```", "~~~")):
            fenced = not fenced
            continue
        if fenced:
            continue
        for match in S14_BACKTICK.finditer(line):
            yield number, "code", match[1].strip()
        for match in S14_LINK.finditer(S14_BACKTICK.sub("", line)):
            yield number, "link", match[1]


def s14_resolve(kind, token, folder):
    """The repo-relative path a reference names, or None when it is not a checkable path (URL, anchor, glob,
    placeholder, host or absolute path)."""
    if kind == "link":
        token = unquote(token.split("#")[0].split("?")[0])
    if not token or "://" in token or token.startswith(("#", "mailto:", "/", "~", "%", "$")):
        return None
    if re.match(r"[A-Za-z]:", token) or any(c in token for c in "*<>{}\\|:") or not S14_PATH.match(token):
        return None
    if "/" not in token and token.rsplit(".", 1)[-1].lower() not in S14_FILE_EXTS:
        return None
    if "/" not in token and "." not in token:
        return None
    path = posixpath.normpath(token if kind == "code" else posixpath.join(folder, token))
    return None if path.startswith("..") or path == "." else path


def check_s14(check):
    """Stale format references (report-only): warn with file:line when a root instruction or index names a tracked
    path, tool or file extension the Git index does not hold."""
    ctx = check.ctx
    tracked = set(ctx.index)
    folders = {"/".join(parts[:n]) for parts in (p.split("/") for p in tracked) for n in range(1, len(parts))}  # every ancestor, any depth
    tops = {p.split("/")[0] for p in tracked if "/" in p}
    exts = {p.rsplit(".", 1)[-1].lower() for p in tracked if "." in p.rsplit("/", 1)[-1]}
    warned = []
    if tracked.isdisjoint(S14_FILES):
        check.emit("info", "none of the S14 files is tracked: nothing was checked")
        check.checked = False
    for name in S14_FILES:
        if name not in tracked:
            continue
        text = check.read(name)
        if text is None:
            continue
        folder = posixpath.dirname(name)
        for number, kind, token in s14_references(text):
            ext = S14_EXT.match(token) if kind == "code" else None
            if ext:
                if ext[1].lower() not in exts:
                    warned.append((name, number, token))
                continue
            path = s14_resolve(kind, token, folder)
            if path is None or path in tracked or path in folders:
                continue
            if not re.search(r"\.[A-Za-z0-9]+\Z", path) and path.split("/")[0] not in tops:
                continue  # no extension and not under a tracked top-level folder: a slug or board id, not a path
            warned.append((name, number, token))
    for name, number, token in warned[:S14_LISTED]:
        check.emit("warn", f"{name}:{number}: {token} (not in the index)", name)
    if len(warned) > S14_LISTED:
        check.emit("warn", f"{len(warned) - S14_LISTED} more stale references not listed")


RULES = dict(zip(OFFLINE_RULES + REPORT_ONLY_RULES, (check_s01, check_s02, check_s03, check_s04,
                                check_s05, check_s06, check_s08, check_s13, check_s14, check_s15)))


def declared_actions(ctx):
    actions = {}
    for row in action_rows(ctx.json(ACTIONS)):
        cwd, argv = action_declaration(row)
        if row["id"] in actions:
            raise Unavailable("action manifest repeats an ID")
        actions[row["id"]] = (cwd, argv)
    return actions


def list_actions(ctx, args):
    for action_id in sorted(declared_actions(ctx)):
        print(action_id)
    return 0


def isolate_runner(command):
    """The first `-m pytest|unittest` of a Python launch puts the working directory first on sys.path, so a tracked pytest.py
    at the repo root would shadow the runner: the launch gets -P (Python 3.11+, no cwd on sys.path), else -I, inserted right
    after the interpreter (and a py launcher's `-3`/`-3.12` version flag). `py` can pick any installed Python, so it always gets
    -I (accepted by every Python 3), never -P; other interpreters use -P only when this Python is 3.11+ (review of ttn ai3 11,
    2026-12-04)."""
    if not command:
        return command
    stem = Path(command[0]).stem.lower()
    launcher = stem == "py"
    if not (launcher or stem.startswith("python")):
        return command
    args = command[1:]
    at = next((i for i in range(len(args) - 1) if args[i] == "-m" and args[i + 1] in RUNNER_MODULES), None)
    if at is None:
        return command
    after = 1 + (1 if launcher and args and re.fullmatch(r"-\d(?:\.\d+)?(?:-\d+)?", args[0]) else 0)
    flag = "-P" if not launcher and sys.version_info >= (3, 11) else "-I"
    return [*command[:after], flag, *command[after:]]


def run_action(ctx, args):
    action = declared_actions(ctx).get(args.action_id)
    if action is None:
        print("Action ID is absent from the manifest.", file=sys.stderr)
        return 1
    directory, command = action_target(ctx, *action, execute=True)
    try:
        return subprocess.run(isolate_runner(command), cwd=directory, env=child_env(), stdin=subprocess.DEVNULL).returncode
    except OSError as exc:
        raise Unavailable("registered action could not be launched") from exc


def find_refs(ctx, args):
    term = args.term.strip().casefold()
    if not term:
        raise Unavailable("search requires a nonempty term")
    catalog = ctx.json(CATALOG)
    entries = catalog.get("entries")
    if not isinstance(entries, list):
        raise Unavailable("catalog needs an entries list")
    paths = {path for path in ctx.index if path.startswith("docs/") and path.endswith(".md")}
    paths.update((ACTIONS, CATALOG, RECORDS_GUIDE))
    for row in entries:
        source = row.get("source") if isinstance(row, dict) else None
        path = source.get("path") if isinstance(source, dict) else source
        if is_relative_path(path) and path in ctx.index:
            paths.add(path)
    missing = False
    for path in sorted(paths):
        try:
            body = ctx.text(path)
        except Unavailable:
            missing = True
            continue
        if term in path.casefold() or term in body.casefold():
            print(safe_ref(path))
    if missing:
        print("UNKNOWN: one or more catalog search sources are unavailable", file=sys.stderr)
        return 2
    return 0


def where_record(ctx, args):
    standard_routes = {
        "handoff": "T/ledger/chats/<chat-key>/handoffs/<handoff-id>.md",
        "codex-task": "T/ledger/codex-tasks/<job-id>/brief.md",
    }
    route = standard_routes.get(args.record)
    if route is not None:
        print(route)
        return 0
    if args.record == "board":
        instructions = ctx.text("AGENTS.md")
        for line in read_cached(instructions).visible_text:
            source = re.search(r"Board source\s+\x60([^\x60]+)\x60", line, re.I)
            if source and is_relative_path(source[1]) and PurePosixPath(source[1]).name == "board.json":
                ctx.bytes(source[1])
                print("R/" + source[1])
                return 0
        raise Unavailable("root instructions lack a tracked authored board route")
    raise Unavailable("record route is absent from the standard")


def inspect_runtime(ctx, args):
    path = "runtime/active.json"
    observation = {
        "configured_launcher": "unknown",
        "observed_release": "unknown",
        "schema": "unknown",
        "result": "unknown",
        "evidence": "H/" + path,
    }
    try:
        active = json_object(read_bytes(ctx.host_root / path))
        launcher = active.get("configured_launcher")
        if isinstance(launcher, str) and is_relative_path(launcher):
            observation["configured_launcher"] = "H/" + launcher
        release = active.get("observed_release")
        if isinstance(release, str) and ACTION_ID.fullmatch(release):
            observation["observed_release"] = release
        schema = active.get("schema_version")
        if type(schema) is int and schema > 0:
            observation["schema"] = schema
        if active.get("result") == "fail":
            observation["result"] = "fail"
        elif active.get("result") == "pass" and all(
                observation[key] != "unknown" for key in ("configured_launcher", "observed_release", "schema")):
            observation["result"] = "pass"
    except Unavailable:
        pass
    print(json.dumps(observation, indent=2))
    return {"pass": 0, "fail": 1, "unknown": 2}[observation["result"]]


ENTRY_POINTS = {
    "list": list_actions,
    "run": run_action,
    "find": find_refs,
    "where": where_record,
    "doctor": inspect_runtime,
}


def collect(context, selected, probe=None):
    results = []
    for rule in selected:
        check = Check(context, rule)
        context.observed_paths.clear()
        if context.project_error == "invalid":
            check.fail("indexed project declaration is malformed", PROJECT)
        if context.git_error:
            check.unknown(context.git_error, "Git index")
        elif context.mode == "live" and rule in LIVE_RULE_IDS:
            live = load_live()  # on demand only: a live rule is the one thing that runs the sibling
            if live is None:
                check.unknown(LIVE_UNAVAILABLE)
            else:
                try:
                    live.RULES[rule](check, probe or live.Probe(getattr(context, "agents_file", None)))
                except live.LiveUnavailable as exc:
                    check.unknown(str(exc))
                except Exception as exc:
                    check.unknown(f"unexpected {type(exc).__name__} while evaluating live rule")
        elif rule not in RULES:
            check.unknown("rule requires the later live checker")
        else:
            try:
                RULES[rule](check)
            except InvalidDeclaration as exc:
                check.subject = None
                check.fail(str(exc))
            except Unavailable as exc:
                check.subject = None
                check.unknown(str(exc))
            except Exception as exc:
                check.subject = None
                check.unknown(f"unexpected {type(exc).__name__} while evaluating rule")
            check.subject = None
        if rule in ("S01", "S02", "S03", "S04", "S05"):
            if PROJECT in context.index:
                context.observed_paths.add(PROJECT)
            for path in sorted(context.observed_paths):
                try:
                    if (PurePosixPath(path).name.casefold().startswith(".env") or
                            "secrets" in path.casefold().split("/")):
                        raise Unavailable("private working file excluded from comparison")
                    if read_bytes(context.root / path) == context.indexed_blob(path):
                        continue
                    reason = "working-copy bytes differ from index"
                except Unavailable:
                    reason = "working-copy comparison unavailable"
                check.emit("info", reason, path)
        results.extend(check.finish())
        if context.mode == "live" and rule == "S08" and not context.git_error:
            check = Check(context, rule)
            try:
                if probe is None:
                    live = load_live()
                    if live is None:
                        raise Unavailable(LIVE_UNAVAILABLE)
                    probe = live.Probe()
                live_s08(check, probe)
            except Unavailable as exc:
                check.unknown(str(exc), PROJECT)
            except Exception as exc:
                check.unknown(str(exc) if type(exc).__name__ == "LiveUnavailable"
                              else f"unexpected {type(exc).__name__} while evaluating live rule", PROJECT)
            results.extend(check.results)  # no other offline rule has a live part, so none adds a row here
    for row in results:
        row["project_id"] = context.public_id
    return results


def warning_counts(results):
    """Report-only findings per repo: S01 records-area warnings plus S15 scratch warnings."""
    s01 = sum(1 for row in results if row["rule_id"] == "S01" and row["status"] == "warn")
    s14 = s15 = 0
    for row in results:
        if row["rule_id"] == "S14" and row["status"] == "warn":
            more = re.match(r"(\d+) more stale", row["observed"])
            s14 += int(more[1]) if more else 1
        if row["rule_id"] == "S15" and row["status"] == "warn":
            more = re.match(r"(\d+) more scratch-like", row["observed"])
            s15 += int(more[1]) if more else 1
    return {"S01_records": s01, "S14": s14, "S15": s15, "total": s01 + s14 + s15}


def print_checks(results, machine):
    counts = warning_counts(results)
    for row in results:
        row["repo_warnings"] = counts
    if machine:
        print(json.dumps(results, indent=2))
    else:
        for row in results:
            evidence = ", ".join(row["evidence"]) or "-"
            print(f"{row['status'].upper()} {row['rule_id']} {row['project_id']} "
                  f"({row['mode']}): {row['observed']} [{evidence}]")
        if counts["total"]:
            print(f"WARNINGS {counts['total']} (S01 records {counts['S01_records']}, S14 {counts['S14']}, S15 {counts['S15']})")
    return exit_status(results)


def rule_filter(raw):
    names = tuple(raw.split(","))
    if any(name not in RULE_IDS for name in names) or len(names) != len(set(names)):
        raise argparse.ArgumentTypeError("use a comma-separated list of distinct S01-S15 rule IDs")
    return names


def parser():
    ap = argparse.ArgumentParser(description=__doc__)
    commands = ap.add_subparsers(dest="command", required=True)
    commands.add_parser("list", help="list registered project action IDs")
    commands.add_parser("run", help="run one explicitly selected registered action").add_argument("action_id")
    commands.add_parser("find", help="find safe file references in docs and catalogs").add_argument("term")
    commands.add_parser("where", help="resolve a named record route").add_argument("record")
    commands.add_parser("doctor", help="read runtime evidence").add_argument("--runtime", action="store_true", required=True)
    check = commands.add_parser("check", help="check the tracked checkout without repairing it")
    modes = check.add_mutually_exclusive_group()
    modes.add_argument("--offline", dest="mode", action="store_const", const="offline")
    modes.add_argument("--live", dest="mode", action="store_const", const="live")
    check.set_defaults(mode="offline")
    check.add_argument("--json", action="store_true")
    check.add_argument("--rule", type=rule_filter)
    check.add_argument("--repo", type=Path)
    check.add_argument("--host", action="store_true",
                       help="report the whole-host S06 (every project's checkouts and worktrees) once; a --repo check "
                            "reports only that repository's own S06 rows")
    check.add_argument("--selftest", action="store_true")
    check.add_argument("--agents", type=Path, metavar="FILE",
                       help="live S11 only: a saved `claude agents --json` snapshot (list of chat rows with name, cwd, state, pid), "
                            "at most 24 h old by file time; without it S11 stays unknown")
    check.add_argument("--scratch-dir", type=Path,
                       help="make the offline check's scratch folders inside this existing absolute directory (outside the "
                            "audited checkout, or inside its git directory) instead of the OS temp folder")
    check.add_argument("--ttn-root", type=Path, help="TTN main repo root (T/), read-only; else env AI3_TTN_ROOT")
    check.add_argument("--host-root", type=Path, help="host authority root (H/), read-only; else env AI3_HOST_ROOT")
    check.add_argument("--contract-repo", type=Path,
                       help="independent release source (Dev's contract repo), read-only; else env AI3_CONTRACT_REPO")
    for name, help_text, rev_required in (("render", "render the managed instruction files into --out", False),
                                          ("lock", "render and write ops/standard.lock.json", True)):
        sub = commands.add_parser(name, help=help_text)
        if repo_render is not None:
            repo_render.add_arguments(sub, rev_required)

    return ap


def main(argv=None, **bindings):
    try:
        status = _main(argv, **bindings)
        for stream in (sys.stdout, sys.stderr):
            if stream is not None:
                stream.flush()
        # With no standard output stream nothing could be reported: that is missing evidence, never a pass (ai3/C1a-R16).
        return 2 if sys.stdout is None else status
    except (OSError, ValueError):
        if __name__ == "__main__":
            # Prevent Python from retrying the broken flush at shutdown.
            with suppress(OSError, ValueError), open(os.devnull, "wb") as sink:
                for stream in (sys.stdout, sys.stderr):
                    os.dup2(sink.fileno(), stream.fileno())
        return 2


def smoke():
    """A quick in-process smoke check (no Git, no fixtures): `repo.py --selftest`, for CI runners that call every tool."""
    probes = [
        ("link reader skips code", [link.destination for link in read_markdown("`[a](x.md)` [b](y.md)\n").links] == ["y.md"]),
        ("origin identity", origin_identity("https://github.com/Org/Repo.git") == ("github.com", "org/repo")),
        ("path safety", is_relative_path("docs/a.md") and not is_relative_path("../a.md")),
        ("client-data scan", client_data_reasons("call (212) 555-0147") == {"phone-nanp"}
         and not client_data_reasons("app.route")),
        ("exit status", exit_status([{"status": "fail"}]) == 1 and exit_status([{"status": "unknown"}]) == 2
         and exit_status([{"status": "warn"}]) == 0),
        ("rule table", set(OFFLINE_RULES) <= set(RULE_IDS) and all(rule in RULES for rule in OFFLINE_RULES)),
    ]
    bad = [name for name, ok in probes if not ok]
    for name, ok in probes:
        print(("ok   " if ok else "FAIL ") + name)
    return 1 if bad else 0


def _main(argv, *, cwd=None, ttn_root=None, host_root=None, scanner_path=None):
    first = (sys.argv[1:] if argv is None else list(argv))[:1]
    if first == ["--selftest"]:
        return smoke()
    ap = parser()
    args, extra = ap.parse_known_args(argv)  # without the sibling, render/lock options are unknown to the parser
    if repo_render is None and args.command in ("render", "lock"):  # the one guard, whatever the argv shape (ai3/C1b-R14)
        print("UNKNOWN: tools/repo_render.py is missing or unusable; render and lock cannot run", file=sys.stderr)
        return 2
    if extra:
        ap.parse_args(argv)  # reports the unrecognized arguments exactly as before
    if args.command == "check" and args.selftest:
        if args.repo or args.rule or args.mode != "offline" or args.json:
            print("--selftest runs its own offline fixtures", file=sys.stderr)
            return 2
        return selftest()
    if args.command == "check" and args.agents is not None and args.mode != "live":
        print("--agents binds the live S11 snapshot: use it with check --live", file=sys.stderr)
        return 2
    authority = {}
    for name, given, env, bound in (("ttn_root", getattr(args, "ttn_root", None), "AI3_TTN_ROOT", ttn_root),
                                    ("host_root", getattr(args, "host_root", None), "AI3_HOST_ROOT", host_root)):
        if bound is None and (given or os.environ.get(env)):
            authority[name] = {"path": str(given or os.environ[env]), "source": "flag" if given else "env " + env}
    ttn_root = ttn_root if ttn_root is not None else (authority.get("ttn_root") or {}).get("path")
    host_root = host_root if host_root is not None else (authority.get("host_root") or {}).get("path")
    if args.command in ("render", "lock"):
        base = Path(cwd) if cwd is not None else Path.cwd()
        if args.out:  # --out resolves against the same base as --repo (ai3/C1b-R8)
            args.out = Path(os.path.abspath(base / args.out))
        root = Path(ttn_root) if ttn_root is not None else TTN_MAIN
        try:  # the registry is read only at the commit whose root the host binding proves, as `check` reads it
            line = proven_authority_line(root, host_root, "HEAD" if "ttn_root" in authority else None)
        except (Unavailable, OSError, RuntimeError, ValueError) as exc:
            print("UNKNOWN: the registry of the ttn-dev-main checkout (origin/main, or HEAD for --ttn-root) is not read: "
                  f"its commit is not root-proven by the host binding ({exc})", file=sys.stderr)
            return 2
        return repo_render.run(args, os.path.abspath(base / (args.repo or ".")), args.command, root, line)
    try:
        directory = Path(cwd) if cwd is not None else Path.cwd()
        directory = Path(os.path.abspath(directory / (getattr(args, "repo", None) or ".")))
        given = getattr(args, "contract_repo", None) or os.environ.get("AI3_CONTRACT_REPO")
        ctx = Context(directory, getattr(args, "mode", "offline"),
                      Path(ttn_root) if ttn_root is not None else None,
                      Path(host_root) if host_root is not None else None, scanner_path=scanner_path,
                      contract_repo=Path(given) if given and args.command == "check" else None,
                      scratch_dir=getattr(args, "scratch_dir", None))
        if "ttn_root" in authority:
            ctx.registry_ref = "HEAD"
        ctx.agents_file = Path(os.path.abspath(args.agents)) if getattr(args, "agents", None) is not None else None
    except (OSError, RuntimeError, ValueError, Unavailable):
        if args.command != "check":
            print("UNKNOWN: checkout environment unavailable", file=sys.stderr)
            return 2
        ctx = SimpleNamespace(mode=args.mode, public_id="unknown", observed_at=datetime.now(timezone.utc).isoformat(),
                              index={}, observed_paths=set(), project_error=None, git_error="checkout environment unavailable")
    if args.command == "check":
        selected = args.rule or (RULE_IDS if args.mode == "live" else OFFLINE_RULES + REPORT_ONLY_RULES)
        if getattr(args, "host", False):
            selected = ("S06",)
        else:
            ctx.scope_project = getattr(ctx, "project_id", None)
        results = collect(ctx, selected)
        if authority:
            for row in results:
                row["authority_roots"] = authority
        return print_checks(results, args.json)
    if ctx.git_error:
        print("UNKNOWN: Git index cannot be observed", file=sys.stderr)
        return 2
    try:
        return ENTRY_POINTS[args.command](ctx, args)
    except InvalidDeclaration as exc:
        print("FAIL: " + str(exc), file=sys.stderr)
        return 1
    except Unavailable as exc:
        print("UNKNOWN: " + str(exc), file=sys.stderr)
        return 2


def fixture_write(root, path, value):
    dest = root / path
    dest.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(value, dict):
        value = json.dumps(value) + "\n"
    dest.write_bytes(value.encode("utf-8") if isinstance(value, str) else value)


def fixture_git(root, *args, input_data=None):
    for attempt in range(4):
        result = git(root, *args, fixture=True, input_data=input_data)
        # A lock left by a Git process that is still closing (slow disk or low memory) clears within moments.
        if not result.returncode or attempt == 3 or b".lock" not in result.stderr:
            break
        time.sleep(0.5 * (attempt + 1))
    if result.returncode:
        profile = Path(os.environ.get("USERPROFILE", "C:" + chr(92) + "Users")) / "TTN"
        said = re.sub(r'''(?<![A-Za-z])[A-Za-z]:[/\\][^\s'"]*''', lambda m: host_relative(m[0], profile),
                      result.stderr.decode("utf-8", "replace").strip())[:300]
        raise Unavailable(f"disposable fixture Git command failed: {args[0]} (exit {result.returncode}): {said}")
    return result.stdout


def fixture_orphan_worktree(checkout, branch, path):
    """A linked worktree on a fresh branch. `worktree add --orphan` is tried first; where this Git lacks it (or
    refuses), the branch is pointed at a synthetic empty commit and checked out plainly (feature-detect, ai3/C1b)."""
    try:
        fixture_git(checkout, "worktree", "add", "--orphan", "-b", branch, str(path))
        return
    except Unavailable:
        pass
    tree = fixture_git(checkout, "hash-object", "-t", "tree", "-w", "--stdin", input_data=b"").decode().strip()
    commit = (b"tree " + tree.encode() + b"\nauthor Fixture <t@example.invalid> 1 +0000\n"
              b"committer Fixture <t@example.invalid> 1 +0000\n\nSynthetic orphan\n")
    oid = fixture_git(checkout, "hash-object", "-t", "commit", "-w", "--stdin", input_data=commit).decode().strip()
    fixture_git(checkout, "update-ref", "refs/heads/" + branch, oid)
    fixture_git(checkout, "worktree", "add", str(path), branch)


FIXTURE_ID = "fixture-project"
FIXTURE_CASE = CASES + "fixture-case.md"
FIXTURE_CASE_TEXT = (
    "# Test case\n\n- Input ID: OI-FIXTURE-01\n- Field: Title\n"
    "- Check command: python -V\n- Expected result: exits 0\n"
)
FIXTURE_AGENT = """# Working in fixture

Project ID fixture-project | example | internal

- Start at [the docs index](docs/index.md). Use [the operator link](docs/owner.md) for the operating view.
- From the repo root, run `py -3 tools/repo.py list`. If Python is unavailable, open [the action list](docs/actions.md).
- Verify the checkout with `py -3 tools/repo.py check --offline`. Run the registered action for this task.
- Before editing, read the [applicable rules](docs/rules/index.md) and [active acceptance cases](docs/acceptance/index.md).
- Find related skills, agents, mods and sister projects in [the catalog](docs/reference/catalog.md).
- Use [the records guide](docs/records.md) for boards, handoffs, owner inputs and jobs.
- Board source `board.json` and [generated board](board.html).
- From the repo root, generate with `python tools/board.py generate` and check with `python tools/board.py check`.
- Work from the active PR line. Refresh the head and check projected PR size before pushing.
- Agents never write either Claude setup's settings files. Hook and mod activation belongs to the owner console.
- Keep secret values in their designated files. Use only approved location references in docs and records.
- Client shipments, destructive changes and external sends follow the existing owner authorization rules.

## First-action rules for this project

Read the rules index before making a change.
"""


def write_fixture_checkout(checkout):
    for path in OVERLAY:
        fixture_write(checkout, path, "# Fixture\n")
    fixture_write(checkout, PROJECT, {"project_id": FIXTURE_ID, "role": "operations", "delivery_profile": "internal",
                                      "component_scopes": [], "sister_projects": []})
    fixture_write(checkout, "tools/repo.ps1", render_action_shim(checkout))
    fixture_write(checkout, ACTIONS, {"actions": [{
        "id": "version", "owner": "fixture", "prerequisites": [], "cwd": ".",
        "command": ["python"], "arguments": ["-V"], "effects": "read only", "success_check": "exit 0",
    }]})
    fixture_write(checkout, CATALOG, {"entries": []})
    fixture_write(checkout, "AGENTS.md", FIXTURE_AGENT)
    fixture_write(checkout, "CLAUDE.md", "@AGENTS.md\n")
    fixture_write(checkout, "GEMINI.md", "@./AGENTS.md\n")
    fixture_write(checkout, "CODEX.md", CODEX_POINTER.decode())
    fixture_write(checkout, LOCK, {"source_commit": "a" * 40, "renderer_revision": "fixture",
                                    "schema_version": 1, "digests": {
        path: hashlib.sha256((checkout / path).read_bytes()).hexdigest()
        for path in ("AGENTS.md", "CLAUDE.md", "GEMINI.md", "CODEX.md", "ops/standard/BASELINE.md")
    }})
    fixture_write(checkout, "board.json", {"rows": []})
    fixture_write(checkout, "board.html", "<p>Fixture board</p>")
    fixture_write(checkout, "tools/board.py", "# Fixture board command\n")
    fixture_write(checkout, "docs/index.md", "# Index\n\n- [Architecture](architecture.md#fixture) - Read before edits.\n")
    fixture_write(checkout, "docs/owner.md", "# Operator\n\n[Published operator page](https://example.invalid/owner)\n")
    fixture_write(checkout, "docs/reference/catalog.md",
                  "# Catalog\n\n| Sister project | Project ID | Relationship |\n| --- | --- | --- |\n"
                  "| No registered sister projects visible to this audience | — | — |\n")
    fixture_write(checkout, RECORDS_GUIDE, "# Records\n\nCodex tasks: `" + RECORDS + "` in TTN.\n")
    fixture_write(checkout, ".gitignore",
                  "/.claude/worktrees/\n/.claude-ttn/worktrees/\n.env\n.env.*\nsecrets/\n/.ops-local/\ncodex-tasks-private/\n")
    fixture_write(checkout, ACCEPTANCE, "# Acceptance\n\n[Fixture case](cases/fixture-case.md#test-case)\n")
    fixture_write(checkout, FIXTURE_CASE, FIXTURE_CASE_TEXT)
    fixture_write(checkout, RECORDS + "fixture-job/brief.md", "Synthetic fixture brief.\n")
    fixture_write(checkout, RECORDS + "fixture-job/task.json", {"job_id": "fixture-job", "status": "draft"})


def bind_fixture_authorities(base, checkout, foreign, host, broken):
    worktree = (foreign if broken == "S06" else base) / "linked"
    fixture_orphan_worktree(checkout, "linked", worktree)
    registry = {"projects": {
        FIXTURE_ID: {"repos": [{"expected_remote": "https://example.invalid/fixtures/project.git"}], "sister_projects": [],
                     "visibility": "internal", "record_routes": {"codex-task": RECORDS, "operator": "https://example.invalid/owner"}},
        "foreign-project": {"repos": [{"expected_remote": "https://example.invalid/fixtures/foreign.git"}], "visibility": "internal"},
    }}
    ttn = base / "ttn"
    registry["projects"]["ttn-dev-main"] = {"repos": [{"expected_remote": TTN_REMOTE}], "visibility": "internal"}
    fixture_write(ttn, REGISTRY, registry)
    fixture_write(checkout, REGISTRY, registry)  # Candidate copy can never establish authority.
    fixture_git(ttn, "init", "-q", "-b", "main")
    fixture_git(ttn, "remote", "add", "origin", "https://github.com/" + TTN_REMOTE + ".git")
    fixture_git(ttn, "add", "--", REGISTRY)
    tree = fixture_git(ttn, "write-tree").strip()
    commit = (b"tree " + tree + b"\nauthor Fixture <t@example.invalid> 1 +0000\n"
              b"committer Fixture <t@example.invalid> 1 +0000\n\nSynthetic authority\n")
    root_commit = fixture_git(ttn, "hash-object", "-t", "commit", "-w", "--stdin", input_data=commit).decode().strip()
    fixture_git(ttn, "update-ref", "refs/heads/main", root_commit)
    fixture_git(ttn, "update-ref", APPROVED_LINE, root_commit)
    fixture_git(foreign, "remote", "add", "origin", "https://example.invalid/fixtures/foreign.git")
    fixture_write(host, "workspaces.json", {"schema": 1, "projects": {
        "ttn-dev-main": {"checkouts": [{"remote": TTN_REMOTE, "path": str(ttn), "main_clone": str(ttn),
                                         "root_commit": root_commit, "worktrees": []}]},
        FIXTURE_ID: {"checkouts": [{"remote": "https://example.invalid/fixtures/project.git", "path": str(checkout),
                                    "main_clone": str(checkout), "branch": "main",
                                    "worktrees": [str(worktree)]}]},
        "foreign-project": {"checkouts": [{"remote": "https://example.invalid/fixtures/foreign.git", "path": str(foreign),
                                           "main_clone": str(foreign), "branch": "main", "worktrees": []}]},
    }})


def index_fixture(checkout, broken):
    if broken == "S02":
        fixture_write(checkout, "CLAUDE.md", "@AGENTS.md\nextra instruction\n")
    elif broken == "S03":
        fixture_write(checkout, "docs/owner.md", "# Operator\n\n"
                      "[Page one](https://example.invalid/owner)\n[Page two](https://example.invalid/other)\n")
    elif broken == "S04":
        with (checkout / ".gitignore").open("ab") as stream:
            stream.write(b"/" + RECORDS.encode() + b"\n")
    elif broken == "S05":
        fixture_write(checkout, FIXTURE_CASE, FIXTURE_CASE_TEXT.replace("- Check command: python -V\n", ""))
    elif broken == "S08":
        fixture_write(checkout, RECORDS + "fixture-job/brief.md", "sk" + "-" + "A" * 40 + "\n")
    fixture_git(checkout, "add", "-A", ".")
    listed = [p.decode() for p in fixture_git(checkout, "ls-files", "-z").split(b"\0") if p]
    text = map_gen.render(set(listed), lambda path: (checkout / path).read_text(encoding="utf-8")
                          if path in listed else None)
    fixture_write(checkout, MAP, text + "stale line" + chr(10) if broken == "S13" else text)
    fixture_git(checkout, "add", "--", MAP)
    if broken == "S01":
        oid = decode(fixture_git(checkout, "hash-object", "-w", "--stdin", input_data=b"synthetic alias")).strip()
        fixture_git(checkout, "-c", "core.ignorecase=false", "update-index", "--add",
                    "--cacheinfo", f"100644,{oid},Agents.md")


def make_fixture(base, broken=None):
    checkout = base / "repo"
    foreign = base / "foreign"
    host = base / "host"
    checkout.mkdir(parents=True)
    foreign.mkdir()
    fixture_git(checkout, "init", "-q", "-b", "main")
    fixture_git(foreign, "init", "-q", "-b", "main")
    fixture_git(checkout, "remote", "add", "origin", "https://example.invalid/fixtures/project.git")
    write_fixture_checkout(checkout)
    bind_fixture_authorities(base, checkout, foreign, host, broken)
    index_fixture(checkout, broken)
    return checkout, host


def exercise_rule(rule, invoke):
    """Build good and bad local indexes and call the normal checker for each."""
    with tempfile.TemporaryDirectory(prefix="repo-check-") as directory:
        base = Path(directory)
        outcomes = []
        for fixture, violation in (("pass", None), ("fail", rule)):
            checkout, host = make_fixture(base / fixture, violation)
            outcomes.append(invoke(["check", "--offline", "--json", "--rule", rule, "--repo", str(checkout)],
                                   cwd=checkout, host_root=host, ttn_root=checkout.parent / "ttn"))
        return tuple(outcomes)


def selftest():
    import contextlib
    import io
    failures = 0
    for rule in OFFLINE_RULES:
        output = io.StringIO()
        try:
            with contextlib.redirect_stdout(output):
                good, bad = exercise_rule(rule, main)
        except (Unavailable, OSError) as exc:
            print(f"{rule}: fixture unavailable: {exc}")
            return 2
        print(f"{rule}: passing fixture exit {good}, failing fixture exit {bad}")
        if (good, bad) != (2 if rule in {"S01", "S02"} else 0, 1):
            failures += 1
            print(output.getvalue().strip())
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
