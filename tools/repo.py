"""Read-only repo checks and discoverable project actions for AI 3.0.

OVERLAY moves to ops/standard once C21 lands.
"""

import argparse
from collections import defaultdict
from contextlib import suppress
from datetime import datetime, timezone
from functools import cached_property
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
from types import SimpleNamespace
from urllib.parse import unquote, urlsplit


OFFLINE_RULES = ("S01", "S02", "S03", "S04", "S05", "S06", "S08", "S13")
RULE_IDS = tuple(f"S{number:02d}" for number in range(1, 14)) + ("S15",)
REPORT_ONLY_RULES = ("S15",)  # warnings only: never an exit 1 on existing main content
HERE = Path(__file__).resolve().parent
# The checker is distributed with this sibling. Load it independently of the audited cwd.
_git_spec = importlib.util.spec_from_file_location("repo_trusted_git", HERE / "trusted_git.py")
trusted_git = importlib.util.module_from_spec(_git_spec)
_bytecode = sys.dont_write_bytecode
try:
    sys.dont_write_bytecode = True
    _git_spec.loader.exec_module(trusted_git)
except (OSError, ImportError, SyntaxError):
    trusted_git = None
finally:
    sys.dont_write_bytecode = _bytecode
# `render` and `lock` live in the sibling module (ai3/C1b part 1).
_render_spec = importlib.util.spec_from_file_location("repo_render", HERE / "repo_render.py")
repo_render = importlib.util.module_from_spec(_render_spec)
_bytecode = sys.dont_write_bytecode
try:
    sys.dont_write_bytecode = True
    _render_spec.loader.exec_module(repo_render)
except (OSError, ImportError, SyntaxError):
    repo_render = None  # `check` (S01-S08) still runs; `render` and `lock` report UNKNOWN (exit 2)
finally:
    sys.dont_write_bytecode = _bytecode

# S13 renders MAP.md with the sibling generator (tools/map-gen.py); without it the rule is UNKNOWN.
_map_spec = importlib.util.spec_from_file_location("map_gen", HERE / "map-gen.py")
map_gen = importlib.util.module_from_spec(_map_spec)
_bytecode = sys.dont_write_bytecode
try:
    sys.dont_write_bytecode = True
    _map_spec.loader.exec_module(map_gen)
except (OSError, ImportError, SyntaxError):
    map_gen = None
finally:
    sys.dont_write_bytecode = _bytecode

# Live rules S07, S09-S12 (ai3/C1b part 2) live in a sibling module; without it they stay UNKNOWN.
_live_spec = importlib.util.spec_from_file_location("repo_live", HERE / "repo_live.py")
repo_live = importlib.util.module_from_spec(_live_spec)
_bytecode = sys.dont_write_bytecode
try:
    sys.dont_write_bytecode = True
    sys.modules[_live_spec.name] = repo_live
    _live_spec.loader.exec_module(repo_live)
except (OSError, ImportError, SyntaxError):
    repo_live = None
finally:
    sys.dont_write_bytecode = _bytecode

TTN_MAIN = Path(r"C:\Users\hudna\TTN")
TTN_REMOTE = "ttn-repo/ttn-dev-main"
PROJECT = "ops/project.json"
ACTIONS = "ops/actions.json"
CATALOG = "ops/catalog.json"
LOCK = "ops/standard.lock.json"
REGISTRY = "ops/registry/projects.json"
MIGRATION = "docs/rules/claude-migration.md"
RECORDS = "ledger/codex-tasks/"
RECORDS_GUIDE = "docs/records.md"
ACCEPTANCE = "docs/acceptance/index.md"
CASES = "docs/acceptance/cases/"
OVERLAY = (
    "README.md", "AGENTS.md", "CLAUDE.md", "GEMINI.md", ".gitignore",
    PROJECT, ACTIONS, CATALOG, "ops/local-instructions.md", LOCK,
    "ops/standard/BASELINE.md", "tools/repo.py", "tools/repo.ps1",
    "docs/index.md", "docs/owner.md", "docs/architecture.md",
    "docs/actions.md", RECORDS_GUIDE, "docs/rules/index.md",
    "docs/reference/catalog.md", "docs/security/locations.md", ACCEPTANCE,
    "automation/skills/README.md", "automation/agents/README.md",
    "automation/mods/README.md",
)
PRIVATE_PROBES = ("codex-tasks-private/x", "ledger/codex-tasks-private/x")
CANONICAL_PROBE = RECORDS + "__repo_check_probe__/brief.md"
MAP = "MAP.md"
SAFE_PATHS = frozenset(OVERLAY) | {MAP,
    REGISTRY, MIGRATION, "workspaces.json", "runtime/active.json", "Git index",
    *PRIVATE_PROBES, CANONICAL_PROBE,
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


def decode(raw):
    try:
        return raw.decode("utf-8-sig")
    except UnicodeError as exc:
        raise Unavailable("text is not valid UTF-8") from exc


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def reject_json_constant(_value):
    raise ValueError("nonstandard JSON number")


def json_object(raw):
    try:
        value = json.loads(decode(raw), object_pairs_hook=unique_pairs, parse_constant=reject_json_constant)
    except (ValueError, RecursionError) as exc:
        raise Unavailable("JSON is malformed or ambiguous") from exc
    if not isinstance(value, dict):
        raise Unavailable("JSON root is not an object")
    return value


def child_env():
    if trusted_git is None:
        raise Unavailable("trusted Git environment helper is unavailable")
    env = trusted_git.hardened_env()
    for key in tuple(env):
        if key.upper() in {"HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE"}:
            env.pop(key)
    if os.name == "nt":
        dirs = [r"C:\Program Files\Git\cmd", r"C:\Program Files (x86)\Git\cmd",
                r"C:\Windows\System32", r"C:\Windows\System32\WindowsPowerShell\v1.0"]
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
    env.update(GIT_OPTIONAL_LOCKS="0", GIT_CONFIG_COUNT="0", GIT_NO_LAZY_FETCH="1",
               GIT_NO_REPLACE_OBJECTS="1", GIT_ALLOW_PROTOCOL="")
    if fixture:
        env["GIT_TEMPLATE_DIR"] = ""
    tool = trusted_git.trusted_git(path_env=env["PATH"])
    if tool is None:
        raise Unavailable("trusted Git executable is unavailable")

    try:
        # Ignore each machine’s global exclusions so the S04 probes measure checkout policy.
        command = [tool, "-c", "core.fsmonitor=false", "-c", f"core.excludesFile={os.devnull}",
                   "-C", str(root), *args]
        return subprocess.run(command, env=env, capture_output=True, timeout=30, input=input_data,
                              stdin=subprocess.DEVNULL if input_data is None else None)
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


class Context:
    def __init__(self, directory, mode, ttn_root, host_root, *, scanner_path=None):
        self.root = directory
        self.mode = mode
        self.index = {}
        self.git_error = None
        self.project = {}
        self.project_id = "unknown"
        self.project_error = None
        self.ttn_root = TTN_MAIN if ttn_root is None else ttn_root
        self._host_root = host_root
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
        if discover_root(root) != root:
            raise Unavailable("TTN binding is not its own repository root")
        origin = decode(git_output(root, "config", "--local", "--get", "remote.origin.url")).rstrip("\r\n")
        if origin_identity(origin, allow_slug=False) != origin_identity(TTN_REMOTE):
            raise Unavailable("TTN origin disagrees with the independent binding")
        revision = decode(git_output(root, "rev-parse", "--verify", "HEAD^{commit}")).strip()
        if not SHA.fullmatch(revision):
            raise Unavailable("TTN authority revision is unavailable")
        roots = set(decode(git_output(root, "rev-list", "--max-parents=0", revision)).splitlines())
        if roots != pins:
            raise Unavailable("TTN root commit disagrees with the independent binding")
        return revision

    def authority_bytes(self, path):
        return git_output(self.ttn_root, "show", f"{self.authority_revision}:{path}")

    def registry(self):
        if not hasattr(self, "_registry"):
            self._registry = json_object(self.authority_bytes(REGISTRY))
        return self._registry

    def workspaces(self):
        if not hasattr(self, "_workspaces"):
            self._workspaces = json_object(read_bytes(self.host_root / "workspaces.json"))
        return self._workspaces


class Check:
    def __init__(self, context, rule):
        self.ctx = context
        self.rule = rule
        self.results = []

    def emit(self, status, observed, *paths):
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

    def finish(self):
        if all(row["status"] == "info" for row in self.results):
            self.emit("pass", "Applicable checkout evidence agrees")
        return self.results


def exit_status(results):
    statuses = {result["status"] for result in results}
    if "fail" in statuses:
        return 1
    return 2 if "unknown" in statuses else 0


FENCE = re.compile(r"^\s{0,3}(\x60{3,}|~{3,})")
ATX_OPEN = re.compile(r"^ {0,3}#{1,6}[ \t]+")
HEADING_MARKUP = re.compile(r"[\[\]<>\\&]")  # backticks and asterisks leave the renderer's slug unchanged
HTML_BLOCK_START = re.compile(r" {0,3}</?[A-Za-z]")
LIST_START = re.compile(r"(?:[-*+]|[0-9]{1,9}[.)])(?:[ \t]|$)")
WRAPPED_EMPHASIS = re.compile(r"(_{1,2})([^\s_](?:[^_]*[^\s_])?)\1")
INTRAWORD_UNDERSCORES = re.compile(r"(?:[^_]|(?<=[^\W_])_+(?=[^\W_]))*")
STANDALONE_ANCHOR = re.compile(r"""\s{0,3}<a\s+(?:id|name)\s*=\s*(?:"([\w.:-]+)"|'([\w.:-]+)')\s*>\s*</a>\s*""", re.I)


def prose_lines(text):
    fence = None
    for line in text.splitlines():
        marker = FENCE.match(line)
        if marker:
            token = marker[1]
            if fence is None:
                fence = token
            elif token.startswith(fence) and not line[marker.end():].strip():
                fence = None
        elif fence is None:
            yield line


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


# --- target validation: every destination the raw text could carry, never a set of routes -------------------

MAX_NESTING = 32
UNSUPPORTED_DESTINATION = "link destination uses an unsupported or unclosed form"
UNSUPPORTED_HTML = "raw HTML link construct is unsupported or unclosed"
INLINE_OPEN = re.compile(r"\]\(")
SKIP_SPACE = re.compile(r"[ \t\r\n]*")
# A bare destination ends only at an ASCII space, tab, line ending or control character, at a parenthesis or at a
# backslash. Unicode whitespace (U+00A0, U+2028, U+0085, ...) stays inside it, as in the rendered href.
BARE_RUN = re.compile(r"[^\x00-\x20\x7f()\\]*")
ASCII_SPACE = " \t\r\n"
ANGLE_RUN = re.compile(r"[^<>\\\n]*")
# A reference definition's delimiter: a label and "]:" at the start of a line or after container markers
# (quote, list), with the destination on the same line or the next one.
DEFINITION_PREFIX = r"(?m)^(?:[ \t]*(?:>|[-*+]|[0-9]{1,9}[.)]))*[ \t]*\["
DEFINITION = re.compile(DEFINITION_PREFIX + r"[^\]\n]+\]:[ \t]*(?:\r?\n[ \t]*)?")
DEFINITION_OPEN = re.compile(DEFINITION_PREFIX)  # a label that may span lines or hold "\]" is scanned by label_end
AFTER_COLON = re.compile(r"[ \t]*(?:\r?\n[ \t]*)?")
BLANK_AFTER = re.compile(r"[ \t\r]*")
DEFINITION_ANGLE = re.compile(r"<([^<>\n]*)>")
DEFINITION_BARE = re.compile(r"[^ \t\r\n]+")
HTML_TAG_OPEN = re.compile(r"<([A-Za-z][A-Za-z0-9-]*)")
HTML_TAG_END = re.compile(r"[ \t\r\n\x0b\x0c>/]")
HTML_SPACE = re.compile(r"[ \t\r\n\x0b\x0c]*")
HTML_ATTRIBUTE = re.compile(r"""([^\x00-\x20\x7f"'<>/=]+)""")
HTML_EQUALS = re.compile(r"[ \t\r\n\x0b\x0c]*=[ \t\r\n\x0b\x0c]*")
HTML_UNQUOTED = re.compile(r"""[^\x00-\x20\x7f"'=<>\x60]+""")
HTML_LINK_ATTRIBUTES = frozenset({"href", "src"})
HTML_OTHER_ATTRIBUTES = frozenset({"srcset", "poster", "action", "formaction", "background", "cite", "longdesc",
                                   "usemap", "ping", "manifest", "codebase", "data", "xlink:href"})


def scan_link_destination(text, at):
    """Decode the destination after "](" (text[at:] follows it): (destination, None) or (None, reason).

    One forward scan. The angle form stops at "<", ">" or a line end. The bare form stops at whitespace and
    decodes balanced parentheses (at most MAX_NESTING deep, so a scan started by one "](" passes at most that many
    later ones) and backslash escapes of ASCII punctuation (any other backslash is literal); an unbalanced
    parenthesis or an unclosed form is reported, never guessed. Work is bounded per start, so the whole text is scanned in linear time."""
    size = len(text)
    at = SKIP_SPACE.match(text, at).end()
    if at >= size:
        return None, UNSUPPORTED_DESTINATION
    if text[at] == "<":
        end = ANGLE_RUN.match(text, at + 1).end()
        if end >= size or text[end] != ">":
            return None, UNSUPPORTED_DESTINATION
        destination, after = text[at + 1:end], text[end + 1:end + 2]
    else:
        parts, end, depth = [], at, 0
        while True:
            run = BARE_RUN.match(text, end)
            parts.append(run[0])
            end = run.end()
            char = text[end:end + 1]
            following = text[end + 1:end + 2]
            if char == "(":
                depth += 1
                if depth > MAX_NESTING:
                    return None, UNSUPPORTED_DESTINATION
                parts.append(char)
            elif char == ")" and depth:
                depth -= 1
                parts.append(char)
            elif char == "\\":
                # A backslash escapes ASCII punctuation; before anything else it is a literal backslash.
                if following and following in string.punctuation:
                    parts.append(following)
                    end += 1
                else:
                    parts.append(char)
            else:
                break
            end += 1
        if depth:
            return None, UNSUPPORTED_DESTINATION
        destination, after = "".join(parts), text[end:end + 1]
    if after == ")" or (after and after in ASCII_SPACE):
        return destination, None
    return None, UNSUPPORTED_DESTINATION


def label_end(text, at):
    """Index of the "]" that closes a link label opened just before text[at], or -1.

    The label may span lines (never a blank one) and may hold an escaped bracket; an unescaped "[" cannot be in it.
    One forward scan that stops at the next unescaped bracket, so scans started at later lines never overlap."""
    size, position = len(text), at
    while position < size:
        char = text[position]
        if char == "\\" and text[position + 1:position + 2] and text[position + 1] in string.punctuation:
            position += 2
            continue
        if char == "]":
            return position
        if char == "[":
            return -1
        if char == "\n":
            blank = BLANK_AFTER.match(text, position + 1)
            if blank.end() >= size or text[blank.end()] == "\n":
                return -1
        position += 1
    return -1


def definition_starts(text):
    """Where the destination part of each reference definition begins (just after "]:" and its separator): a
    single-line label as before, plus labels that span lines or hold an escaped bracket."""
    starts = {match.end() for match in DEFINITION.finditer(text)}
    for match in DEFINITION_OPEN.finditer(text):
        end = label_end(text, match.end())
        if end > match.end() and text[end + 1:end + 2] == ":":
            starts.add(AFTER_COLON.match(text, end + 2).end())
    return sorted(starts)


def definition_destinations(text, note):
    for start in definition_starts(text):
        first = text[start:start + 1]
        if not first or first in ASCII_SPACE:
            continue  # "[label]:" with nothing after it is not a definition
        if first == "<":
            angle = DEFINITION_ANGLE.match(text, start)
            if angle is None:
                note(UNSUPPORTED_DESTINATION)
            else:
                yield angle[1]
        elif first == ">":
            note(UNSUPPORTED_DESTINATION)  # a definition continued inside a block quote
        else:
            yield DEFINITION_BARE.match(text, start)[0]


def html_destinations(text, note):
    # A read starts at each "<" plus a letter, overlapping reads included, so a malformed outer tag never consumes
    # an inner one. A tag not closed by ">", an attribute not set off by whitespace, or a quoted value holding "<"
    # or a line ending is reported: the rendered page may read it differently.
    for opened in HTML_TAG_OPEN.finditer(text):
        position = opened.end()
        if not HTML_TAG_END.match(text, position):
            continue  # "<name" followed by anything else (an angle destination, an autolink) is not an open tag
        if opened[1].lower() == "base":
            note("raw HTML base can change every link destination")
        # HTML's tokenizer reads a "/" right after the tag name that is not "/>" as a separator before an attribute
        separated = text[position:position + 1] == "/" and text[position + 1:position + 2] != ">"
        position += separated
        while True:
            gap = HTML_SPACE.match(text, position).end()
            char = text[gap:gap + 1]
            if char == ">" or (char == "/" and text[gap + 1:gap + 2] == ">"):
                break
            attribute = HTML_ATTRIBUTE.match(text, gap) if char and (gap > position or separated) else None
            separated = False
            if attribute is None:
                note(UNSUPPORTED_HTML)  # unclosed, a stray character, or no whitespace before the attribute
                break
            position, value = attribute.end(), None
            equals = HTML_EQUALS.match(text, position)
            if equals:
                at = equals.end()
                quote = text[at:at + 1]
                if quote and quote in "\"'":
                    close = text.find(quote, at + 1)
                    if close < 0:
                        note(UNSUPPORTED_HTML)
                        break
                    value, position = text[at + 1:close], close + 1
                    if "<" in value or "\n" in value or "\r" in value:
                        note(UNSUPPORTED_HTML)
                else:
                    unquoted = HTML_UNQUOTED.match(text, at)
                    if unquoted is None:
                        note(UNSUPPORTED_HTML)
                        break
                    value, position = unquoted[0], unquoted.end()
            name = attribute[1].lower()
            if name in HTML_OTHER_ATTRIBUTES:
                note(UNSUPPORTED_HTML)
            elif name in HTML_LINK_ATTRIBUTES and value is not None:
                if "&" in value:
                    note(UNSUPPORTED_HTML)
                else:
                    yield value


def link_destinations(text, note):
    """Every destination in the raw text: each literal "](", each reference definition (used or not), each HTML
    href or src. Fences, comments, code spans and image alt text are included: this is lint, not rendering."""
    for match in INLINE_OPEN.finditer(text):
        destination, reason = scan_link_destination(text, match.end())
        if destination is None:
            note(reason)
        else:
            yield destination
    yield from definition_destinations(text, note)
    yield from html_destinations(text, note)


def plain_paragraph_line(line):
    """True for a line that, alone, is a plain one-line paragraph (not a list row, quote, heading, HTML, fence,
    rule, table row, reference or indented code)."""
    stripped = line.strip()
    indent = line[:len(line) - len(line.lstrip(" \t"))]
    return bool(stripped) and "\t" not in indent and len(indent) <= 3 and stripped[0] not in "#>|<[`~" \
        and not LIST_START.match(stripped) and not RULE_ONLY.fullmatch(stripped)


def emphasis_free(title):
    """The heading text the renderer slugs, or None when underscores may be emphasis it removes: underscores inside
    a word stay (the slug keeps them); a title wholly wrapped in one or two underscore marks loses them."""
    if "_" not in title or INTRAWORD_UNDERSCORES.fullmatch(title):
        return title
    wrapped = WRAPPED_EMPHASIS.fullmatch(title)
    return wrapped[2] if wrapped and "_" not in wrapped[2] else None


def anchor_evidence(text):
    """What a Markdown page proves about its own anchors: (set of anchors, uncertain).

    A simple ATX or setext heading has the renderer's known slug; a standalone <a id> or <a name> line outside a
    fence is explicit. A heading with markup, or a slug shared by two headings, makes the page uncertain, and a
    shared slug is proven for nobody. An id written inside prose, code or a fence proves nothing."""
    ids, seen, uncertain = set(), {}, False
    paragraph, comment, block = [], False, False
    for line in prose_lines(text):
        if comment:  # a comment renders nothing: its lines prove nothing
            comment = "-->" not in line
            continue
        opens = line.find("<!--")
        if opens >= 0:
            uncertain, paragraph, block = True, [], False
            comment = "-->" not in line[opens + 4:]
            continue
        bare = line.strip()
        if not bare:
            paragraph, block = [], False
            continue
        if block:  # an HTML block runs to the next blank line and renders no Markdown heading
            continue
        explicit = STANDALONE_ANCHOR.fullmatch(line)
        if explicit:
            ids.add(explicit[1] or explicit[2])
            paragraph = []
            continue
        if HTML_BLOCK_START.match(line):
            uncertain, paragraph, block = True, [], True
            continue
        opening = ATX_OPEN.match(line)
        title = ""
        if opening:
            title = line[opening.end():].strip()
            closing = title.rstrip("#")
            if closing != title and (not closing or closing[-1] in " \t"):
                title = closing.strip()
            paragraph = []
        elif (not bare.strip("=") or not bare.strip("-")) and len(line) - len(line.lstrip(" ")) <= 3:
            # A setext underline titles only a one-line plain paragraph; below a longer or non-plain one the
            # renderer's title is not modelled, so the page is uncertain and proves nothing from it.
            if paragraph and len(paragraph) == 1 and plain_paragraph_line(paragraph[0]):
                title = paragraph[0].strip()
            elif paragraph:
                uncertain = True
            paragraph = []
        else:
            paragraph.append(line)
            continue
        if not title:
            continue
        if HEADING_MARKUP.search(title):
            uncertain = True
            continue
        title = emphasis_free(title)
        if title is None:
            uncertain = True
            continue
        slug = re.sub(r"[^\w\- ]", "", title.lower().strip()).replace(" ", "-")
        if slug:
            seen[slug] = seen.get(slug, 0) + 1
    uncertain = uncertain or any(count > 1 for count in seen.values())
    return frozenset(ids | {slug for slug, count in seen.items() if count == 1}), uncertain


def anchor_evidence_for(check, resolved, anchors):
    if resolved not in anchors:
        try:
            anchors[resolved] = anchor_evidence(check.ctx.text(resolved))
        except Unavailable as exc:
            check.unknown(str(exc), resolved)
            anchors[resolved] = None
    return anchors[resolved]


def check_links(check, source, body, anchors=None):
    """Validate every destination the raw text could carry. Emits rows only; it returns no routes, because
    navigation is proven separately by route_targets."""
    if anchors is None:
        anchors = {}
    reported = set()

    def note(reason):
        if reason not in reported:
            reported.add(reason)
            check.unknown(reason, source)

    for url in link_destinations(body, note):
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
            if evidence is not None and anchor not in evidence[0]:
                if evidence[1]:
                    check.unknown("relative Markdown anchor cannot be proven (ambiguous or unsupported heading)",
                                  source, resolved)
                else:
                    check.fail("relative Markdown anchor does not exist", source, resolved)


# --- positive navigation: a small reader of the leading ordinary blocks -----------------------------------

BACKTICKS = re.compile(r"\x60+")
PLAIN_TEXT = re.compile(r"(?:[^\[\]\\<>&!]|!(?!\[))+")
SIMPLE_LINK = re.compile(r"\[([^\[\]\\<>&]*)\]\((<[^<>\\\n]+>|[^\s()<>\[\]\\\"'\x60]+)\)")
LIST_ROW = re.compile(r"(?:[-*+]|[0-9]{1,9}[.)])[ \t]+(?=\S)")
ATX_ROW = re.compile(r"#{1,6}[ \t]+(?=\S)")
RULE_ONLY = re.compile(r"[-=*_+~ \t]+")


def line_links(line):
    """Destinations of the visible simple links in one line, or None when the line holds anything unmodelled.

    Complete same-line code spans are skipped (a link inside one does not count); every other bracket, escape,
    angle bracket, ampersand or image marker is outside the model."""
    runs = list(BACKTICKS.finditer(line))
    closing, latest = [None] * len(runs), {}
    for number in range(len(runs) - 1, -1, -1):
        length = runs[number].end() - runs[number].start()
        closing[number] = latest.get(length)
        latest[length] = number
    pieces, position, number = [], 0, 0
    while number < len(runs):
        if closing[number] is None:
            return None
        pieces.append(line[position:runs[number].start()])
        position = runs[closing[number]].end()
        number = closing[number] + 1
    pieces.append(line[position:])
    links = []
    for piece in pieces:
        at = word = 0  # word: where the whitespace-delimited word holding the next link begins
        while at < len(piece):
            link = SIMPLE_LINK.match(piece, at)
            if link:
                # GFM's extended autolink (www. or a scheme with ://) runs to the next whitespace, so it swallows a
                # link that follows it in the same word: that line renders one external link and no route.
                prefix = piece[word:at]
                if not link[1].strip() or ":" in prefix or "www." in prefix.lower():
                    return None
                links.append(link[2][1:-1] if link[2].startswith("<") else link[2])
                at = word = link.end()
                continue
            plain = PLAIN_TEXT.match(piece, at)
            if plain is None:
                return None
            gap = max(plain[0].rfind(char) for char in ASCII_SPACE)
            if gap >= 0:
                word = at + gap + 1
            at = plain.end()
    return links


def route_reading(text):
    """(destinations, complete): the visible links of the leading run of ordinary blocks, read from byte zero.

    Blocks are plain ATX headings, plain paragraphs and flat list rows. A block is credited only once it is
    complete; the first unmodelled line (indentation or an indented-code list row, fence, rule, quote, HTML, image,
    escape, reference, unfinished bracket, a bare carriage return inside a line) ends the reading, the block in
    progress earns nothing, and complete is False."""
    credited, block = [], []
    for raw in text.split("\n"):
        line = raw.rstrip("\r")
        if not line.strip():
            credited += block
            block = []
            continue
        if line[0] in " \t" or "\r" in line or FENCE.match(line) or RULE_ONLY.fullmatch(line):
            return credited, False
        heading = ATX_ROW.match(line)
        row = heading or LIST_ROW.match(line)
        if row:
            spacing = row[0][len(row[0].rstrip(" \t")):]
            if not heading and (len(spacing) > 4 or "\t" in spacing):
                return credited, False  # five or more spaces after the marker start an indented code block
            credited += block
            block = []
            line = line[row.end():]
        elif line[0] == "#":
            return credited, False
        links = line_links(line)
        if links is None:
            return credited, False
        block += links
        if heading:
            credited += block
            block = []
    return credited + block, True


def route_witnesses(text):
    """Literal destinations of the visible links in the leading ordinary blocks (see route_reading)."""
    return route_reading(text)[0]


def route_targets(check, source, text, anchors):
    """(routes, complete): tracked files the leading blocks of text really link to, each target resolved and
    each fragment proven, and whether the reader reached the end of the text."""
    routes = set()
    witnesses, complete = route_reading(text)
    for url in witnesses:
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
            if evidence is None or anchor not in evidence[0]:
                continue
        routes.add(resolved)
    return routes, complete


INCOMPLETE_ROUTES = "link evidence is incomplete: the reader stopped at a construct it does not model"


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
        if path.startswith("docs/") and path.lower().endswith(".md"):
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

    # C1b: the approved release supplies the independent profile inventory.
    check.unknown("approved delivery-profile inventory awaits release verification", LOCK)


AGENT_ROUTES = (
    "docs/index.md", "docs/owner.md", "docs/actions.md", "docs/rules/index.md",
    ACCEPTANCE, "docs/reference/catalog.md", RECORDS_GUIDE,
)
FIRST_RULE_LINES = (
    r"tools/repo\.py\s+list", r"tools/repo\.py\s+check\s+--offline",
    r"board\s+source", r"generate.+check", r"active\s+pr\s+line",
    r"settings\s+files", r"owner\s+console", r"secret\s+values",
    r"destructive\s+changes", r"first-action\s+rules",
)
INSTRUCTIONS = {"AGENTS.md", "AGENTS.override.md", "CLAUDE.md", "GEMINI.md"}
PINNED_OUTPUTS = {"AGENTS.md", "CLAUDE.md", "GEMINI.md", "ops/standard/BASELINE.md"}


def check_root_instructions(check):
    ctx = check.ctx
    for path, expected in (("CLAUDE.md", (b"@AGENTS.md\n",)),
                           ("GEMINI.md", (b"@./AGENTS.md\n",))):
        observed = check.read(path, "bytes")
        if observed is not None and observed not in expected:
            check.fail("root instruction pointer has extra or different bytes", path)
    body = check.read("AGENTS.md")
    if body is not None:
        content = "\n".join(prose_lines(body))
        anchors = {}
        check_links(check, "AGENTS.md", body, anchors)
        routes, complete = route_targets(check, "AGENTS.md", body, anchors)
        missing = [path for path in AGENT_ROUTES if path not in routes]
        for path in missing:
            check.fail("root instructions omit a required route", "AGENTS.md", path)
        if missing and not complete:
            check.unknown(INCOMPLETE_ROUTES, "AGENTS.md")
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
        client = {"CLAUDE.md": "Claude (TTN and Dev profiles)", "GEMINI.md": "Gemini"}.get(canonical, "Codex")
        override = posixpath.join(parent, "AGENTS.override.md").casefold()
        shadowed = canonical == "AGENTS.md" and override in folded
        entry = "superseded by AGENTS.override.md" if shadowed else "effective checkout entry"
        scope = "component scope" if parent else "root scope"
        check.emit("info", f"{client}: {canonical} is {entry} at {scope}", path)


def check_instruction_pins(check):
    ctx = check.ctx
    # C1b: independently render the pinned release and verify the migration receipt.
    check.unknown("independent release and migration evidence unavailable offline", LOCK)
    pin = check.read(LOCK, "json")
    if pin is not None:
        if not isinstance(pin.get("source_commit"), str) or not SHA.fullmatch(pin["source_commit"]):
            check.fail("lock file has no full source commit", LOCK)
        if not pin.get("renderer_revision") or not pin.get("schema_version"):
            check.fail("lock file does not bind both renderer and schema revisions", LOCK)
        digests = pin.get("digests")
        if not isinstance(digests, dict) or not PINNED_OUTPUTS <= digests.keys():
            check.fail("lock file does not pin all required instruction outputs", LOCK)
        if isinstance(digests, dict):
            for path, digest in sorted(digests.items()):
                if not is_relative_path(path) or not isinstance(digest, str) or not DIGEST.fullmatch(digest):
                    check.fail("lock file has an unsafe target or invalid digest", LOCK)
                    continue
                data = check.read(path, "bytes")
                if data is not None and hashlib.sha256(data).hexdigest() != digest:
                    check.fail("tracked instruction output differs from its pinned digest", LOCK, path)
    if ctx.project_id == "ttn-dev-main" or "docs/ai3/standard/AI3-STANDARD.md" in ctx.index:
        migration = check.read(MIGRATION)
        if migration is not None and not all(re.search(pattern, migration, re.I) for pattern in
                                              (r"\bcommit\b", r"\bdigest\b|\bsha-?256\b", r"\blines?\b",
                                               r"\bdestination\b", r"\bread[- ]back\b")):
            check.fail("TTN migration map lacks source, destination or read-back evidence", MIGRATION)


def check_s02(check):
    check_root_instructions(check)
    check_instruction_scopes(check)
    check_instruction_pins(check)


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


def interpreter_operand(interpreter, options):
    operands = iter(options)
    if interpreter in {"powershell", "pwsh"}:
        for flag in map(str.lower, operands):
            if flag in {"-file", "-f"}:
                return next(operands, "")
            if flag == "-executionpolicy":
                next(operands, None)
            elif flag not in {"-nologo", "-noprofile", "-noninteractive", "-sta", "-mta", "-version", "-help"}:
                raise Unavailable("interpreter command entry point is unavailable for offline validation")
    elif interpreter in {"python", "python3", "py", "node", "bash", "sh", "ruby", "cmd"}:
        python = interpreter in {"python", "python3", "py"}
        for arg in operands:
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
        if active and (not is_relative_path(receipt) or not receipt.startswith("ledger/put-live/")):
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
    for line in prose_lines(rendered):
        if not line.lstrip().startswith("|"):
            continue
        cells = [cell.strip().strip("\x60") for cell in line.strip().strip("|").split("|")]
        if len(cells) < 3:
            continue
        if cells[0] == "No registered sister projects visible to this audience":
            empty += 1
        elif ID.fullmatch(cells[1]) and cells[2] and cells[2] != "---":
            table.append((cells[1], cells[2]))
    if len(table) != len(set(table)) or set(table) != desired or empty != int(not desired):
        check.fail("rendered sister rows differ from the approved visible relationships", "docs/reference/catalog.md", REGISTRY)


def render_action_shim(root):
    target = str(root / "tools" / "repo.py").replace("'", "''")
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
    invocation = re.search(r"(?m)^& \$launcher\.Source -3 -I '((?:[^'\r\n]|'')+)' @args$", body)
    target = Path(invocation[1].replace("''", "'")) if invocation else None
    if not target or not target.is_absolute() or body != render_action_shim(target.parent.parent):
        check.fail("shim differs from its approved literal rendering", "tools/repo.ps1")
        return
    try:
        registered_candidate(check.ctx)
        host = check.ctx.workspaces()["projects"][check.ctx.project_id]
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
        if not any(body == render_action_shim(clone) for clone in clones):
            check.fail("shim differs from the registered main checkout rendering", "tools/repo.ps1", "workspaces.json")
    except (Unavailable, KeyError, TypeError):
        check.unknown("cannot verify the shim target against a trusted checkout binding", "tools/repo.ps1")


def check_s03(check):
    check_action_shim(check)
    index = check.read("docs/index.md")
    if index is not None:
        anchors = {}
        check_links(check, "docs/index.md", index, anchors)
        routes, complete = route_targets(check, "docs/index.md", index, anchors)
        if not {path for path in routes if path.lower().endswith(".md") and path != "docs/index.md"}:
            check.fail("docs index has no tracked guide routes", "docs/index.md")
            if not complete:
                check.unknown(INCOMPLETE_ROUTES, "docs/index.md")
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


def ignore_probe(check, policy_root, path, expected):
    result = git(policy_root, "check-ignore", "--no-index", "-q", "--", path)
    if result.returncode not in (0, 1):
        check.unknown("Git ignore probe returned no decision", ".gitignore", path)
    elif (result.returncode == 0) != expected:
        check.fail("private probe is addable" if expected else "canonical new brief is ignored", ".gitignore", path)


def check_record_pair(check, job, files, spelling=RECORDS):
    # files hold canonical-prefix names; spelling is the prefix case the index actually uses for them.
    task = RECORDS + job + "/task.json"
    brief = RECORDS + job + "/brief.md"
    if task not in files:
        # C1b: historical material alone cannot identify an independently recorded task.
        check.unknown("recording status is unavailable without a task or independent receipt", task)
        return
    data = check.read(spelling + task[len(RECORDS):], "json")
    if data is None:
        return
    if data.get("job_id", job) != job:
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


def ignore_scratch(root):
    # tempfile.gettempdir() can write a probe before returning its selected directory.
    configured = tempfile.tempdir or next((os.environ[k] for k in ("TMPDIR", "TEMP", "TMP") if os.getenv(k)), None)
    path = os.fsdecode(configured or (Path.home() / "AppData/Local/Temp" if os.name == "nt" else "/tmp"))
    if not Path(path).is_absolute():
        raise Unavailable("ignore policy scratch requires an absolute path")
    scratch = host_path(path, root)
    if scratch.is_relative_to(root):
        raise Unavailable("ignore policy scratch must be outside the audited checkout")
    return scratch


def check_ignore_policy(check):
    ctx = check.ctx
    with tempfile.TemporaryDirectory(prefix="repo-ignore-", dir=ignore_scratch(ctx.root)) as folder:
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
        for parent in sorted(policy_dirs):
            ignore_probe(check, policy_root, parent + "/codex-tasks-private/x", True)
        for path in (*PRIVATE_PROBES, "a/b/c/codex-tasks-private/x", ".env", "a/.env.local",
                     "a/secrets/x", ".ops-local/x", ".claude/worktrees/x", ".claude-ttn/worktrees/x"):
            ignore_probe(check, policy_root, path, True)
        ignore_probe(check, policy_root, CANONICAL_PROBE, False)


def check_s04(check):
    ctx = check.ctx
    try:
        check_ignore_policy(check)
    except (Unavailable, OSError, RuntimeError):
        check.unknown("independent ignore policy scratch or Git evidence is unavailable", ".gitignore")
    guide = check.read(RECORDS_GUIDE)
    if guide is not None and RECORDS not in guide:
        check.fail("records guide omits the canonical Codex task authority", RECORDS_GUIDE)
    records = defaultdict(set)
    for path in ctx.index:
        parts = path.casefold().split("/")
        private = (bool({"codex-tasks-private", "secrets"}.intersection(parts)) or parts[0] == ".ops-local"
                   or parts[:2] in ([".claude", "worktrees"], [".claude-ttn", "worktrees"]))
        if private or any(p == ".env" or p.startswith(".env.") for p in parts):
            if parts[-1] == ".env.example" and not private:
                check.unknown("tracked example requires documented value-free approval", path)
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
            if len(tail) > 1:
                records[path[:len(RECORDS)], tail[0]].add(RECORDS + path[len(RECORDS):])
    for (spelling, job), files in sorted(records.items()):
        check_record_pair(check, job, files, spelling)


CASE_FIELDS = {
    "input ID": r"input[ _-]+id",
    "affected field": r"(?:affected[ _-]+)?field",
    "check command": r"(?:executable[ _-]+)?check[ _-]+command|action[ _-]+id",
    "expected result": r"expected[ _-]+result",
}


def case_value(body, label):
    for line in prose_lines(body):
        line = line.replace("**", "").replace("__", "").strip()
        named = re.match(r"^(?:[-*]\s+)?(?:" + label + r")\s*:\s*(\S.*)$", line, re.I)
        cell = re.match(r"^\|\s*(?:" + label + r")\s*\|\s*([^|]+)\|", line, re.I)
        match = named or cell
        if match and match[1].strip().strip("\x60").strip():
            return match[1].strip()
    return None


def check_s05(check):
    index = check.read(ACCEPTANCE)
    targets, complete = None, True
    if index is not None:
        anchors = {}
        check_links(check, ACCEPTANCE, index, anchors)
        targets, complete = route_targets(check, ACCEPTANCE, index, anchors)
    for path in sorted(check.ctx.index):
        if (not under_prefix(path, CASES) or not path.lower().endswith(".md")
                or PurePosixPath(path).parent.as_posix().casefold() != CASES.rstrip("/").casefold()):
            continue
        if not path.startswith(CASES):
            check.fail("acceptance case path spells the canonical prefix with non-canonical case", path)
        if targets is not None and path not in targets:
            check.fail("acceptance case is not linked by its index", path, ACCEPTANCE)
            if not complete:
                check.unknown(INCOMPLETE_ROUTES, path, ACCEPTANCE)
        body = check.read(path)
        if body is None:
            continue
        for field, label in CASE_FIELDS.items():
            value = (case_value(body, label) or "").strip("\x60 ").strip()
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
        if not isinstance(project_id, str) or not ID.fullmatch(project_id) or not isinstance(record, dict):
            check.unknown("project registry contains an unusable binding", REGISTRY)
            continue
        host = workspaces.get(project_id)
        rows = host.get("checkouts") if isinstance(host, dict) else None
        remotes = record.get("repos")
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
    if set(workspaces) - set(projects):
        check.fail("host workspace has an unregistered project binding", REGISTRY, "workspaces.json")
    return inventory


def checkout_worktrees(check, item, roots):
    project_id, checkout, clone, row, expected = item
    ctx = check.ctx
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
    listed = row.get("worktrees")
    if not isinstance(listed, list):
        check.unknown("host binding does not list expected worktrees", "workspaces.json")
    else:
        for raw in listed:
            try:
                expected_paths.add(path_key(host_path(raw, ctx.ttn_root)))
            except Unavailable as exc:
                check.unknown(str(exc), "workspaces.json")
    observed = set()
    for raw in git_paths:
        if not Path(raw).is_absolute():
            check.unknown("Git worktree inventory includes a non-absolute path", "workspaces.json")
            continue
        try:
            key = path_key(host_path(raw, ctx.ttn_root))
        except Unavailable as exc:
            check.unknown(str(exc), "workspaces.json")
            continue
        if key not in expected_paths:
            check.fail("Git lists a worktree outside approved host bindings", "workspaces.json")
            continue
        if key in observed:
            check.fail("Git inventory repeats a canonical worktree", "workspaces.json")
        observed.add(key)
        for owner, parent in roots:
            if key.startswith(parent + "/") and owner != project_id:
                check.fail("Git worktree is nested inside a foreign project clone", "workspaces.json", REGISTRY)
            if key != path_key(clone) and key.startswith(parent + "/") and owner == project_id:
                allowed = owner == "ttn-dev-main" and key.startswith(
                    (parent + "/.claude/worktrees/", parent + "/.claude-ttn/worktrees/")
                )
                if not allowed:
                    check.fail("Git worktree is inside a clone outside the TTN harness exception", "workspaces.json")
    if expected_paths - observed:
        check.unknown("a registered checkout or worktree could not be observed in Git", "workspaces.json")
    return observed


def check_s06(check):
    ctx = check.ctx
    projects = registry_projects(ctx)
    if ctx.project_id not in projects:
        check.unknown("checked project has no registry entry", REGISTRY)
    workspaces = ctx.workspaces().get("projects")
    if not isinstance(workspaces, dict) or not workspaces:
        raise Unavailable("host registry has no workspace bindings")
    inventory = checkout_inventory(check, projects, workspaces)
    roots = {(project, path_key(clone)) for project, _, clone, _, _ in inventory}
    owners = defaultdict(set)
    observed_here = set()
    for item in inventory:
        for path in checkout_worktrees(check, item, roots):
            owners[path].add(item[0])
            if item[0] == ctx.project_id:
                observed_here.add(path)
    if any(len(projects_at_path) > 1 for projects_at_path in owners.values()):
        check.fail("a canonical worktree is registered to more than one project", "workspaces.json", REGISTRY)
    if path_key(ctx.root) not in observed_here:
        check.unknown("checked repository is absent from its registered Git worktrees", "workspaces.json")


EMAIL_LOCAL = r"[\w.!#$%&'*+/=?^\x60{|}~-]"
EMAIL_PATTERN = re.compile(
    rf"(?i)(?<!{EMAIL_LOCAL})(?={EMAIL_LOCAL}*[^\W_])({EMAIL_LOCAL}+)@"
    r"([a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,})(?!\w)"
)
TEST_DOMAINS = ("example.com", "example.org", "example.net")
POINTER_NAMES = {"AGENTS.md", "CLAUDE.md", "GEMINI.md"}
CLIENT_PATTERNS = (
    ("phone-nanp", re.compile(r"(?<!\d)(?:\+1[ .-]?)?(?:\([2-9]\d{2}\)[ .-]?|[2-9]\d{2}[ .-])\d{3}[ .-]\d{4}(?!\d)")),
    ("phone-international", re.compile(r"(?<!\w)\+\d{1,3}(?:[ -]\d{2,4}){2,4}(?!\d)")),
    ("order-amazon", re.compile(r"(?<!\d)\d{3}-\d{7}-\d{7}(?!\d)")),
    ("order-labelled", re.compile(r"(?i)\border(?:[ _-]+(?:id|number|no\.?)\s*[:=]?\s*|\s*#\s*)[a-z]*[- ]?\d{5,}\b")),
)


def email_lookalike(match):
    local, domain = (part.lower() for part in match.groups())
    return (
        domain.endswith((".invalid", ".example", ".test"))
        or any(domain == test or domain.endswith("." + test) for test in TEST_DOMAINS)
        or domain == "users.noreply.github.com"
        or (local == "noreply" and domain == "anthropic.com")
        or (local == "git" and domain == "github.com" and re.match(r":[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?=$|[\s)\]>,;])", match.string[match.end():]))
        or match[2] in POINTER_NAMES
    )


def client_data_reasons(text):
    reasons = {code for code, pattern in CLIENT_PATTERNS if pattern.search(text)}
    if any(not email_lookalike(match) for match in EMAIL_PATTERN.finditer(text)):
        reasons.add("email-token")
    return reasons


def scan_record(raw):
    try:
        text = raw.decode("utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig")
    except UnicodeError as exc:
        raise Unavailable("tracked record cannot be decoded for a complete content scan") from exc
    if "\0" in text:
        raise Unavailable("tracked record contains an unscannable binary region")
    return client_data_reasons(text)


SCANNER_DIGEST = "24789b24ad1fda90ac2d4cd4bdbe35e181a994c039cb7bcbf9c8c2c943a03288"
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


def check_export(check):
    ctx = check.ctx
    try:
        record = registered_candidate(ctx)
    except Unavailable as exc:
        record = {}
        check.unknown(str(exc), REGISTRY)
    export = ctx.project.get("client_export")
    if export is None:
        if record.get("delivered") or ctx.project.get("delivery_profile") not in {"internal", "internal-only"}:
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
            if body and re.search(r"(?:https?://[\w.-]+\.slack\.com/archives/|file://|[A-Z]:[\\/]Users[\\/]|"
                                  r"(?:^|[ (/])(?:T/)?owner/(?:inbox|words|secret-locations))", body, re.I | re.M):
                check.fail("export contains an internal route or machine locator", prefix + name)
    support = record.get("record_routes", {}).get("support")
    if not support:
        check.unknown("registered client support route unavailable", REGISTRY)
    else:
        readme = check.read(prefix + "README.md")
        witnesses, complete = route_reading(readme) if readme is not None else ([support], True)
        if support not in witnesses:
            check.fail("export omits the registered support route", prefix + "README.md")
            if not complete:
                check.unknown(INCOMPLETE_ROUTES, prefix + "README.md")
    check.unknown("independent client release and audience identity evidence unavailable offline", PROJECT)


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
    for number, path in enumerate(records):
        members.append((f"{number}.name", path, path.encode("utf-8")))
        reasons = client_data_reasons(path)
        raw = bodies.get(entries.get(path))
        if raw is not None:
            members.append((f"{number}.blob", path, raw))
            try:
                reasons.update(scan_record(raw))
            except Unavailable as exc:
                check.unknown(str(exc), path)
        elif path in entries:
            check.unknown("indexed record blob is unavailable", path)
        if reasons:
            check.fail("client-data pattern present in indexed name or content (" + ", ".join(sorted(reasons)) + ")", path)
    scan_secret_records(check, members, records)


def check_s08(check):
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

    def read(path):
        try:
            return ctx.text(path) if path in ctx.index else None
        except Unavailable:
            return None
    if MAP not in ctx.index:
        check.fail("MAP.md is missing at the repository root", MAP)
        return
    current = check.read(MAP)
    rendered = map_gen.render(set(ctx.index), read)
    if map_gen.stale_pointers(rendered):
        check.fail("ops/map.json routes to a path that does not exist (stale pointer)", MAP)
    elif current is not None and current != rendered:
        check.fail("MAP.md is stale: regenerating it changes it", MAP)


SCRATCH_SEGMENT = re.compile(r"(?i)(?:scratch|tmp|temp|_scratch.*|.*-scratch.*)\Z")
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


def check_s15(check):
    """Durable main (report-only): warn, with file paths, about tracked scratch, run output or temp files."""
    if map_gen is None:
        raise Unavailable("tools/map-gen.py is missing or unusable")
    ctx = check.ctx

    def read(path):
        try:
            return ctx.text(path) if path in ctx.index else None
        except Unavailable:
            return None
    paths = set(ctx.index)
    folders = {"/".join(p.split("/")[:end]) for p in paths for end in range(1, len(p.split("/")))}
    areas = map_gen.records_areas(paths, folders, map_gen.hand_file(read))
    found = scratch_paths(paths, areas)
    for path in found[:S15_LISTED]:
        check.emit("warn", f"{path}: looks like scratch, run output or temp; main keeps only durable files", path)
    if len(found) > S15_LISTED:
        check.emit("warn", f"{len(found) - S15_LISTED} more scratch-like tracked paths not listed")


RULES = dict(zip(OFFLINE_RULES + REPORT_ONLY_RULES, (check_s01, check_s02, check_s03, check_s04,
                                check_s05, check_s06, check_s08, check_s13, check_s15)))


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


def run_action(ctx, args):
    action = declared_actions(ctx).get(args.action_id)
    if action is None:
        print("Action ID is absent from the manifest.", file=sys.stderr)
        return 1
    directory, command = action_target(ctx, *action, execute=True)
    try:
        return subprocess.run(command, cwd=directory, env=child_env(), stdin=subprocess.DEVNULL).returncode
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
        for line in prose_lines(instructions):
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
        elif context.mode == "live" and repo_live is not None and rule in repo_live.RULES:
            try:
                repo_live.RULES[rule](check, probe or repo_live.Probe())
            except repo_live.LiveUnavailable as exc:
                check.unknown(str(exc))
            except Exception as exc:
                check.unknown(f"unexpected {type(exc).__name__} while evaluating live rule")
        elif rule not in RULES:
            check.unknown("rule requires the later live checker")
        else:
            try:
                RULES[rule](check)
            except InvalidDeclaration as exc:
                check.fail(str(exc))
            except Unavailable as exc:
                check.unknown(str(exc))
            except Exception as exc:
                check.unknown(f"unexpected {type(exc).__name__} while evaluating rule")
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
        if context.mode == "live" and rule in RULES and rule not in ("S13", "S15") and not context.git_error:  # S13 has no live part
            check = Check(context, rule)
            check.unknown("live extension is outside C1a")
            results.extend(check.results)
    for row in results:
        row["project_id"] = context.public_id
    return results


def print_checks(results, machine):
    if machine:
        print(json.dumps(results, indent=2))
    else:
        for row in results:
            evidence = ", ".join(row["evidence"]) or "-"
            print(f"{row['status'].upper()} {row['rule_id']} {row['project_id']} "
                  f"({row['mode']}): {row['observed']} [{evidence}]")
    return exit_status(results)


def rule_filter(raw):
    names = tuple(raw.split(","))
    if any(name not in RULE_IDS for name in names) or len(names) != len(set(names)):
        raise argparse.ArgumentTypeError("use a comma-separated list of distinct S01-S13 or S15 rule IDs")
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
    check.add_argument("--selftest", action="store_true")
    check.add_argument("--ttn-root", type=Path, help="TTN main repo root (T/), read-only; else env AI3_TTN_ROOT")
    check.add_argument("--host-root", type=Path, help="host authority root (H/), read-only; else env AI3_HOST_ROOT")
    for name, help_text, rev_required in (("render", "render the managed instruction files into --out", False),
                                          ("lock", "render and write ops/standard.lock.json", True)):
        sub = commands.add_parser(name, help=help_text)
        if repo_render is not None:
            repo_render.add_arguments(sub, rev_required)
    return ap


def main(argv=None, **bindings):
    try:
        status = _main(argv, **bindings)
        sys.stdout.flush()
        sys.stderr.flush()
        return status
    except (OSError, ValueError):
        if __name__ == "__main__":
            # Prevent Python from retrying the broken flush at shutdown.
            with suppress(OSError, ValueError), open(os.devnull, "wb") as sink:
                for stream in (sys.stdout, sys.stderr):
                    os.dup2(sink.fileno(), stream.fileno())
        return 2


def _main(argv, *, cwd=None, ttn_root=None, host_root=None, scanner_path=None):
    first = (sys.argv[1:] if argv is None else list(argv))[:1]
    if repo_render is None and first in (["render"], ["lock"]):
        print("UNKNOWN: tools/repo_render.py is missing or unusable; render and lock cannot run", file=sys.stderr)
        return 2
    args = parser().parse_args(argv)
    if args.command == "check" and args.selftest:
        if args.repo or args.rule or args.mode != "offline" or args.json:
            print("--selftest runs its own offline fixtures", file=sys.stderr)
            return 2
        return selftest()
    authority = {}
    for name, given, env, bound in (("ttn_root", getattr(args, "ttn_root", None), "AI3_TTN_ROOT", ttn_root),
                                    ("host_root", getattr(args, "host_root", None), "AI3_HOST_ROOT", host_root)):
        if bound is None and (given or os.environ.get(env)):
            authority[name] = {"path": str(given or os.environ[env]), "source": "flag" if given else "env " + env}
    ttn_root = ttn_root if ttn_root is not None else (authority.get("ttn_root") or {}).get("path")
    host_root = host_root if host_root is not None else (authority.get("host_root") or {}).get("path")
    if args.command in ("render", "lock"):
        base = Path(cwd) if cwd is not None else Path.cwd()
        return repo_render.run(args, os.path.abspath(base / (args.repo or ".")), args.command,
                               Path(ttn_root) if ttn_root is not None else TTN_MAIN,
                               "HEAD" if "ttn_root" in authority else None)
    try:
        directory = Path(cwd) if cwd is not None else Path.cwd()
        directory = Path(os.path.abspath(directory / (getattr(args, "repo", None) or ".")))
        ctx = Context(directory, getattr(args, "mode", "offline"),
                      Path(ttn_root) if ttn_root is not None else None,
                      Path(host_root) if host_root is not None else None, scanner_path=scanner_path)
    except (OSError, RuntimeError, ValueError, Unavailable):
        if args.command != "check":
            print("UNKNOWN: checkout environment unavailable", file=sys.stderr)
            return 2
        ctx = SimpleNamespace(mode=args.mode, public_id="unknown", observed_at=datetime.now(timezone.utc).isoformat(),
                              index={}, observed_paths=set(), project_error=None, git_error="checkout environment unavailable")
    if args.command == "check":
        selected = args.rule or (RULE_IDS if args.mode == "live" else OFFLINE_RULES + REPORT_ONLY_RULES)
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
    result = git(root, *args, fixture=True, input_data=input_data)
    if result.returncode:
        raise Unavailable("disposable fixture Git command failed: " + args[0])
    return result.stdout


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
    fixture_write(checkout, PROJECT, {"project_id": FIXTURE_ID, "delivery_profile": "internal",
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
    fixture_write(checkout, LOCK, {"source_commit": "a" * 40, "renderer_revision": "fixture",
                                    "schema_version": 1, "digests": {
        path: hashlib.sha256((checkout / path).read_bytes()).hexdigest()
        for path in ("AGENTS.md", "CLAUDE.md", "GEMINI.md", "ops/standard/BASELINE.md")
    }})
    fixture_write(checkout, "board.json", {"rows": []})
    fixture_write(checkout, "board.html", "<p>Fixture board</p>")
    fixture_write(checkout, "tools/board.py", "# Fixture board command\n")
    fixture_write(checkout, "docs/index.md", "# Index\n\n- [Architecture](architecture.md#fixture) - Read before edits.\n")
    fixture_write(checkout, "docs/owner.md", "# Operator\n\n[Published operator page](https://example.invalid/owner)\n")
    fixture_write(checkout, "docs/reference/catalog.md",
                  "# Catalog\n\n| Sister project | Project ID | Relationship |\n| --- | --- | --- |\n"
                  "| No registered sister projects visible to this audience | — | — |\n")
    fixture_write(checkout, RECORDS_GUIDE, "# Records\n\nCodex tasks: `ledger/codex-tasks/` in TTN.\n")
    fixture_write(checkout, ".gitignore",
                  "/.claude/worktrees/\n/.claude-ttn/worktrees/\n.env\n.env.*\nsecrets/\n/.ops-local/\ncodex-tasks-private/\n")
    fixture_write(checkout, ACCEPTANCE, "# Acceptance\n\n[Fixture case](cases/fixture-case.md#test-case)\n")
    fixture_write(checkout, FIXTURE_CASE, FIXTURE_CASE_TEXT)
    fixture_write(checkout, RECORDS + "fixture-job/brief.md", "Synthetic fixture brief.\n")
    fixture_write(checkout, RECORDS + "fixture-job/task.json", {"job_id": "fixture-job", "status": "draft"})


def bind_fixture_authorities(base, checkout, foreign, host, broken):
    worktree = (foreign if broken == "S06" else base) / "linked"
    fixture_git(checkout, "worktree", "add", "--orphan", "-b", "linked", str(worktree))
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
            stream.write(b"/ledger/codex-tasks/\n")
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
