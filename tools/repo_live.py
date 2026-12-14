"""Live rules S07, S09, S10, S11 and S12 for tools/repo.py (ai3/C1b part 2).

Every rule returns evidence (pass or fail rows) or one specific named UNKNOWN reason; none guesses. Observations
come through a Probe so tests inject saved answers; the production Probe reads `gh` and the checkout only.
Reasons in `observed` are fixed text: never remote text, exception detail, branch names or board paths (those ride
in evidence fields, which the checker redacts).
"""

import importlib.util
import json
import os
from pathlib import Path
import posixpath
import re
import subprocess
import time
from datetime import datetime, timezone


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


_f, _c, _l, _nf, _nc, _nl = _size_spec()
LINE = {"files": _f, "commits": _c, "lines": _l}
NOTICE = {"files": _nf, "commits": _nc, "lines": _nl}
FROZEN_AT = LINE  # a PR at or past any of these (live size) is frozen: the size line, OI-20261209-dec19-05
PR_FIELDS = "number,headRefName,headRefOid,isDraft"
HOST = "github.com"
TTN_REMOTE = "ttn-repo/ttn-dev-main"
FULL_SHA = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
# gh needs only a profile (and GH_CONFIG_DIR, the folder of this account's sign-in) to find its own sign-in; every other
# variable (tokens, other GH_*, proxies) stays out.
GH_ENV_KEPT = frozenset({"SYSTEMROOT", "WINDIR", "TEMP", "TMP", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA",
                         "LOCALAPPDATA", "HOME", "COMSPEC", "PATHEXT", "GH_CONFIG_DIR"})
# Row rules/fable-c33 (owner OI-20261206-dec9-09): files under these folders are records (the same list as
# tools/size_prepush.py RECORD_PREFIXES).
RECORD_PREFIXES = ("ledger/", "docs/handoffs/", "owner/", "boards/")
# Row ai3/C21 (S11): the bound `claude agents --json` snapshot may be at most this old (pr-coverage's --max-hours default), by file time.
AGENTS_MAX_HOURS = 24
AGENTS_MAX_BYTES = 4 * 1024 * 1024


def is_record(path):
    return str(path).replace("\\", "/").lstrip("/").startswith(RECORD_PREFIXES)


def record_free_files(probe, remote, number, all_files):
    """The counted files of a PR (ruling R-20261208-ttn-orchestrator-dec-13th-5, exactly as tools/size_prepush.py
    record_free_files): 0 only when the whole live file list (gh api --paginate --slurp: a list of pages) is read and EVERY
    file, a rename's old path included, is a record; else ALL changed files, so a mixed PR counts every file. A list that
    cannot be read, has another shape, or whose length is not changed_files counts every file (never an undercount)."""
    try:
        pages = probe.gh("api", f"repos/{remote}/pulls/{number}/files", "--paginate", "--slurp")
        if not isinstance(pages, list) or not all(isinstance(page, list) for page in pages):
            return all_files
        listed = [row for page in pages for row in page]
        names = [str(row["filename"]) for row in listed]
        old_names = [str(row["previous_filename"]) for row in listed if row.get("previous_filename")]
    except Exception:  # noqa: BLE001  any read or shape failure counts all files
        return all_files
    if len(names) == all_files and names and all(is_record(n) for n in names + old_names):
        return 0  # the whole list was read and every file is a record
    return all_files  # any non-record file, an unread or short list: all files count


class WorkingChats(list):
    """The judged rows of Probe.agents; .skipped holds the names of this repository's rows that were not judged (done or no pid)."""

    def __init__(self, *args):
        super().__init__(*args)
        self.skipped = []
        self.other = []  # review-41 finding 5: working rows whose vanished folder Git places in another repository


class LiveUnavailable(Exception):
    """The observation cannot be made; the message is the named UNKNOWN reason (fixed text only)."""


def gh_dirs():
    if os.name == "nt":
        drive = os.path.splitdrive(os.environ.get("SystemRoot") or "C:\\Windows")[0] or "C:"
        return [drive + "\\Program Files\\GitHub CLI", drive + "\\Program Files (x86)\\GitHub CLI"]
    return ["/usr/bin", "/usr/local/bin", "/bin"]


def trusted_gh():
    """Absolute path of a gh in a fixed install folder (never a PATH lookup a session could have planted), or None."""
    for folder in gh_dirs():
        candidate = os.path.join(folder, "gh.exe" if os.name == "nt" else "gh")
        if os.path.isfile(candidate):
            return candidate
    return None


def gh_env(tool):
    env = {k: v for k, v in os.environ.items() if k.upper() in GH_ENV_KEPT}
    system = os.path.join(env.get("SYSTEMROOT") or env.get("WINDIR") or "C:\\Windows", "System32") if os.name == "nt" else "/usr/bin"
    env.update({"PATH": os.pathsep.join((os.path.dirname(tool), system)), "GH_HOST": HOST, "GH_PROMPT_DISABLED": "1",
                "GH_NO_UPDATE_NOTIFIER": "1", "GH_NO_EXTENSION_UPDATE_NOTIFIER": "1"})
    return env


def host_args(args):
    """The gh arguments with the GitHub host named: `api` gets --hostname, a bare --repo OWNER/NAME gets the host prefix."""
    out = list(args)
    for i, value in enumerate(out[:-1]):
        if value == "--repo" and out[i + 1].count("/") == 1:
            out[i + 1] = f"{HOST}/{out[i + 1]}"
    if out and out[0] == "api" and "--hostname" not in out:
        out[1:1] = ["--hostname", HOST]
    return out


class Probe:
    """Production observations. Every failure becomes a LiveUnavailable with a fixed reason."""

    agents_file = None  # the saved `claude agents --json` output bound with `repo.py check --live --agents FILE`
    clock = staticmethod(time.time)

    def __init__(self, agents_file=None):
        self.agents_file = agents_file

    def registry(self, ctx):
        try:
            return ctx.registry()
        except Exception as exc:  # the authority read has its own named failures; none is echoed here
            raise LiveUnavailable("authority registry unreadable: the TTN main revision or host workspaces.json binding failed") from exc

    def remote(self, ctx):
        try:
            return ctx.origin_slug()  # the checker's hardened origin read, github.com only
        except Exception as exc:
            raise LiveUnavailable("origin remote is not a readable github.com remote") from exc

    def gh(self, *args):
        tool = trusted_gh()
        if tool is None:
            raise LiveUnavailable("gh is not installed in a trusted folder")
        try:
            done = subprocess.run([tool, *host_args(args)], capture_output=True, text=True, encoding="utf-8", errors="strict",
                                  timeout=60, env=gh_env(tool), stdin=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError) as exc:
            raise LiveUnavailable("gh cannot run") from exc
        if done.returncode != 0:
            raise LiveUnavailable(f"gh {args[0]} query exited {done.returncode}")
        if done.stdout is None:  # the reader thread could not decode gh's bytes as UTF-8 (strict): nothing is echoed
            raise LiveUnavailable("gh answer is not UTF-8 JSON")
        try:
            return json.loads(done.stdout)
        except ValueError as exc:
            raise LiveUnavailable("gh answer is not JSON") from exc

    def agents(self, ctx=None, pr_head=None):
        """Rows {"name", "head", "contains_head"} for each working chat whose folder is a worktree of this repository, read from the
        bound snapshot (row ai3/C21). A row's head is None when it cannot be observed. Not bound, too old, unreadable, or no
        working chat of this repository listed: a named UNKNOWN reason. Chats of other repositories are not judged. S11 judges
        working chats only (R-20261212-ttn-orchestrator-dec-31st-20): a row with state "done", or with no pid (missing, null,
        not a positive int), is not a working chat and is skipped; the returned list's .skipped holds their names, which
        check_s11 reports as "not judged: <n> (done or no pid)". A listing (state blocked with a pid that no running claude
        process backs) of this repository IS judged, as tools/pr-coverage.py judges it, and carries "listing": True; check_s11
        relabels only a passing listing as a stale listing. A working row whose folder is gone stays UNKNOWN (head None) unless Git
        itself places the vanished path in another repository (gone_in_other_repository; the rows go to .other)."""
        if self.agents_file is None:
            raise LiveUnavailable("active-chat list unavailable: no `claude agents --json` snapshot is bound to the checker (--agents FILE)")
        listed = self.read_snapshot()
        table = self.process_table() if any(r.get("state") == "blocked" and self.usable_pid(r.get("pid")) for r in listed) else None
        mine = self.git_common(ctx, ctx.root)
        mine_roots = self.worktree_roots(ctx)
        allowed = self.allowed_roots(ctx)  # review-41 finding 10: None when it cannot be built (then no row is placed)
        rows = WorkingChats()
        for entry in listed:
            listing = entry.get("state") == "blocked" and not self.has_process(entry.get("pid"), table)
            name = str(entry.get("name") or entry.get("id") or "?")
            not_working = entry.get("state") == "done" or not self.usable_pid(entry.get("pid"))
            cwd = entry.get("cwd")
            if not self.safe_cwd(cwd) or allowed is None or not self.in_roots(cwd, allowed):
                # The snapshot's own cwd never steers Git: a row outside the allow-list is UNKNOWN by name and never git-run.
                if not_working:
                    rows.skipped.append(name)
                else:
                    rows.append({"name": name, "head": None, "listing": listing})
                continue
            if not os.path.isdir(cwd):
                if not_working:
                    rows.skipped.append(name)  # not a working chat: not judged, even with its folder gone
                elif self.gone_in_other_repository(ctx, cwd, mine, mine_roots, allowed):
                    rows.other.append(name)  # review-41 finding 5: placed in another repository by Git (rule in the docstring)
                else:
                    rows.append({"name": name, "head": None, "listing": listing})  # a folder that is gone cannot be placed or observed
                continue
            common = self.git_common(ctx, cwd)
            if common is None or common != mine:
                continue  # not a git folder, or a worktree of another repository
            if not_working:
                rows.skipped.append(name)
                continue
            rows.append(dict(self.chat_head(ctx, cwd, pr_head), name=name, listing=listing))
        if not rows:
            raise LiveUnavailable("the bound snapshot lists no chat of this repository")
        return rows

    @staticmethod
    def path_key(path):
        return os.path.normcase(os.path.normpath(str(path)))

    @classmethod
    def under(cls, path, root):
        """True when path is root or lies below it (both by their normalised text, no filesystem access)."""
        path, root = cls.path_key(path), cls.path_key(root)
        return path == root or path.startswith(root.rstrip(os.sep) + os.sep)

    @staticmethod
    def safe_cwd(cwd):
        """A row's cwd is usable only as an absolute path with no `..` part, no UNC or device prefix and no NUL (text checks only:
        no filesystem access happens before this passes)."""
        if not isinstance(cwd, str) or not cwd or "\0" in cwd or not os.path.isabs(cwd):
            return False
        if cwd.startswith(("\\\\", "//")):
            return False
        return ".." not in re.split(r"[\\/]", cwd)

    @classmethod
    def in_roots(cls, path, roots):
        """True when the resolved path (links and junctions followed) lies at or under one of the resolved roots."""
        try:
            resolved = os.path.realpath(path)
            return any(cls.under(resolved, os.path.realpath(root)) for root in roots)
        except (OSError, ValueError):
            return False

    def allowed_roots(self, ctx):
        """The folders a snapshot row may name (review-41 finding 10): this repository's checkout and every worktree Git lists for
        it, the TTN checkout and its `.claude/worktrees` folder, and each absolute checkout, main clone and worktree path of the host
        binding (`ctx.workspaces()`; a `%USERPROFILE%` prefix is read as the TTN checkout's parent). None when this repository's own
        folders cannot be read: no row is then placed. An unreadable host binding only narrows the list."""
        roots = self.worktree_roots(ctx)
        if roots is None:
            return None
        ttn = getattr(ctx, "ttn_root", None)
        ttn = str(ttn) if ttn else os.path.join(os.environ.get("USERPROFILE") or os.path.expanduser("~"), "TTN")
        roots += [ttn, os.path.join(ttn, ".claude", "worktrees")]
        try:
            for project in (ctx.workspaces().get("projects") or {}).values():
                for row in (project.get("checkouts") or []) if isinstance(project, dict) else []:
                    if not isinstance(row, dict):
                        continue
                    for value in [row.get("path"), row.get("main_clone")] + list(row.get("worktrees") or []):
                        if isinstance(value, str) and value[:13].casefold() == "%userprofile%":
                            value = os.path.dirname(ttn) + value[13:]
                        if self.safe_cwd(value):
                            roots.append(value)
        except Exception:  # noqa: BLE001  no host binding (or a malformed one): the list stays narrower, never wider
            pass
        return roots

    @classmethod
    def worktree_roots(cls, ctx):
        """This repository's own folders: the checkout and every path `git worktree list --porcelain` names (a prunable one, whose
        folder is gone, included). None when the list cannot be read (nothing can then be placed by exclusion)."""
        try:
            code, text = ctx.git_run(ctx.root, "worktree", "list", "--porcelain")
        except Exception:  # noqa: BLE001
            return None
        if code != 0:
            return None
        roots = [str(ctx.root)] + [line[len("worktree "):] for line in text.splitlines() if line.startswith("worktree ")]
        return [r for r in roots if os.path.isabs(r)]

    @classmethod
    def gone_in_other_repository(cls, ctx, cwd, mine, mine_roots, allowed):
        """True only when a row's vanished folder is placed in ANOTHER repository by Git itself, never by the snapshot's own text
        (review-41 finding 5). Both must hold, else the row stays UNKNOWN (never fail-open): (1) the path is not at or under any
        folder of this repository (its checkout and every listed worktree, prunable ones included); (2) its nearest existing
        ancestor folder is in a Git work tree whose common directory is not this repository's, and whose toplevel does not itself
        contain a folder of this repository. A worktree of this repository that was pruned from Git's list and then vanished
        under another repository's folder cannot be told apart and is skipped with it."""
        if mine is None or mine_roots is None or not isinstance(cwd, str) or not os.path.isabs(cwd):
            return False
        if any(cls.under(cwd, root) for root in mine_roots):
            return False
        ancestor = os.path.dirname(os.path.normpath(cwd))
        while ancestor and not os.path.isdir(ancestor):
            parent = os.path.dirname(ancestor)
            if parent == ancestor:
                return False
            ancestor = parent
        if not cls.in_roots(ancestor, allowed):  # Git is run only in an allow-listed folder
            return False
        common = cls.git_common(ctx, ancestor)
        if common is None or common == mine:
            return False
        try:
            code, top = ctx.git_run(ancestor, "rev-parse", "--show-toplevel")
        except Exception:  # noqa: BLE001
            return False
        if code != 0 or not top or any(cls.under(root, top) for root in mine_roots):
            return False
        return True

    @staticmethod
    def usable_pid(pid):
        """A snapshot row names a running chat only with a positive int pid (a bool is not one)."""
        return isinstance(pid, int) and not isinstance(pid, bool) and pid > 0

    def read_snapshot(self):
        path = os.fspath(self.agents_file)
        try:
            stat = os.stat(path)
            if stat.st_size > AGENTS_MAX_BYTES:
                raise LiveUnavailable("the bound `claude agents --json` snapshot is too large to read")
            age = (self.clock() - stat.st_mtime) / 3600
            if age < -1:
                raise LiveUnavailable("the bound `claude agents --json` snapshot is dated in the future")
            if age > AGENTS_MAX_HOURS:
                raise LiveUnavailable(f"the bound `claude agents --json` snapshot is {int(age)} h old (limit {AGENTS_MAX_HOURS} h)")
            with open(path, encoding="utf-8-sig") as stream:
                data = json.load(stream)
        except (OSError, ValueError, RecursionError) as exc:
            raise LiveUnavailable("the bound `claude agents --json` snapshot cannot be read as JSON") from exc
        if isinstance(data, dict):
            self.check_generated_at(data)  # review-41 finding 10: the file's own stamp is held to the limit too, not only its mtime
            data = data.get("agents") if "agents" in data else data.get("sessions")
        if not isinstance(data, list) or not all(isinstance(r, dict) for r in data):
            raise LiveUnavailable("the bound `claude agents --json` snapshot is not a list of chat rows")
        return data

    def check_generated_at(self, data):
        """A snapshot that carries its own generated-at field (generated_at or generatedAt: ISO text, or epoch seconds or
        milliseconds) is refused when that moment is older than AGENTS_MAX_HOURS, dated in the future, or unreadable."""
        for key in ("generated_at", "generatedAt"):
            if key not in data:
                continue
            value, moment = data[key], None
            try:
                if isinstance(value, (int, float)) and not isinstance(value, bool):
                    moment = float(value) / 1000 if value > 1e11 else float(value)
                elif isinstance(value, str):
                    parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
                    moment = (parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)).timestamp()
            except (ValueError, OverflowError, OSError):
                moment = None
            if moment is None:
                raise LiveUnavailable("the bound `claude agents --json` snapshot has a generated-at field that cannot be read")
            age = (self.clock() - moment) / 3600
            if age < -1:
                raise LiveUnavailable("the bound `claude agents --json` snapshot's generated-at field is in the future")
            if age > AGENTS_MAX_HOURS:
                raise LiveUnavailable(f"the bound `claude agents --json` snapshot was generated {int(age)} h ago (limit {AGENTS_MAX_HOURS} h)")

    def process_table(self):
        """{pid: image name} from ONE `tasklist` (never a polling loop); None when it cannot be read (it then proves nothing)."""
        if os.name != "nt":
            return None
        tool = os.path.join(os.environ.get("SYSTEMROOT") or "C:\\Windows", "System32", "tasklist.exe")
        try:
            done = subprocess.run([tool, "/FO", "CSV", "/NH"], capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError):
            return None
        table = {}
        for line in (done.stdout or "").splitlines():
            parts = [p.strip('"') for p in line.strip().split('","')]
            if len(parts) >= 2 and parts[1].isdigit():
                table[int(parts[1])] = parts[0]
        return table or None

    @staticmethod
    def has_process(pid, table):
        """A blocked row is a chat only when a running claude process backs it (an unreadable table proves nothing: judged)."""
        if not isinstance(pid, int) or isinstance(pid, bool):
            return False
        if table is None:
            return True
        return "claude" in str(table.get(pid, "")).lower()

    @staticmethod
    def git_common(ctx, directory):
        """The absolute git common directory of a folder, normalised; None when it is not in a git work tree."""
        try:
            code, text = ctx.git_run(directory, "rev-parse", "--path-format=absolute", "--git-common-dir")
        except Exception:  # noqa: BLE001  an unusable folder or Git: this folder is not placed
            return None
        return os.path.normcase(os.path.realpath(text)) if code == 0 and text else None

    @staticmethod
    def chat_head(ctx, cwd, pr_head):
        """{"head", "contains_head"} of one chat's worktree by the trusted Git; head None when it cannot be observed."""
        try:
            code, head = ctx.git_run(cwd, "rev-parse", "HEAD")
            if code != 0 or not re.fullmatch(r"[0-9a-f]{40}", head):
                return {"head": None}
            if head == pr_head:
                return {"head": head, "contains_head": True}
            code, _ = ctx.git_run(cwd, "merge-base", "--is-ancestor", str(pr_head), head)
        except Exception:  # noqa: BLE001
            return {"head": None}
        if code not in (0, 1):  # the PR head is not a local object: not observable, never "stale"
            return {"head": None}
        return {"head": head, "contains_head": code == 0}

    def runner(self, ctx):
        declared = ctx.project.get("runner") if isinstance(getattr(ctx, "project", None), dict) else None
        if not isinstance(declared, dict) or not {"receipt", "launcher"} <= set(declared):
            raise LiveUnavailable("runner receipt and launcher are not declared in ops/project.json (no `runner` binding)")
        return declared

    def observe_runner(self, ctx, declared):
        """What the runner, its launcher and its receipt really are at run time: {"receipt": ..., "launcher": ...}."""
        raise LiveUnavailable("no independent runtime observation of the declared runner, launcher and receipt is bound to the checker")

    def ttn_text(self, ctx, path):
        """A TTN file read from the bound TTN checkout's committed tree (the renderer's source for TTN-hosted boards)."""
        try:
            return ctx.ttn_file(path).decode("utf-8-sig")
        except Exception as exc:
            raise LiveUnavailable("TTN committed tree is unreadable for a registered board or the master") from exc

    def ttn_paths(self, ctx):
        try:
            return ctx.ttn_paths()
        except Exception as exc:
            raise LiveUnavailable("TTN committed tree is unreadable for a registered board or the master") from exc


def project_repos(registry, remote):
    rows = []
    for name, project in (registry.get("projects") or {}).items():
        for repo in project.get("repos", []):
            if str(repo.get("expected_remote")).casefold() == remote.casefold():
                rows.append((name, repo))
    if not rows:
        raise LiveUnavailable("registry has no binding for this checkout's remote")
    return rows


def live_size(probe, remote, number):
    """The API's own totals for one PR: {"files", "commits", "lines"} (files record-free, as S12 counts them).
    Raises LiveUnavailable when any total is missing or not a non-negative integer."""
    size = probe.gh("api", f"repos/{remote}/pulls/{number}")
    if not isinstance(size, dict):
        raise LiveUnavailable("PR size answer has an unexpected shape")
    files = count(size.get("changed_files"))
    return {"files": record_free_files(probe, remote, number, files), "commits": count(size.get("commits")),
            "lines": count(size.get("additions")) + count(size.get("deletions"))}


def frozen(totals):
    """At or past any size line (FROZEN_AT, the size line the owner set: OI-20261209-dec19-05)."""
    return any(totals[k] >= FROZEN_AT[k] for k in FROZEN_AT)


def working_pr(check, probe):
    """The open working-line PR of this checkout's remote, or a FAIL/UNKNOWN row and None.

    A binding without `working_line_pattern` needs exactly one open PR equal to its registered (working_line, working_pr).
    A binding with one (R-20261211-ttn-orchestrator-dec-29th-3 and -6) holds a full-match regular expression on headRefName;
    open PRs outside it are a WARN row (names in evidence only) and the working line is the highest-numbered matching PR that is
    not frozen (live size at FROZEN_AT), drafts ignored. Returns (remote, pr, matched_count)."""
    ctx = check.ctx
    remote = probe.remote(ctx)
    bound = project_repos(probe.registry(ctx), remote)
    open_prs = probe.gh("pr", "list", "--repo", remote, "--state", "open", "--json", PR_FIELDS)
    if not isinstance(open_prs, list) or not all(isinstance(p, dict) for p in open_prs):
        raise LiveUnavailable("PR listing has an unexpected shape")
    names = [f"#{p.get('number')} {p.get('headRefName')}" for p in open_prs]
    patterns = {r.get("working_line_pattern") for _, r in bound}
    if patterns != {None}:
        pattern = next(iter(patterns))
        if len(patterns) != 1:
            check.fail("the bound projects disagree on the registered working-line pattern")
            return None
        try:
            if not isinstance(pattern, str) or not pattern:
                raise ValueError
            compiled = re.compile(pattern)
        except (re.error, ValueError):
            raise LiveUnavailable("the registered working-line pattern is not a valid regular expression") from None
        if not all(type(p.get("number")) is int for p in open_prs):
            raise LiveUnavailable("PR listing has a row without an integer number")
        matched = [p for p in open_prs if isinstance(p.get("headRefName"), str) and compiled.fullmatch(p["headRefName"])]
        outside = [p for p in open_prs if p not in matched]
        if outside:
            check.emit("warn", "an open PR is outside the registered working-line pattern", *(f"#{p['number']} {p.get('headRefName')}" for p in outside))
        if not matched:
            check.fail("no open PR matches the registered working-line pattern", *names)
            return None
        for pr in sorted(matched, key=lambda p: p["number"], reverse=True):
            try:
                totals = live_size(probe, remote, pr["number"])
            except LiveUnavailable:
                raise LiveUnavailable("the size of a PR matching the working-line pattern cannot be read") from None
            if not frozen(totals):
                return remote, pr, len(matched)
        check.fail("every open PR matching the registered working-line pattern is frozen at a size line", *names)
        return None
    if len(open_prs) != 1:
        check.fail(f"{len(open_prs)} open PRs on the checkout's remote (need exactly one working line)", *names)
        return None
    pr = open_prs[0]
    registered = {(r.get("working_line"), r.get("working_pr")) for _, r in bound}
    if (pr.get("headRefName"), pr.get("number")) not in registered:
        check.fail("the open PR differs from the registered working line", *names, *(f"{a} #{b}" for a, b in sorted((str(x), str(y)) for x, y in registered)))
        return None
    return remote, pr, 0


def check_s10(check, probe):
    found = working_pr(check, probe)
    if found:
        _, pr, matched = found
        how = ("matches the registered working line" if matched == 0
               else f"matched the registered working-line pattern (chosen of {matched} matching open PRs)")
        check.emit("pass", f"open PR #{pr['number']} {how} at head {str(pr.get('headRefOid'))[:8]}", str(pr.get("headRefName")))


def size_state(totals):
    if any(totals[k] >= LINE[k] for k in LINE):
        return "line"
    if any(totals[k] >= NOTICE[k] for k in NOTICE):
        return "notice"
    return "clear"


def count(value):
    """A non-negative integer total; bool, float, string and negative are not totals."""
    if type(value) is not int or value < 0:
        raise LiveUnavailable("PR size fields are missing or not non-negative integers")
    return value


def check_s12(check, probe):
    found = working_pr(check, probe)
    if not found:
        return
    remote, pr, _ = found
    size = probe.gh("api", f"repos/{remote}/pulls/{pr['number']}")  # the API's own totals, never a counted list
    if not isinstance(size, dict):
        raise LiveUnavailable("PR size answer has an unexpected shape")
    head = (size.get("head") or {}).get("sha") if isinstance(size.get("head"), dict) else None
    listed = pr.get("headRefOid")
    if not all(isinstance(h, str) and FULL_SHA.fullmatch(h) for h in (head, listed)):
        raise LiveUnavailable("PR head is not a valid full commit id in both reads")
    if head != listed:
        raise LiveUnavailable("PR head moved between the listing and the size read")
    totals = {"files": count(size.get("changed_files")), "commits": count(size.get("commits")),
              "lines": count(size.get("additions")) + count(size.get("deletions"))}
    all_files = totals["files"]
    totals["files"] = record_free_files(probe, remote, pr["number"], all_files)
    state = size_state(totals)
    text = (f"#{pr['number']} at {listed[:8]}: {totals['files']} files ({all_files} with records), {totals['commits']} commits, "
            f"{totals['lines']} lines ({state})")
    if state == "line":
        check.fail(text + "; frozen, merge and open a successor")
    else:
        check.emit("warn" if state == "notice" else "pass", text)  # review 12: a notice is visible to anything gating on status


def check_s11(check, probe):
    found = working_pr(check, probe)
    if not found:
        return
    _, pr, _ = found
    rows = probe.agents(check.ctx, pr["headRefOid"])
    stale, unknown = [], []
    for row in rows:
        head = row.get("head")
        if not isinstance(head, str) or not re.fullmatch(r"[0-9a-f]{40}", head):
            unknown.append(str(row.get("name")))
        elif head != pr["headRefOid"] and not row.get("contains_head"):
            stale.append(str(row.get("name")))
    skipped = list(getattr(rows, "skipped", ()))  # R-20261212-ttn-orchestrator-dec-31st-20: done or no-pid rows are not working chats
    judged = f"; not judged: {len(skipped)} (done or no pid)" if skipped else ""
    other = list(getattr(rows, "other", ()))  # review-41 finding 5: a gone folder placed in another repository by Git
    judged += f"; other repository, folder gone: {len(other)}" if other else ""
    if stale:
        check.fail(f"{len(stale)} chats not at or ahead of the PR head{judged}", *stale)
    elif unknown:
        check.unknown(f"chat head not observable for {len(unknown)} chats{judged}", *unknown)
    else:
        listings = sum(1 for row in rows if row.get("listing"))  # pr-coverage: a passing listing is STALE-LISTING, not a chat
        if len(rows) - listings == 0:  # review-41 finding 6: nothing was judged, so nothing passes
            check.unknown(f"no working chat of this repository is judged: only stale listings{judged}",
                          *[str(row.get("name")) for row in rows], *skipped)
            return
        note =f" ({listings} stale listings, blocked with no running process, not counted)" if listings else ""
        check.emit("pass", f"{len(rows) - listings} active chats at or ahead of #{pr['number']} head{note}{judged}", *skipped)


def master_entries(page):
    """The master's per-project directory entries (meta.portfolio.projects), parsed from its TRACKER data island."""
    found = re.findall(r'<script type="application/json" id="TRACKER">(.*?)</script>', page, re.S)
    if len(found) != 1:
        raise LiveUnavailable("master board has no single TRACKER data island")
    try:
        data = json.loads(found[0])
        meta = data["meta"]
        if isinstance(meta, dict) and "portfolio" not in meta:
            return None  # row ai3/C21: the directory is gone (a plain generate dropped it); check_s09 fails it
        entries = meta["portfolio"]["projects"]
    except (ValueError, KeyError, TypeError, RecursionError) as exc:
        raise LiveUnavailable("master board data has no portfolio project entries") from exc
    if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
        raise LiveUnavailable("master board portfolio entries are malformed")
    return entries


def is_link(value):
    return isinstance(value, str) and "://" in value


def check_s09(check, probe):
    ctx = check.ctx
    registry = probe.registry(ctx)
    master = registry.get("master_board_ref")
    if not isinstance(master, str) or is_link(master) or not master.strip():
        raise LiveUnavailable("registered master board is not a repository path")
    entries = master_entries(probe.ttn_text(ctx, master))
    if entries is None:
        check.fail("the registered master board has no project directory (meta.portfolio); rebuild it with `board.py master`", master)
        return
    ttn = probe.ttn_paths(ctx)
    remote = probe.remote(ctx)
    base = posixpath.dirname(master)
    away = failed = 0
    archived = {}  # review-41 C1: project -> first words of archived.reason (named on its own, never counted as hosted elsewhere)
    for name, project in sorted((registry.get("projects") or {}).items()):
        board = project.get("board")
        if not isinstance(board, dict) or not all(isinstance(board.get(k), str) for k in ("source", "output")):
            check.fail("a registered project has no readable board binding", name)
            failed += 1
            continue
        homes = {str(r.get("expected_remote")).casefold() for r in project.get("repos", []) if isinstance(r, dict)}
        own = remote.casefold() in homes
        gone = isinstance(project.get("archived"), dict)
        if gone:
            archived[name] = " ".join(str(project["archived"].get("reason") or "").split()[:6])
        elsewhere = bool(homes - {remote.casefold(), TTN_REMOTE})  # the project lives in another app repository too
        for kind in ("source", "output"):
            path = board[kind]
            if gone and not ((own and path in ctx.index) or path in ttn):
                continue  # an archived project's remote is gone or read-only: named below, not a board hosted elsewhere
            if is_link(path):
                away += 1  # hosted in another repository: not readable from this checkout
            elif (own and path in ctx.index) or path in ttn:
                continue
            elif elsewhere:
                away += 1  # a relative path inside that other repository: not readable from this checkout
            else:
                check.fail(f"a registered board {kind} is not found in its registered repository", f"{name}: {path}")
                failed += 1
        listed = [e for e in entries if e.get("project") == name]
        link = listed[0].get("board") if len(listed) == 1 else None
        resolved = link if is_link(link) or not isinstance(link, str) else posixpath.normpath(posixpath.join(base, link))
        if len(listed) != 1:
            check.fail(f"the master has {len(listed)} entries for a registered project (need exactly one)", name)
            failed += 1
        elif resolved != board["output"]:
            check.fail("the master entry does not link the registered board", f"{name}: {board['output']}")
            failed += 1
    if failed:
        return
    if away or archived:
        said = [f"{away} registered boards are hosted in other repositories and cannot be read from this checkout"] if away else []
        if archived:  # project ids are registry keys (a fixed pattern); the reason words ride in redacted evidence
            said.append("archived (remote gone or read-only): " + ", ".join(sorted(archived)))
        check.unknown("; ".join(said), *[f"{k}: {v}" for k, v in sorted(archived.items())])
        return
    check.emit("pass", "every registered project has one master entry linking its readable registered board", master)


def check_s07(check, probe):
    declared = probe.runner(check.ctx)
    names = [declared.get(k) for k in ("receipt", "launcher")]
    if not all(isinstance(v, str) and v.strip() for v in names):
        raise LiveUnavailable("runner declaration has no receipt and launcher values")
    seen = probe.observe_runner(check.ctx, declared)
    values = [seen.get(k) for k in ("receipt", "launcher")] if isinstance(seen, dict) else []
    if len(values) != 2 or not all(isinstance(v, str) and v.strip() for v in values):
        raise LiveUnavailable("runner observation is incomplete")
    if values[0] != values[1]:
        check.fail("observed runner launcher differs from its observed receipt")
    else:
        check.emit("pass", "observed runner launcher equals its observed receipt")


RULES = {"S07": check_s07, "S09": check_s09, "S10": check_s10, "S11": check_s11, "S12": check_s12}
