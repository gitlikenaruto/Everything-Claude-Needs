"""trusted_git.py -- the one place codex-task.py and codex-scratch.py find git (ttn ads 48).

Rule (the same as T/tools/secret-scan.py's (ttn-dev-main) header item 3): git is started only from an absolute path under Program Files
(POSIX: /usr/bin, /bin); never a bare name, never the cwd, so a git.exe / git.bat planted in the cwd or earlier on PATH
cannot run. WHAT IT CHECKS, exactly: the candidate is an absolute PATH entry whose folder is under Program Files or
Program Files (x86) (POSIX: /usr/bin or /bin) and holds a file named git.exe (git). It does NOT check that the file is
not a link, who can write it, or its signature.
No trusted git -> OSError (callers turn it into their own refusal; there is no fallback to a bare name).

git_argv(*args)            argv with the trusted absolute git first.
hardened_env(job_isolated) environment for a git that looks at a folder Codex can write: no system or global config,
                           no attribute file, no external diff, no pager; the environment is an ALLOW-LIST (ENV_ALLOW: PATH, SystemRoot, TEMP,
                           profile names, proxy/CA names), so credentials and every GIT_* helper
                           variable inherited from the parent are dropped (e.g. GIT_EXEC_PATH, GIT_ASKPASS, SSH_ASKPASS, GIT_SSH, GIT_SSH_COMMAND,
                           GIT_PROXY_COMMAND, GIT_TEMPLATE_DIR, GIT_CEILING_DIRECTORIES and the other GIT_* helper
                           variables inherited from the parent are removed (defence in depth). job_isolated=True also points GIT_DIR at a
                           path that is not a repo, so the folder's own .git (config, include.path, diff drivers) is
                           never read: `git diff --no-index` needs no repository.
NO_EXEC_DIFF               flags for diff: never run an external diff program or a textconv filter.
run(root, *args)           the one hardened runner for a git that only reads or stages a local checkout (ai3/C1b): the
                           trusted absolute git, local_env() unless the caller passes its own env, no stdin, a timeout,
                           every LOCAL_CONFIG_NEUTRAL override (review-41 finding 14: a clone's own config cannot run a hook, an fsmonitor, an ssh
                           or external-diff program; the global excludes file is not read), then the caller's own `config`
                           pins (a tuple of "-c", "<key>=<value>" words; any other word, or a pin that changes a neutral
                           key's value, is a ValueError). A caller env carrying GIT_INDEX_FILE or GIT_WORK_TREE is a ValueError (never dropped silently); it loses every other GIT_* name (GIT_TEMPLATE_DIR="" excepted) before the fixed
                           set and LOCAL_GIT are put back. Returns the CompletedProcess; raises
                           NoTrustedGit (an OSError) when there is no trusted git, a PATH-less env included. repo.py, repo_render.py, map-gen.py,
                           ai3-overlay.py and host-binding.py all start git through it.
local_env()                hardened_env() without the proxy and CA names and with a fixed PATH (git's own folders).
strict_json(text)          json.loads that refuses a duplicate key or a NaN/Infinity constant (ValueError).

secret-scan.py keeps its own inline copy on purpose: its fixture-region pin and selftest bind its text, and a scanner
should not load code from a sibling file.
"""
import json
import os
import subprocess


def trusted_git(path_env=None):
    """Absolute path of a git a session cannot have planted, or None. Nothing is cached."""
    if os.name == "nt":
        # A child may have no ProgramFiles variable (an allow-list env): then the standard folders on the Windows drive
        # (from SystemRoot, which every child keeps) stand in. A variable that IS set is used as before.
        drive = os.path.splitdrive(os.environ.get("SystemRoot") or "C:\\Windows")[0] or "C:"
        roots = [os.environ.get(k) or drive + d for k, d in (("ProgramFiles", "\\Program Files"),
                                                             ("ProgramFiles(x86)", "\\Program Files (x86)"))]
        roots = [os.path.normcase(os.path.abspath(r)) for r in roots if r]
        names = ("git.exe",)
    else:
        roots = ["/usr/bin", "/bin"]
        names = ("git",)
    pe = os.environ.get("PATH", "") if path_env is None else path_env
    for entry in pe.split(os.pathsep):
        if not entry or not os.path.isabs(entry):
            continue
        d = os.path.normcase(os.path.abspath(entry))
        if not any(d == r or d.startswith(r + os.sep) for r in roots):
            continue
        for n in names:
            cand = os.path.join(entry, n)
            if os.path.isfile(cand):
                return os.path.abspath(cand)
    return None


def git_argv(*args):
    """argv for git, started by a trusted absolute path; raises OSError('no trusted git ...') when none exists."""
    exe = trusted_git()
    if exe is None:
        raise OSError("no trusted git (an absolute PATH entry under Program Files) was found")
    return [exe] + list(args)


NO_EXEC_DIFF = ["-c", "diff.external=", "-c", "core.fsmonitor=false", "-c", "core.pager=cat",
                "-c", "core.hooksPath=" + os.devnull]
DIFF_FLAGS = ["--no-ext-diff", "--no-textconv"]


# Review-41 finding 14 (items 6: shared by repo.py git(), repo_render.git_run and map-gen.py): global and system config are stripped (trusted_git.hardened_env), but a clone's own .git/config is still
# read, so each key that runs a program or reaches outside the clone is overridden on the command line (higher precedence than
# the repository's config). Proven by tools/test_repo_check.py GitLocalConfigIsNeutral: core.hooksPath (a local hook ran before
# this list) and core.fsmonitor; the rest are neutral for the queries used here by Git's own read-only behaviour (ssh and
# upload-pack keys act only on network operations, the pager only interactively, an external diff only on a patch) and are kept as
# defence in depth. `include.path=` is NOT here: Git refuses it (exit 128), so a local [include] is covered by reading only.
LOCAL_CONFIG_NEUTRAL = (
    "core.fsmonitor=false", f"core.excludesFile={os.devnull}", "core.sshCommand=", "core.pager=cat", "core.editor=",
    f"core.hooksPath={os.devnull}", "credential.helper=", "diff.external=", "protocol.allow=never",
    "core.alternateRefsCommand=", "core.askPass=", "uploadpack.packObjectsHook=")


# ENV ALLOW-LIST (names, case-insensitive): a git child gets only these, never the parent's credentials (*_KEY, *_TOKEN,
# *_SECRET, CLAUDE_*, MCP_*, GH_*, AWS_* ...). Dev's list (codex-task, dev-main 23ccd3f0) plus the proxy/CA names (git may
# need them when the machine has a proxy; absent today) and HOME (POSIX git reads it; absent on Windows). Reasons: PATH/
# PATHEXT/COMSPEC/SYSTEMROOT/WINDIR = Windows process start; TEMP/TMP = scratch; USERPROFILE, HOMEDRIVE, HOMEPATH, the two
# application-data variables = profile lookups; PROCESSOR_ARCHITECTURE/NUMBER_OF_PROCESSORS = CPU probes. Nothing else. Values are never printed.
ENV_ALLOW = frozenset(n.upper() for n in (
    "PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA",
    "LOCALAPPDATA", "PROCESSOR_ARCHITECTURE", "NUMBER_OF_PROCESSORS",
    "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "HOME"))


HARDENED_GIT = {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_ATTR_NOSYSTEM": "1",
                "GIT_PAGER": "cat", "PAGER": "cat", "GIT_TERMINAL_PROMPT": "0"}


def hardened_env(job_isolated=False):
    env = {k: v for k, v in os.environ.items()
           if k.upper() in ENV_ALLOW}
    env.update(HARDENED_GIT)
    if job_isolated:
        env["GIT_DIR"] = os.path.join(os.path.abspath(os.sep), "ttn-no-such-git-dir")
    return env


class NoTrustedGit(OSError):
    """run() found no trusted git on the PATH it was given; each caller words its own refusal."""


NETWORK_NAMES = frozenset(("HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE"))
LOCAL_GIT = {"GIT_OPTIONAL_LOCKS": "0", "GIT_CONFIG_COUNT": "0", "GIT_NO_LAZY_FETCH": "1", "GIT_NO_REPLACE_OBJECTS": "1",
             "GIT_ALLOW_PROTOCOL": ""}


def local_env():
    env = {k: v for k, v in hardened_env().items() if k.upper() not in NETWORK_NAMES}
    env["PATH"] = os.pathsep.join([r"C:\Program Files\Git\cmd", r"C:\Program Files (x86)\Git\cmd", r"C:\Windows\System32"]
                                  if os.name == "nt" else ["/usr/bin", "/bin"])
    return env


def _checked_config(config):
    """The caller's `config` as ("-c", "key=value") pairs, or ValueError: any other word (--exec-path=, --git-dir=, a bare -c) is
    refused, and so is a key that collides, case-insensitively, with a LOCAL_CONFIG_NEUTRAL key unless the value is the same."""
    if isinstance(config, str) or len(config) % 2:
        raise ValueError("config must be ('-c', 'key=value') pairs")
    neutral = {o.partition("=")[0].lower(): o.partition("=")[2] for o in LOCAL_CONFIG_NEUTRAL}
    for flag, pair in zip(config[::2], config[1::2]):
        key, equals, value = pair.partition("=") if isinstance(pair, str) else ("", "", "")
        if flag != "-c" or not key or not equals:
            raise ValueError("config must be ('-c', 'key=value') pairs")
        if key.lower() in neutral and value != neutral[key.lower()]:
            raise ValueError("config may not change a LOCAL_CONFIG_NEUTRAL override: " + key)
    return list(config)


def run(root, *args, env=None, config=(), timeout=30, input_data=None):
    config = _checked_config(config)
    env = dict(local_env() if env is None else env)
    # A caller's environment is not trusted for git's own variables: every GIT_* name goes (GIT_DIR, GIT_EXEC_PATH, GIT_ASKPASS ...),
    # except GIT_TEMPLATE_DIR set to nothing (how repo.git(fixture=True) switches the templates off); then the fixed set and
    # LOCAL_GIT are put back.
    for key in env:  # GIT_INDEX_FILE / GIT_WORK_TREE change which checkout git writes: refuse, never drop silently (pre-ready #162 L1)
        if key.upper() in ("GIT_INDEX_FILE", "GIT_WORK_TREE"):
            raise ValueError("trusted_git.run cannot take %s in a caller env: it would be dropped and git would use the real index or work tree" % key.upper())
    for key in [k for k in env if k.upper().startswith("GIT_") and not (k.upper() == "GIT_TEMPLATE_DIR" and env[k] == "")]:
        del env[key]
    env.update(HARDENED_GIT)
    env.update(LOCAL_GIT)
    tool = trusted_git(path_env=next((v for k, v in env.items() if k.upper() == "PATH"), ""))
    if tool is None:
        raise NoTrustedGit("no trusted git (an absolute PATH entry under Program Files) was found")
    # LOCAL_CONFIG_NEUTRAL first (it holds fsmonitor off and core.excludesFile at the null device, so a probe measures the
    # checkout's own policy and never the machine's global exclusions, and it overrides a clone's own hooksPath, sshCommand,
    # external diff and the rest), then the caller's own pins; a pin on a neutral key must keep its value (_checked_config).
    neutral = [part for override in LOCAL_CONFIG_NEUTRAL for part in ("-c", override)]
    return subprocess.run([tool, *neutral, *config, "-C", str(root), *args], env=env, capture_output=True, timeout=timeout,
                          input=input_data, stdin=subprocess.DEVNULL if input_data is None else None)


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _no_constant(_value):
    raise ValueError("nonstandard JSON number")


def strict_json(text):
    return json.loads(text, object_pairs_hook=_unique_pairs, parse_constant=_no_constant)
