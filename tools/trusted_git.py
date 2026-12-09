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

secret-scan.py keeps its own inline copy on purpose: its fixture-region pin and selftest bind its text, and a scanner
should not load code from a sibling file.
"""
import os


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


# ENV ALLOW-LIST (names, case-insensitive): a git child gets only these, never the parent's credentials (*_KEY, *_TOKEN,
# *_SECRET, CLAUDE_*, MCP_*, GH_*, AWS_* ...). Dev's list (codex-task, dev-main 23ccd3f0) plus the proxy/CA names (git may
# need them when the machine has a proxy; absent today) and HOME (POSIX git reads it; absent on Windows). Reasons: PATH/
# PATHEXT/COMSPEC/SYSTEMROOT/WINDIR = Windows process start; TEMP/TMP = scratch; USERPROFILE, HOMEDRIVE, HOMEPATH, the two
# application-data variables = profile lookups; PROCESSOR_ARCHITECTURE/NUMBER_OF_PROCESSORS = CPU probes. Nothing else. Values are never printed.
ENV_ALLOW = frozenset(n.upper() for n in (
    "PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA",
    "LOCALAPPDATA", "PROCESSOR_ARCHITECTURE", "NUMBER_OF_PROCESSORS",
    "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "HOME"))


def hardened_env(job_isolated=False):
    env = {k: v for k, v in os.environ.items()
           if k.upper() in ENV_ALLOW}
    env.update({"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_ATTR_NOSYSTEM": "1",
                "GIT_PAGER": "cat", "PAGER": "cat", "GIT_TERMINAL_PROMPT": "0"})
    if job_isolated:
        env["GIT_DIR"] = os.path.join(os.path.abspath(os.sep), "ttn-no-such-git-dir")
    return env
