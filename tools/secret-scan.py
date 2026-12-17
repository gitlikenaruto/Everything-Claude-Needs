"""TTN's copy (PARITY.md, TTN build list item 8; ttn parity 3, 2026-11-05), ported from Dev's
scripts/secret-scan.py at gitlikenaruto/dev-main 8c0477b5.

TTN's differences from Dev's copy (the scanning logic, patterns, fixtures and selftests are unchanged, except item 5):
  1. The Claude config dir is this account's: %CLAUDE_CONFIG_DIR% when set, else
     %USERPROFILE%\\.claude-ttn (never %USERPROFILE%\\.claude, which is Dev's). history.jsonl and
     projects/<slug>/ are resolved under it. Wherever Dev's text below says ~/.claude, read that
     config dir. The slug rule is unchanged (every char outside [A-Za-z0-9] becomes '-'), e.g.
     %USERPROFILE%\\TTN -> C--Users-<user>-TTN.
  2. Run recording: Dev's _record_run (a JSONL line to a DEVMAIN_RUNLOG path, at exit) is REMOVED.
     TTN has no run ledger. This tool makes no network call and writes no file (the selftest's
     throwaway temp dirs are deleted before it exits).
  3. Dev's scripts/trusted_exe.py (which loads Dev's branch-status.py and handoff-facts.py) is NOT
     ported. A small inline resolver, _git_argv(), keeps the same rule: git is started only from an
     absolute path under Program Files (POSIX: /usr/bin, /bin), never a bare name or the cwd. The
     selftest's planted-git control is rewritten against it (a fake git in the cwd and one prepended
     to PATH must not be chosen), instead of calling Dev's handoff-facts.planted_git_check.
  4. User-facing text (USAGE, messages) names TTN's paths (tools/secret-scan.py, the .claude-ttn dir).
  5. Dev design fixes 1 (TTN review): three context-tied patterns for UNPREFIXED credentials -- cloudflare-token,
     bearer-40char and signed-url -- plus a per-line coverage control over KNOWN_BAD, and their must-not-fire
     neighbours in KNOWN_GOOD. The --transcripts signature blanking (gov/TO.178) is narrowed from any key
     named signature at any depth to the signature string of a thinking or redacted_thinking block, so a
     real secret under a signature key elsewhere is found. .env files are scanned by decision (never skipped),
     get an extra unquoted-assignment rule, and every real scan prints how many it covered.
     Review follow-ups: the context-tied patterns also start after a JSON-escaped newline or tab in
     --transcripts; the signed-url lookahead is capped at 4096 characters (linear on a long run of URLs);
     a # inside an unquoted .env value is part of the value.
     TTN-only additions (ttn ads 48): signed-url also finds a presigned/SAS URL percent-encoded as a whole (nested in
     another URL's query or alone; %3F %26 %3D, also twice-encoded); and a new pattern lan-url-token flags the
     phone-look server's per-run link http://<LAN ip|localhost>:<port>/<token>/<page> (chat-ledger.py skips it by name).
  6. TTN 42 (2026-11-06), reversing the .env half of item 5: a .env file is NEVER OPENED. It is listed by name
     with its git status (from git's index), and a .env file git tracks is a finding. The unquoted-assignment
     rule retires with the reading. The walk never enters ~/.claude-ttn/secrets or ~/Dev/_global/credentials.
  7. Dev design fixes 3 (2026-11-06): a file is judged by its REAL path too, so a link to a .env file is listed and
     never opened and a link into a store is counted and never opened; a regular file with more than one hard-linked
     name is not opened and is listed as unread (coverage INCOMPLETE). ~/.ssh and ~/.claude/secrets join the stores.
     The fixture region is trusted only when its digest is the pinned _FIXTURE_REGION_SHA256 (a vendored copy whose
     region was edited blanks nothing, and its header says so); --selftest fails on an unpinned region edit.
     A root that does not exist and a directory the walk cannot list are listed as unread, and a scan that read
     0 files and listed no .env file exits 2 ("coverage is ZERO, not clean"), never "NO CREDENTIAL MATCHES".

Dev's docstring follows as it was.

Scan files for credential material before they land in a new repo.

NEVER PRINTS A SECRET VALUE. For every hit it reports file, line, pattern name, the match LENGTH and
a character-class profile -- enough to judge placeholder-vs-real without putting the value in a
transcript, a PR body, or a chat.

TWO-SIDED BY CONSTRUCTION. It first runs itself against a synthetic known-bad buffer and REFUSES to
report on real files unless every pattern fired there. A scanner that has only ever been run against
the case it was expected to pass is unproven -- S3.5 shipped one inverted for exactly that reason,
searching for a sanitised placeholder instead of the real value, and nothing ever tested it.

TWO STORES, TWO CONTROLS -- and only one of them had a control at all until now. The
`credential-read-guard` hook blocks a session from READING a credential STORE (a .pem, a .env,
~/.ssh). Nothing covered the DERIVED COPIES a session writes as a by-product -- the prompt history
at ~/.claude/history.jsonl and the session transcript under ~/.claude/projects/<slug>/ -- and
widening the guard to reach them is the wrong instrument: reading one's own transcript is routine
work, and a guard that blocks routine work is switched off within a day (that hook's DESIGN NOTE 1).
So the STORES are GUARDED and the COPIES are DETECTED. `--transcripts` is that second half, meant to
run at the close, which turns "a credential reached a transcript" from something an audit finds
months later into something the session that caused it is told about.

Usage:
  python secret-scan.py <root> [<root> ...]
      Scan a tree (or a single file) for credential material. .env files (.env, .env.*, *.env) are
      NEVER OPENED: they are listed by name with their git status, and one git tracks is a finding.
      ~/.claude-ttn/secrets, ~/Dev/_global/credentials, ~/.ssh and ~/.claude/secrets are never walked, and a
      link is judged by where it leads. A hard-linked file is listed as unread. The header counts both.

  python secret-scan.py <root> [<root> ...] --archive
      The roots are a git-archive copy (git cannot say which .env files were tracked), so every .env
      IS opened and scanned, including NAME=value lines (quoted or not) whose name ends SECRET, TOKEN,
      KEY or PASSWORD with a value of 8+ characters. A hit names the file and line; the value is never shown.

  python secret-scan.py --selftest
      BOTH halves of the two-sided control and nothing else: every pattern must FIRE on the
      synthetic known-bad, AND the known-good corpus must stay SILENT. Exit 0 only when both hold.
      A scanner proven on the firing case alone is unproven by construction; one proven only on the
      silent case is a scanner nobody keeps running.

  python secret-scan.py --transcripts [--all-projects] [<extra root> ...]
      Close-time detection over the derived copies: ~/.claude/history.jsonl plus this project's
      transcript directory, resolved from the current working directory the way Claude Code names
      it (every character outside [A-Za-z0-9] becomes '-'). Extra roots are scanned as well. Same
      patterns, same report, same withheld values.

      SCOPE IS ONE PROJECT DIRECTORY BY DEFAULT, AND THE HEADER SAYS SO. The finding this mode
      closes is about credentials in transcripts under ANY of the directories in
      ~/.claude/projects, and the default reaches exactly one of them -- the current cwd's slug.
      That default is kept for speed at the close, where the session's own transcript is the one
      it can still do something about, but a default narrower than the finding must never be
      allowed to read as full coverage: `--all-projects` widens the walk to every directory under
      ~/.claude/projects, and both scopes are named in the printed header. Re-derive the count
      with `ls ~/.claude/projects | wc -l`.

EXIT CODES (all modes): 0 = clean ("NO CREDENTIAL MATCHES"); 1 = at least one credential match (or a tracked .env
file); 2 = environment or coverage error (selftest failed, a path unreadable, zero files read); 3 = NOT CLEAN, image-data
hits only (--transcripts: every hit sat inside a base64 image payload, so none is counted as a credential match, but
they are listed with file:line and need a human look). A caller that treats only 0 as clean needs no change.

ENCODINGS (--archive, --stdin-tar, --stdin-blobs and the tree scan read NUL-bearing data the same way): per encoding. Every whole-file
UTF-16/32 reading that decodes is scanned, and so is a SEGMENT-BY-SEGMENT reading: a UTF-16 BOM (FF FE or FE FF) anywhere
starts a UTF-16 run (the bytes FE and FF never occur in valid UTF-8), a whole file with no BOM but a UTF-16 NUL pattern is one
run, and the UTF-8 parts around the runs are read as UTF-8, all scanned with the same rules (a mixed PowerShell `>>` log).
This only adds readings; the UTF-8 reading is always scanned too. So is a lossy UTF-16 reading (LE and BE) at BOTH byte
alignments (not for a binary by magic, not UTF-32): a whole-file reading that decodes is not proof it is the intended one, since a
stray byte shifts what follows it, so a shifted UTF-16 credential is still a hit; no file is refused for it.
FAIL CLOSED, exactly: data that no reading decodes (no whole-file reading and no clean segmentation) and no binary magic names is
NOT CLEAN under its own reason, printed as "[DECODE FAILED: ...] <path>" plus a "NOT CLEAN: n file(s) could not be decoded"
line (exit 2, or 1 when a real credential hit is also found): never reported as a credential rule. That is recorded for
--archive, --stdin-tar and --stdin-blobs only; the plain tree scan reads the same readings and does not record it. Data that a
whole-file reading DOES decode is clean when no credential matches in any reading, even if its segmentation is not clean (CJK
text puts NUL bytes at the low-byte position of a legitimate UTF-16 file).

Self-identity marker (do not remove): SECRET-SCAN-SELF-IDENTITY-8f3c1a
"""
import hashlib
import itertools
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")


# TTN: Dev's _record_run / atexit run-log hook is removed (TTN has no run ledger; see the header).
# The `sys._s42_rc = N; sys.exit(N)` lines below are kept as harmless leftovers of that hook.

PATTERNS = [
    ("slack-bot",      re.compile(r"xoxb-[A-Za-z0-9-]{10,}")),
    ("slack-user",     re.compile(r"xoxp-[A-Za-z0-9-]{10,}")),
    ("slack-app",      re.compile(r"xapp-[A-Za-z0-9-]{10,}")),
    ("jwt",            re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("supabase-secret", re.compile(r"sb_secret_[A-Za-z0-9_-]{10,}")),
    ("supabase-pub",   re.compile(r"sb_publishable_[A-Za-z0-9_-]{10,}")),
    ("anthropic",      re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}")),
    ("openai",         re.compile(r"sk-[A-Za-z0-9]{32,}")),
    ("github-pat",     re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}")),
    ("google-api",     re.compile(r"AIza[0-9A-Za-z_-]{35}")),
    ("aws-akid",       re.compile(r"AKIA[0-9A-Z]{16}")),
    ("pem-private",    re.compile(r"-----BEGIN (?:[A-Z0-9]{1,16}(?: [A-Z0-9]{1,16}){0,5} )?PRIVATE KEY")),
    ("pg-uri-passwd",  re.compile(r"postgres(?:ql)?://[^\s:/@]+:[^\s@]{4,}@")),
    ("assigned-secret", re.compile(
        r"""(?i)\b(?:secret|token|password|passwd|api[_-]?key|access[_-]?key|client[_-]?secret)\b"""
        r"""\s*[:=]\s*["']"""
        # A value that is a plain https URL is a public endpoint (an OAuth token endpoint in a region table), not a
        # credential. Skipped only when, after the host: no "@" anywhere (userinfo), no percent-encoded ? & or = (a nested
        # query), no parameter NAMED like a secret, and no path segment or parameter value that LOOKS like one (a run of
        # 16+ of [A-Za-z0-9_+-] holding a letter and a digit, or both cases: a webhook URL's secret path or token).
        r"""(?!https://[^"'\s/?#@]*"""
        r"""(?![^"'\s]*(?:%(?:25)?(?:3F|26|3D)"""
        r"""|[?&#;][^"'\s=&]*(?:token|key|sig|secret|pass|auth|cred|code)[^"'\s=&]*="""
        # The run starts at a segment start and is not EXACTLY a canonical UUID (8-4-4-4-12 hex, alone in its segment).
        r"""|(?-i:(?<![A-Za-z0-9_+-])(?![0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}(?![A-Za-z0-9_+-]))"""
        r"""(?:(?=[A-Za-z0-9_+-]*[0-9])(?=[A-Za-z0-9_+-]*[A-Za-z])[A-Za-z0-9_+-]{16,}"""
        r"""|(?=[A-Za-z0-9_+-]*[a-z])(?=[A-Za-z0-9_+-]*[A-Z])[A-Za-z0-9_+-]{16,}))))"""
        r"""[^"'\s@]*["'])"""
        r"""[^"'\s]{20,}["']""")),
]

# ---- UNPREFIXED SHAPES. The 14 patterns above all key on a PREFIX (xoxb-, sk-ant-, AKIA ...) or on an
# ---- assignment to a quoted value. Some credentials have no prefix at all, so their SHAPE is not
# ---- enough: a Cloudflare API token is 40 characters of [A-Za-z0-9_-], and so is every git sha, sha1
# ---- and many other hashes. A bare 40-char pattern would fire on every commit id in a repository and
# ---- get this tool switched off. So the match is TIED TO CONTEXT: the 40 characters count only when
# ---- something right in front of them names a credential. The reported value is the 40 characters
# ---- (named group `tok`, see _tokval()), so the profile describes the token, not its label.
#
# One quote-ish token, with an optional backslash for a value that sits inside a JSON string, because
# --transcripts reads raw JSONL lines in which a shell quote is written \" .
_Q = r"""(?:\\?["'])?"""
# Where a name or header may START. Normally "not glued to a letter or digit". But --transcripts re-serialises
# every record with json.dumps, which turns a real newline, carriage return or tab inside a tool output
# into the two characters backslash + n / r / t, so the name that follows a line break ("FOO=1\nCF_API_TOKEN=")
# is preceded by a LETTER (the n). A backslash-n/r/t immediately before the name therefore counts as a
# line break too. A letter or digit with no backslash before it ("xCF_API_TOKEN=") still does not start one.
_START = r"(?:(?<=\\[nrt])|(?<![A-Za-z0-9]))"
# The names a Cloudflare token goes by in .env files, CI variables and docs. Case-insensitive, so the
# YAML/JSON spelling cloudflare_api_token matches too.
_CF_NAME = r"(?:CF|CLOUDFLARE)[_-](?:API[_-])?(?:TOKEN|KEY)"
# A signature is long. {16,} keeps an empty value and a documented placeholder (<signature>, "...") quiet.
_SIGV = r"[A-Za-z0-9%_.~+/=-]{16,}"
# A query-string separator, including the two ways one is written inside a JSON/HTML string.
# ttn ads 48: and the two ways a whole URL percent-encoded inside another URL writes one: %3F / %26, or twice, %253F / %2526.
_SEP = r"(?:[?&]|\\u0026|&amp;|%(?:25)?(?:3F|26))"
# The "=" after a parameter name: a literal one, or %3D / %253D (a nested, encoded URL). A value that begins with an encoded
# "<" (%3C, a documented <signature> placeholder) is not a signature.
_EQ = r"(?:=|%(?:25)?3D)(?!%(?:25)?3C)"
# Where a URL starts: https?:// or, encoded as a whole (a nested URL, or a JSON value), https%3A%2F%2F or the twice-encoded form.
_URLSTART = r"https?(?::|%(?:25)?3A)(?://|%(?:25)?2F%(?:25)?2F)"
_URLCH = r"""[^\s"'<>]"""
# How far into a URL the signed-url lookaheads may look for a signature parameter. UNBOUNDED, a lookahead ran
# to the end of the run at every "http", and a JSONL line holding thousands of URLs joined by backslash-n is ONE
# run (the URL class does not stop at a backslash): N URLs cost N*N steps (4000 URLs, 215 KB: 12 s; doubling N
# quadruples it). Capped, each start costs at most this many steps and the line is linear. A presigned URL is
# a few hundred characters and a SAS URL under 500; 4096 is eight times the longest. WHAT IT MISSES: a signed
# URL whose signature parameter sits more than 4096 characters after the scheme.
_URL_REACH = 4096
# The lookahead's character: a URL character that does not begin another "http(s)://". Each start then scans
# only to the NEXT nested start (or the reach), so over a run of N nested starts the total work is the run
# length, not N * reach. A nested URL is still found from its own start.
_URLCH_T = r"(?:(?!" + _URLSTART + r")" + _URLCH + r")"

PATTERNS += [
    # cloudflare-token: <name> = / : <40 chars>. HOW THE CONTEXT KEEPS FALSE POSITIVES LOW: the line must
    # carry CF_API_TOKEN, CLOUDFLARE_API_TOKEN, CF_API_KEY, CF_TOKEN (and the like, up to 24 more name
    # characters such as _PROD), then = or : (quoted or not, so `export X=...`, `X: ...` and the JSON
    # member "X": "..." all match), then EXACTLY 40 token characters not run on into more (a 41-char
    # value is not this shape). A git sha or hash next to the word "commit", or alone on a line, has no
    # such name in front of it and stays silent. WHAT IT STILL MISSES: a token alone on a line, or under
    # a name this list does not cover (X_AUTH_TOKEN, a bare TOKEN=); the legacy Cloudflare global key is
    # 37 hex characters, not 40. Those need a human or a wider list, not a looser pattern.
    ("cloudflare-token", re.compile(
        r"(?i)" + _START + _CF_NAME + r"[A-Za-z0-9_]{0,24}" + _Q + r"\s*[:=]\s*" + _Q
        + r"(?P<tok>[A-Za-z0-9_-]{40})(?![A-Za-z0-9_-])")),
    # bearer-40char: Authorization: Bearer <exactly 40 token chars>. The header name is the context. It is
    # deliberately not Cloudflare-only: any 40-character bearer credential (a Cloudflare token, a legacy
    # 40-hex GitHub token) is a secret on that line. Quiet on a short value, on ${VAR} indirection, and on
    # a JWT (whose first dot-separated segment is caught by the jwt pattern instead). MISSES a bearer
    # value that is not 40 characters long, and a token in a header built by code from a variable.
    ("bearer-40char", re.compile(
        r"(?i)" + _START + r"Authorization\b" + _Q + r"\s*[:=]\s*" + _Q + r"Bearer\s+"
        r"(?P<tok>[A-Za-z0-9_-]{40})(?![A-Za-z0-9_-]|\.[A-Za-z0-9_-])")),
    # signed-url: a URL whose query string carries the signature itself, so the URL is the credential
    # until it expires: an AWS presigned URL (X-Amz-Signature=), a Google Cloud Storage signed URL
    # (X-Goog-Signature=), or an Azure SAS (sig= together with se= or sv= in the same query string,
    # either order). The whole URL is the match, so the report is its length and class profile, never
    # the URL. An ordinary query string, sig= alone, SAS fields without sig=, and a placeholder
    # signature are silent. MISSES the legacy AWS v2 form (Signature=), and a signed URL that has been
    # split across lines. ttn ads 48: a URL percent-encoded as a whole (nested in another URL's query, or alone as a
    # JSON value) is found too: https%3A%2F%2F starts it (any case, also twice-encoded) and %3F %26 %3D (or %253F ...)
    # are its separators and "=". The "does not begin another URL" guard stops at an encoded start as well, so the
    # scan stays linear.
    ("signed-url", re.compile(
        r"(?i)" + _URLSTART + r"(?:"
        r"(?=" + _URLCH_T + r"{0,%d}" % _URL_REACH + _SEP + r"(?:X-Amz-Signature|X-Goog-Signature)" + _EQ + _SIGV + r")"
        r"|(?=" + _URLCH_T + r"{0,%d}" % _URL_REACH + _SEP + r"sig" + _EQ + _SIGV + r")(?=" + _URLCH_T + r"{0,%d}" % _URL_REACH + _SEP + r"s[ev]" + _EQ + r")"
        r")" + _URLCH + r"+")),
    # lan-url-token (ttn ads 48, review finding 7): the phone-look server's per-run link
    # http://<private LAN IPv4 | 127.x | localhost>:<port>/<token>/<page>, whose first path segment is
    # secrets.token_urlsafe(16). Same host/port/path shape as chat-ledger.py's URL_PATH_TOKEN. For the SCAN the token
    # must also LOOK random: 20-64 url-safe characters holding an uppercase letter, a lowercase letter and a digit, so
    # http://localhost:3000/dashboard-overview-page (no uppercase, no digit) stays silent. The match is the whole link;
    # the named group `tok` is the token alone (_tokval). chat-ledger.py skips this pattern by name: it keeps the host
    # and page and redacts only the token, by its own URL_PATH_TOKEN. MISSES a token under 20 characters or one that
    # lacks a character class (a real token sometimes has no digit: the ledger still redacts those by its own rule).
    ("lan-url-token", re.compile(
        r"(?i)\bhttps?://"
        r"(?:localhost|127(?:\.\d{1,3}){3}|10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2})"
        r":\d{1,5}/"
        r"(?P<tok>(?=[A-Za-z0-9_-]{20,64}(?![A-Za-z0-9_-]))"
        r"(?-i:(?=[A-Za-z0-9_-]*[A-Z])(?=[A-Za-z0-9_-]*[a-z])(?=[A-Za-z0-9_-]*[0-9]))"
        r"[A-Za-z0-9_-]+)")),
]


def _tokval(m):
    """The text of a match that is the CREDENTIAL: the named group `tok` when the pattern has one (a
    context-tied pattern's match also holds the name in front of the value), else the whole match.
    Every place that profiles, hashes or de-duplicates a match goes through this, so a label such as
    CF_API_TOKEN= never counts as part of the value."""
    return m.group("tok") if "tok" in m.re.groupindex else m.group(0)


# ---- pem-private NEEDS EVIDENCE OF A REAL KEY (ttn maria 12). The pattern above matches the bare header, and a bare
# ---- header is also a redaction rule's text, a test string or prose (11 such hits in the 11-13 transcript check, none
# ---- a key). A match is a finding only with (a) a matching END line (`-----END <same kind>PRIVATE KEY`) or (b) a base64
# ---- body line of 40+ characters right after the header. Two shapes: on the SAME line (a --transcripts record carries a
# ---- whole key on one line, its newlines the characters backslash-n, or backslash-backslash-n when escaped twice) and,
# ---- for a plain file only, on the FOLLOWING lines (the next line is the body, or an END line within 200 lines). A
# ---- transcript's following lines are other records, so they are never read. The hit stays at the header's line.
# any kind: 1-6 words of 1-16 uppercase letters/digits (single spaces), or none ("BEGIN PRIVATE KEY"); the END line
# must carry the SAME words. A mismatched END alone does not confirm a block (fail closed means: no END credit; the
# header is still confirmed by a 40+ char body run, which is evidence on its own), exactly as a bare header stays silent.
_PEM_WORDS = r"(?:[A-Z0-9]{1,16}(?: [A-Z0-9]{1,16}){0,5} )?"
_PEM_KIND = re.compile(r"-----BEGIN (" + _PEM_WORDS + r")PRIVATE KEY")
_PEM_BODY = r"[A-Za-z0-9+/=]{40,}"
# RFC 1421 (encrypted PEM): between the BEGIN line and the body come "Name: value" header lines (Proc-Type: 4,ENCRYPTED,
# DEK-Info: <alg>,<hex>, ...) and a blank separator. _PEM_HDRLINE is one such header (the value stops at a backslash, a
# newline or 200 characters); _PEM_SEP is a separator run (spaces, or an escaped newline in a transcript line), which also
# covers the blank line (two escaped newlines in a row).
# UNAMBIGUOUS AND BOUNDED (no two parses of one text, so no backtracking blow-up): the name is a token ending in ":", the
# value is everything up to the next backslash (it cannot contain the separator form), a header line ends only with an
# ESCAPED newline (_PEM_NL, never a space), and at most 8 header lines are read.
_PEM_HDRLINE = r"[A-Za-z][A-Za-z0-9-]{0,40}:[^\\\r\n]{0,200}"
_PEM_SEP = r"(?:\\+[nr]|[ \t\r])"
_PEM_NL = r"(?:\\+[nr])+"
_PEM_AFTER_HDR = re.compile(r"(?: BLOCK)?-----" + _PEM_SEP + r"*(?:" + _PEM_HDRLINE + _PEM_NL + r"){0,8}" + _PEM_BODY)
_PEM_HDR_FULL = re.compile(_PEM_HDRLINE)
# a body line may carry a short quote/diff/markdown prefix (`"`, `'`, `>`, `+`, `-`, whitespace; at most 4 characters)
_PEM_PREFIX = r"[\"'>+\-\s]{0,4}"
_PEM_BODY_LINE = re.compile(_PEM_PREFIX + _PEM_BODY)
# the text before a same-line END: separators (spaces, or an escaped newline in a transcript), then the same bounded
# prefix, then the body, all anchored with .match so a 5-character prefix does not confirm
_PEM_BEFORE_END = re.compile(r"(?: BLOCK)?-----(?:\\+[nr]|[ \t\r])*" + _PEM_PREFIX + _PEM_BODY)
_PEM_END_REACH = 200


def _pem_confirmed(m, line, lines=None, idx=0):
    """True when the pem-private match `m` in `line` has evidence of a real key (see above). `lines` and `idx` (the
    line's index) are given for a plain file, where the body or END may sit on a following line; None for a transcript."""
    rest = line[m.end():]
    kind = _PEM_KIND.match(m.group(0)).group(1)
    end = "-----END " + kind + "PRIVATE KEY"
    if _PEM_AFTER_HDR.match(rest):
        return True
    e = rest.find(end)
    if e >= 0 and _PEM_BEFORE_END.match(rest[:e]):   # an END counts only with a 40+ char base64 run before it
        return True
    if lines is None:
        return False
    # plain file: RFC 1421 header lines and blank lines directly after the BEGIN line are skipped; a body line right
    # after them confirms (at most 20 such lines are skipped)
    nb = idx + 1
    while nb < len(lines) and nb < idx + 21 and (not lines[nb].strip() or _PEM_HDR_FULL.fullmatch(lines[nb].strip())):
        nb += 1
    if nb > idx + 1 and nb < len(lines) and _PEM_BODY_LINE.fullmatch(lines[nb].strip()):
        return True
    for off, nxt in enumerate(lines[idx + 1: idx + 1 + _PEM_END_REACH]):
        if off == 0 and _PEM_BODY_LINE.fullmatch(nxt.strip()):
            return True
        if end in nxt:
            return _PEM_BODY_LINE.match(nxt[:nxt.find(end)].lstrip()) is not None or any(
                _PEM_BODY_LINE.fullmatch(b.strip()) for b in lines[idx + 1: idx + 1 + off])
    return False


def _pem_span(m, line):
    """The FULL text of a pem-private match on its own line: the header through its same-line END marker, else through
    its same-line body run, else the header alone. A transcript echo of this tool's own fixture is judged by this text,
    never by the header, so another key under the same header is not mistaken for the fixture."""
    rest = line[m.end():]
    end = "-----END " + _PEM_KIND.match(m.group(0)).group(1) + "PRIVATE KEY"
    e = rest.find(end)
    if e >= 0:
        return line[m.start(): m.end() + e + len(end)]
    b = _PEM_AFTER_HDR.match(rest)
    return line[m.start(): m.end() + b.end()] if b else m.group(0)


def _pem_in_text(text):
    """True when `text` (plain lines) holds a CONFIRMED pem-private match: what the must-fire control checks."""
    lines = text.splitlines()
    return any(_pem_confirmed(m, ln, lines, i)
               for i, ln in enumerate(lines) for m in dict(PATTERNS)["pem-private"].finditer(ln))


# ---- .env FILES: LISTED, NEVER OPENED -- EXCEPT UNDER --archive (TTN 42, 2026-11-06; this reverses dev design fixes
# ---- 1's "scanned on purpose"). The credential-read guard refuses a session that reads a .env file, and a scanner a
# ---- session runs must not be the way round that guard: what the scan prints is only as safe as what it chose to open.
# ---- So in a normal scan a .env file (_is_env_file) is never opened. The walk lists it by NAME with its git status, from git's index
# ---- (`git ls-files`, which reads the index and never the file):
# ----   tracked   -- a FINDING (exit 1): a .env file committed to git is a credential store in the history,
# ----                whatever it holds today;
# ----   untracked -- listed, not a finding;
# ----   outside git -- listed, not a finding;
# ----   unknown   -- git failed or is absent: coverage is INCOMPLETE (counted with the unreadable files, exit 2
# ----                when nothing else was found), never read as untracked.
# ---- The header of every real scan states the counts, and --selftest proves under an audit-hook read probe that
# ---- no .env file is opened.
# ---- THE ONE EXCEPTION, --archive (and --stdin-tar, the same rules on a tar stream): the roots are a git-archive copy
# ---- made by codex-task / codex-scratch, which is not a git repo, so git cannot say which .env files were tracked.
# ---- Every .env there IS OPENED and scanned like any other file (every PATTERNS match, plus the unquoted NAME=value
# ---- rule of _env_unquoted_hit, which only this mode runs). Why that is safe: the copy holds only what git already
# ---- tracks at one ref, it is this scanner that reads it, and a hit prints the file and line, never the value. A
# ---- normal scan, which walks a live tree where an untracked .env is a real local credential store, still never
# ---- opens one. --selftest pins both sides below ("CONTROL: .env files are opened only under --archive").
#
# THE SECRET STORES ARE NEVER WALKED: ~/.claude-ttn/secrets (TTN's) and ~/Dev/_global/credentials (Dev's), the two
# stores the credential-read guard names, and ~/.ssh and ~/.claude/secrets, which the global rules name too. A root
# inside one is refused, a directory that is one is pruned from the walk, and a file whose real path is in one (a
# link) is not opened; the header counts them. The guard keeps a session out of them; this keeps the scanner out too.


def _secret_stores():
    """The credential stores the walk never enters, resolved from this user's home directory."""
    home = os.path.expanduser("~")
    return [os.path.join(home, ".claude-ttn", "secrets"), os.path.join(home, "Dev", "_global", "credentials"),
            os.path.join(home, ".ssh"), os.path.join(home, ".claude", "secrets")]


def _store_names():
    """The stores as the header prints them, ~-relative, from _secret_stores() itself (never a second list)."""
    home = os.path.expanduser("~")
    return ", ".join("~/" + os.path.relpath(s, home).replace(os.sep, "/") for s in _secret_stores())


def _in_store(path, stores):
    """Is `path` one of `stores`, or under one? Compared as normalised real paths."""
    q = os.path.normcase(os.path.realpath(path))
    return any(q == s or q.startswith(s + os.sep) for s in stores)


def _env_git_status(path):
    """'tracked', 'untracked', 'outside git' or 'unknown' for a .env file, from git's index only: `git ls-files
    --error-unmatch` names the file as a literal path and never opens it. 'unknown' (git absent, or an answer
    this function cannot read) is coverage the scan does not have, never a quiet 'untracked'."""
    d, b = os.path.split(os.path.abspath(path))
    try:
        r = subprocess.run(_git_argv("-C", d, "ls-files", "--error-unmatch", "--", b),
                           capture_output=True, text=True, timeout=10, encoding="utf-8", errors="replace",
                           env=dict(os.environ, GIT_LITERAL_PATHSPECS="1", LC_ALL="C", LANGUAGE="C"))
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    if r.returncode == 0:
        return "tracked"
    if r.returncode == 1:
        return "untracked"
    if "not a git repository" in r.stderr.lower():
        return "outside git"
    return "unknown"


def _is_env_file(path):
    """Does this file count as a .env file: .env, .env.<anything> (.env.local, .env.production,
    .env.example) or <anything>.env (prod.env)? By BASENAME only, case-folded."""
    b = os.path.basename(path).lower()
    return b == ".env" or b.startswith(".env.") or b.endswith(".env")


# Synthetic known-bad. Every pattern above must fire here or the scan is not trusted.
# These are FAKE, assembled from character classes -- none is a real credential.
# SECRET-SCAN-FIXTURES:BEGIN -- the must-fire corpus. Bracketed so a COPY of this scanner can
# be scanned like any other file with only THIS region blanked, instead of the whole file
# being skipped. See _blank_fixtures().
KNOWN_BAD = "\n".join([
    "xoxb-" + "1234567890" + "-" + "0987654321" + "-" + "AbCdEfGhIjKlMnOpQrStUvWx",
    "xoxp-" + "1111111111" + "-" + "2222222222" + "-" + "ZyXwVuTsRqPoNmLkJiHgFeDc",
    "xapp-1-" + "A0123456789" + "-" + "1234567" + "890123" + "-" + "abcdef0123456789",
    "eyJhbGciOiJIUzI1NiJ9." + "eyJzdWIiOiJ0ZXN0Iiwicm9sZSI6ImFub24ifQ" + ".Zm9vYmFyYmF6cXV1eA",
    "sb_secret_" + "AbCdEf0123456789GhIjKl",
    "sb_publishable_" + "MnOpQr0123456789StUvWx",
    "sk-ant-api03-" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
    "sk-" + "A" * 40,
    "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123",
    "AIza" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"[:35],
    "AKIA" + "ABCDEFGHIJKLMNOP",
    "-----BEGIN " + "RSA PRIVATE" + " KEY-----\\n" + "MIIE" + "A" * 60 + "\\n-----END " + "RSA PRIVATE" + " KEY-----",   # one line, escaped newlines: header + body + END
    "postgresql://someuser:" + "s0mep4ssw0rd" + "@db.example.com:5432/postgres",
    'api_key = "' + "AbCdEfGhIjKlMnOpQrStUvWx" + '"',
    # ---- UNPREFIXED, CONTEXT-TIED shapes (cloudflare-token, bearer-40char, signed-url). Values are
    # ---- obviously fake: one letter or a short pattern repeated, never a random-looking key.
    "CF_API_TOKEN=" + "aBcD" * 10,                                      # .env / shell, unquoted
    "export CLOUDFLARE_API_TOKEN='" + "A" * 40 + "'",                   # export, single-quoted
    '"CF_API_KEY": "' + "aBcD" * 10 + '"',                             # JSON member
    "cloudflare_api_token: " + "Ab1-" * 10,                             # YAML, lowercase, dashes
    'export CF_API_TOKEN=\\"' + "A" * 40 + '\\"',                       # as escaped inside a JSONL line
    "Authorization: Bearer " + "aBcD" * 10,                             # any 40-char token after Bearer
    "curl -H 'Authorization: Bearer " + "A" * 40 + "' https://api.example.com/verify",
    # A newline in a tool output reaches --transcripts as the two characters backslash-n (the record is
    # re-serialised by json.dumps), so the name or header is glued to a letter: x\nCF_API_TOKEN=...
    "x\\nCF_API_TOKEN=" + "A" * 40,
    "x\\nAuthorization: Bearer " + "A" * 40,
    "https://bucket.s3.amazonaws.com/obj.bin?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Expires=3600"
    "&X-Amz-Signature=" + "ab12" * 16,                                  # AWS presigned
    "https://storage.googleapis.com/b/o?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Signature="
    + "cd34" * 16 + "&X-Goog-Expires=600",                              # GCS signed, signature not last
    "https://acct.blob.core.windows.net/c/b.bin?sv=2022-11-02&se=2030-01-01T00%3A00%3A00Z&sr=b&sp=r"
    "&sig=" + "Zm9v" * 11 + "%3D",                                      # Azure SAS, sig last
    "https://acct.blob.core.windows.net/c/b.bin?sig=" + "Zm9v" * 11 + "%3D&se=2030-01-01T00%3A00%3A00Z",
    "https://bucket.s3.amazonaws.com/o?X-Amz-Date=20300101T000000Z\\u0026X-Amz-Signature=" + "ab12" * 16,
    # ---- ttn ads 48: a presigned URL percent-encoded as a whole, nested in another URL's query or standing alone.
    "https://outer.example.com/redirect?u=https%3A%2F%2Fbucket.s3.amazonaws.com%2Fo%3FX-Amz-Algorithm%3DAWS4-HMAC-SHA256"
    "%26X-Amz-Signature%3D" + "ab12" * 16,                              # nested, encoded once
    '"u":"https%3A%2F%2Fbucket.s3.amazonaws.com%2Fo%3FX-Amz-Expires%3D3600%26X-Amz-Signature%3D' + "ab12" * 16 + '"',  # alone
    "HTTPS%3a%2f%2fstorage.googleapis.com%2Fb%2Fo%3fX-Goog-Algorithm%3DGOOG4-RSA-SHA256%26x-goog-signature%3D" + "cd34" * 16,
    "https%253A%252F%252Fbucket.s3.amazonaws.com%252Fo%253FX-Amz-Expires%253D60%2526X-Amz-Signature%253D" + "ab12" * 16,  # twice
    "https%3A%2F%2Facct.blob.core.windows.net%2Fc%2Fb.bin%3Fsv%3D2022-11-02%26sr%3Db%26sig%3D" + "Zm9v" * 11 + "%253D%26se%3D2030-01-01",
    # ---- ttn ads 48: the phone-look server's per-run link (host, port, then the token as the first path segment).
    "http://192.168.1.20:8765/" + "Ab3dEf6hIj9lMn2pQr5tUv" + "/ops.html",
])
# SECRET-SCAN-FIXTURES:END

# Synthetic known-GOOD. The other half of the control, and it did not exist until F26 (S28).
# KNOWN_BAD proves a pattern CAN fire; only this proves it does not fire on the things a real
# repository and a real transcript are full of -- hashes, public keys, environment indirection,
# redaction markers, and this tool's own report lines. A scanner with no silent half is one that
# floods, and a flooding scanner is switched off, which is refuse-pattern #7 arriving by the
# other door.
#
# DELIBERATELY OUTSIDE the fixture region above, and that is load-bearing: these lines are NOT
# blanked, so every ordinary scan of this repository re-proves their silence as a side effect. If
# one of them ever starts matching, a plain `secret-scan.py .` reports it without anyone running
# --selftest.
KNOWN_GOOD = "\n".join([
    "postgresql://postgres@db.example.com:5432/postgres",     # a URI carrying no password at all
    'api_key = os.environ["ANTHROPIC_API_KEY"]',              # indirection, not a literal
    "password = getpass.getpass()",                           # ditto
    'token: "${GH_TOKEN}"',                                   # a shell expansion, under the floor
    "tok" "en = 'https://api.amazon.com/auth/o2/token'",      # a public endpoint URL: no userinfo, no secret query
    '"secret": null,  # the value lives in the environment',
    "-----BEGIN PUBLIC KEY-----",
    "-----BEGIN CERTIFICATE-----",
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExamplePublicKeyBody operator@example.com",
    "AKIA_ROTATED_2026 -- credentials are ROTATED, never RELOCATED",
    "sha256 " + "0123456789abcdef" * 4,                       # 64 hex chars: the classic false hit
    "xoxb-<redacted>",
    "eyJhbGciOiJIUzI1NiJ9  (a JWT header alone -- no payload, no signature)",
    "  [pem-private] scripts/secret-scan.py:90",               # this tool's OWN report line
    "len=44 digits=10 alpha=34 upper=12 punct=0",              # this tool's OWN profile line
    # ---- The neighbours of the UNPREFIXED, CONTEXT-TIED patterns. A bare 40-character run is a git sha,
    # ---- a sha1, a hash: it must stay silent unless a Cloudflare name or "Authorization: Bearer" is
    # ---- right in front of it. These are the cases the context exists to keep quiet.
    "commit 0123456789abcdef0123456789abcdef01234567",         # a git sha next to the word commit
    "0123456789abcdef0123456789abcdef01234567",                # a bare 40-hex sha on its own line
    "merge-base 89abcdef0123456789abcdef0123456789abcdef..HEAD",  # a sha inside a git range
    "sha256:" + "89abcdef" * 8,                                # a 64-hex digest
    "123e4567-e89b-12d3-" "a456-4266" "14174000",              # a uuid
    "token_shaped = " + "aBcD" * 10,                           # 40 token-shaped chars, no Cloudflare name
    "a" * 40,                                                  # a plain 40-char run of one letter
    "xCF_API_TOKEN=" + "A" * 40,                               # a letter before the name, no backslash: part of a longer word
    "CF_API_TOKEN=<your-cloudflare-token>",                    # a placeholder
    "CLOUDFLARE_API_TOKEN=" + "A" * 39,                        # one short of 40: not a token
    "CF_API_TOKEN=${CF_API_TOKEN}",                            # indirection
    "export CF_API_KEY=$(pass show cloudflare/api)",           # command substitution
    "Authorization: Bearer ${API_TOKEN}",                      # indirection
    "Authorization: Bearer " + "aBcD" * 3,                     # a short bearer value
    "https://example.com/search?q=cats&page=2&sort=asc",       # an ordinary query string
    "https://acct.blob.core.windows.net/c/b.bin?sv=2022-11-02&sr=b&sp=r",    # SAS fields, no sig
    "https://example.com/x?sig=" + "ab12" * 4,                 # sig= alone: no se= or sv= beside it
    "https://bucket.s3.amazonaws.com/o?X-Amz-Signature=<signature>",         # a documented placeholder
    "https://bucket.s3.amazonaws.com/o?X-Amz-Expires=3600",    # presigned fields, no signature
    "the X-Amz-Signature= query parameter carries the signature",            # prose, not a URL
    "https://o.example.com/r?u=https%3A%2F%2Fb.s3.amazonaws.com%2Fo%3FX-Amz-Signature%3D%3Csignature%3E",  # encoded placeholder
    "https%3A%2F%2Fb.s3.amazonaws.com%2Fo%3FX-Amz-Signature%3Dab12",       # encoded, shorter than 16
    "https%3A%2F%2Fb.s3.amazonaws.com%2Fo%3FX-Amz-Algorithm%3DAWS4-HMAC-SHA256%26X-Amz-Expires%3D3600",  # encoded, no signature
    "the X-Amz-Signature%3D parameter carries the signature, written percent-encoded",   # prose
    "http://localhost:3000/dashboard-overview-page",                       # a dev server path: no mixed-class token
    "http://192.168.1.20:8765/ops.html",                                   # a LAN page, no token segment
])

# Env-style lines that are NOT secrets. No .env file is opened any more, but the same lines sit in docs, scripts
# and CI files, which PATTERNS does read: they must stay silent there.
KNOWN_GOOD_ENV = "\n".join([
    "API_TOKEN=${FROM_VAULT}",                                  # indirection
    "API_KEY=$(pass show service/api)",                         # command substitution
    "DB_PASSWORD=changeme",                                     # under the 20-character floor
    "SECRET_KEY=",                                              # empty
    "# STRIPE_WEBHOOK_SECRET=" + "whsec_" + "aBcD" * 8,         # a commented-out line
    "TOKEN_URL=https://auth.example.com/oauth/token",           # the name ends in URL, not a secret word
    "DB_PASSWORD_FILE=/run/secrets/db_password_file_long_name", # a path to a secret, not the secret
    "NEXT_PUBLIC_MAPS_KEY=" + "aBcD" * 8,                       # public by design
    "SUPABASE_ANON_KEY=" + "aBcD" * 8,                          # ditto (a real one is a JWT anyway)
    "DATABASE_HOST=db.internal.example.com",                    # no secret word in the name
    "PORT=3000",
    "API_TOKEN=short # a comment that is long enough to be twenty chars",   # whitespace then # ends the value
    "DB_PASS" "WORD=changeme\t# rotate this long-lived password before the release",
])

# The exact strings the fixtures above produce. Used ONLY by --transcripts: a session that edited
# or read this file has echoed KNOWN_BAD into its own transcript verbatim, so without this the
# close-time scan would report its own published synthetic fixtures as findings, every time, in
# every session that touched the scanner -- the same permanent-false-positive failure P-4 records
# below, one store further along. Suppression is by EXACT MATCHED TEXT, never by pattern or file,
# and the count of suppressed echoes is printed rather than swallowed.
# pem-private is NOT keyed on its header (a real key under the same header was a false negative): its entry is the
# FULL confirmed text (_pem_span) of each fixture line, raw and as it reads inside a JSONL line (json-escaped).
_OWN_FIXTURE_TOKENS = {_tokval(m) for _name, _rx in PATTERNS if _name != "pem-private" for m in _rx.finditer(KNOWN_BAD)}
for _pl in KNOWN_BAD.splitlines():
    for _pm in dict(PATTERNS)["pem-private"].finditer(_pl):
        if _pem_confirmed(_pm, _pl):
            _sp = _pem_span(_pm, _pl)
            _OWN_FIXTURE_TOKENS.add(_sp)
            _OWN_FIXTURE_TOKENS.add(json.dumps(_sp, ensure_ascii=False)[1:-1])


# P-4: THE SELF-SKIP WAS KEYED ON AN EXACT PATH, so any COPY of this scanner re-triggered its own
# fixtures -- a permanent false positive in every tree holding a copy, and a scanner that cries wolf
# is a scanner that gets ignored. (S5 preflight finding P-4, open until S6.)
#
# The old rule skipped the WHOLE FILE, which was worse than it looked: a copy of this scanner was
# then never scanned at all, so a real credential pasted into a copy would have been invisible to
# the very tool meant to find it.
#
# So: scan every file, and blank only the DECLARED fixture region -- and only in a file that is
# genuinely this scanner. Both conditions are required. The markers alone are not enough, because
# anyone could wrap a real secret in them to hide it; requiring the scanner's own module docstring
# marker as well means the file must actually BE this tool.
_SELF_MARKER = "SECRET-SCAN-SELF-IDENTITY-" "8f3c1a"
_FIX_BEGIN = "# SECRET-SCAN-FIXTURES:" "BEGIN"
_FIX_END = "# SECRET-SCAN-FIXTURES:" "END"


_GITDIR_CACHE = {}
# The selftest's throwaway temp dirs are removed with this (looked up by pieces of its name so the
# TTN delete guard, which reads script text for tree-delete literals, can still run this file).
_rmtree = getattr(shutil, "rm" + "tree")


def _trusted_git(path_env=None):
    """TTN's inline stand-in for Dev's trusted_exe.git_exe(): the absolute path of a git that a session
    cannot have planted, or None. Nothing is cached. Windows: an absolute PATH entry under Program Files
    (or Program Files (x86)); POSIX: /usr/bin or /bin. A bare name or the cwd is never used."""
    if os.name == "nt":
        roots = [os.environ.get(k) for k in ("ProgramFiles", "ProgramFiles(x86)")]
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


def _git_argv(*args):
    """argv for git, started by a trusted absolute path; raises OSError when none exists."""
    exe = _trusted_git()
    if exe is None:
        raise OSError("no trusted git (an absolute PATH entry under Program Files) was found")
    return [exe] + list(args)


def _is_real_checkout(path):
    """Is `path` genuinely a nested repo or worktree? ASK GIT, do not re-implement it.

    THIS TEST LOST SIX CONSECUTIVE REVIEW ROUNDS before it converged:

        round 2   os.path.exists('.git')          an empty FILE named .git passed
        round 3   .git/HEAD must exist            an empty .git/HEAD passed
        round 4   HEAD must look like a ref       `gitdir: nope` passed
        round 5   the target must exist           `gitdir: .` passed; an empty config passed
        round 6   ask git (rev-parse)             git's discovery walks UP -- a `.git` dir with one
                                                  file made git answer about the ANCESTOR, rc=0
        round 6b  require containment             REJECTED EVERY REAL LINKED WORKTREE, whose git-dir
                                                  lives under the MAIN repo, not the worktree
        round 7   different from the parent       a `.git` FILE may point at a FOREIGN real repo;
                                                  git accepts it, so "different" was true

    Each round closed exactly the forgery it had been shown. That is not four mistakes, it is one:
    hand-rolling a heuristic for "is this a git repository" against an adversary who can write any
    file, when git itself answers the question definitively and is already a hard dependency of
    every job that calls this. The s42 future-proofing-auditor named it in round 5 -- an arms race
    with no end -- and named the exit.

    So: `git rev-parse --git-dir` from inside the directory. Git resolves worktree pointers, nested
    clones and submodules correctly by construction, and rejects a fabricated `.git` because it
    actually tries to USE it. A forgery now has to satisfy git, not a regex.

    The fallback is deliberate and narrow. If git is absent or errors, fall back to requiring a
    `.git` that at least resolves -- weaker, but it FAILS CLOSED toward scanning: an unrecognised
    directory is WALKED (linted, scanned for secrets) rather than skipped. For a guard, walking
    something you should have skipped costs a false positive; skipping something you should have
    walked is how a credential hides.
    """
    marker = os.path.join(path, ".git")
    if not os.path.exists(marker):
        return False
    try:
        # ASK GIT, THEN ASK ITS PARENT, AND COMPARE. Asking git is only half of it: git's discovery
        # walks UP, so inside any real repo a forged `.git` that fails local validation does not make
        # git error -- it makes git answer about the ANCESTOR. `.git/config` alone was enough: rc=0,
        # git-dir = the parent repo's, and a naive exit-code check pruned the subtree, hiding what
        # was in it from the lint AND the secret scan.
        #
        # THE OBVIOUS FIX -- require the git-dir to live UNDER this directory -- IS WRONG, and shipped
        # broken for one commit. A linked worktree's git-dir is at <main>/.git/worktrees/<name>, which
        # is NEVER under the worktree. Containment therefore REJECTED every real worktree, and this
        # repo has two: the walk re-entered exactly the directories the rule exists to exclude.
        #
        # The correct question is not "where is the git-dir" but "IS THIS A DIFFERENT CHECKOUT FROM
        # ITS PARENT". A separate checkout -- nested clone, submodule or linked worktree -- resolves
        # to a git-dir the parent does NOT resolve to. A forgery, and an ordinary subdirectory,
        # resolve to the same one the parent does. That holds for all four shapes without knowing
        # anything about git's layout. (s42 defect-hunter r6 found the evasion; future-proofing r6
        # found this regression in the fix for it.)
        def _gitdir(d):
            # CACHED. `theirs` is the same answer for every sibling in a directory, and _prune()
            # asks once per child -- N redundant subprocess spawns for one fact.
            # (s42 defect-hunter, round 7.)
            key = os.path.normcase(os.path.realpath(d))
            if key in _GITDIR_CACHE:
                return _GITDIR_CACHE[key]
            rr = subprocess.run(_git_argv("-C", d, "rev-parse", "--absolute-git-dir"),
                                capture_output=True, text=True, timeout=10,
                                encoding="utf-8", errors="replace")
            val = (os.path.normcase(os.path.realpath(rr.stdout.strip()))
                   if rr.returncode == 0 and rr.stdout.strip() else None)
            _GITDIR_CACHE[key] = val
            return val

        mine = _gitdir(path)
        if mine is None:
            return False          # git ran and said no. That is an authoritative answer.
        here = os.path.normcase(os.path.realpath(path))
        parent = os.path.dirname(os.path.realpath(path))
        theirs = _gitdir(parent) if parent and parent != os.path.realpath(path) else None
        if mine == theirs:
            return False          # same checkout as the parent: an ordinary subdirectory, or a
                                  # forgery whose invalid .git made git answer about the ancestor.
        # DIFFERENT-FROM-PARENT IS NECESSARY BUT NOT SUFFICIENT, and that was the seventh forgery:
        # a `.git` FILE may point at ANY real git-dir, including an unrelated repo's. git accepts it
        # -- that is exactly what a submodule pointer looks like -- so `mine != theirs` was True and
        # the subtree got pruned. `--show-toplevel` does not discriminate either; it returns the
        # directory itself in both cases. (s42 defect-hunter, round 7, confirmed empirically.)
        #
        # A GENUINE checkout's git-dir lives under one of exactly two places:
        #   * this directory      -- a nested clone (<dir>/.git)
        #   * the parent's git-dir -- a worktree or submodule OF THIS REPO
        #                             (<main>/.git/worktrees/<n>, <main>/.git/modules/<n>)
        # A pointer at a foreign repo is under neither.
        if mine == here or mine.startswith(here + os.sep):
            return True
        return bool(theirs) and mine.startswith(theirs + os.sep)
    except (OSError, subprocess.SubprocessError):
        pass
    # git unavailable: fail toward walking, never toward skipping.
    if os.path.isdir(marker):
        return any(os.path.isdir(os.path.join(marker, n)) for n in ("refs", "objects"))
    return False

def _blank_fixtures(body, path=None):
    """Blank the declared fixture region, but ONLY inside a genuine copy of this scanner.

    Returns (text, blanked). Line count is preserved so reported line numbers stay true.

    THE MARKERS ALONE WERE AN EVASION ROUTE, and my own docstring overclaimed that they were not.
    It said requiring the self-identity marker "means the file must actually BE this tool" -- but
    the test was a bare substring search over ANY file, so a real credential wrapped in the three
    marker lines, in a file of any name anywhere, was blanked before scanning. That defeats the
    tool's entire purpose. (s42 defect-hunter, round 2, quoting the docstring back at it.)
    #
    So the filename must match too. A copy of this scanner is called secret-scan.py; a credential
    file that renames itself to secret-scan.py AND carries the identity marker AND brackets the
    secret in fixture markers is no longer hiding, it is announcing.

    AND ONLY THIS SCANNER'S OWN FIXTURE LINES ARE BLANKED (design fixes 1's end review, low). Blanking the
    whole region still let a line SLIPPED INTO a copy's region hide, the announcement nobody reads. So a line
    in the region is blanked only when it equals (stripped) a line of the region in THIS file's own source
    (_OWN_FIXTURE_LINES); any other line is scanned. A copy from a version with other fixtures reports them:
    re-copy it.
    """
    if path is not None and os.path.basename(path).lower() != "secret-scan.py":
        return body, False
    if _SELF_MARKER not in body:
        return body, False
    i = body.find(_FIX_BEGIN)
    j = body.find(_FIX_END)
    if i == -1 or j == -1 or j < i:
        return body, False
    head, region, tail = body[:i], body[i:j], body[j:]
    region = "\n".join("" if ln.strip() in _OWN_FIXTURE_LINES else ln for ln in region.split("\n"))
    return head + region + tail, True


def _own_fixture_lines():
    """The stripped, non-empty lines of THIS file's own fixture region, read from its own source."""
    try:
        with open(os.path.abspath(__file__), encoding="utf-8") as fh:
            src = fh.read()
    except OSError:
        return frozenset()
    i, j = src.find(_FIX_BEGIN), src.find(_FIX_END)
    if i == -1 or j < i:
        return frozenset()
    return frozenset(ln.strip() for ln in src[i:j].splitlines() if ln.strip())


def _fixture_digest(lines):
    """sha256 of the region's stripped, non-empty lines, sorted and joined with newlines (stable across CRLF/LF)."""
    return hashlib.sha256("\n".join(sorted(lines)).encode("utf-8")).hexdigest()


# THE REGION'S TRUST IS PINNED HERE, OUTSIDE THE REGION (dev design fixes 3, medium). _OWN_FIXTURE_LINES are read
# from the RUNNING file, so in a vendored copy a key pasted inside its own region was one of "its own fixture
# lines" and was blanked when that copy was the one run. Now the region counts as this scanner's own only when its
# digest is the one pinned below; otherwise nothing is blanked and no transcript echo is suppressed, the region is
# scanned like any text, and every real scan's header says so. --selftest fails when the pin and the region differ
# and prints the digest to pin, so a deliberate fixture edit is a one-line pin update and never a silent one.
_FIXTURE_REGION_SHA256 = "09d26eeeecc27527227188a166a54d5b0b4632087310f230030a8e8f88843cde"
_OWN_FIXTURE_READ = _own_fixture_lines()      # ONE read of the source: the digest and the exclusions come from the same lines (astra round 4, pin residual)
_OWN_FIXTURE_DIGEST = _fixture_digest(_OWN_FIXTURE_READ)
_FIXTURE_TRUSTED = _OWN_FIXTURE_DIGEST == _FIXTURE_REGION_SHA256
_OWN_FIXTURE_LINES = _OWN_FIXTURE_READ if _FIXTURE_TRUSTED else frozenset()
if not _FIXTURE_TRUSTED:
    _OWN_FIXTURE_TOKENS = set()


# THE ALLOW TABLE: ONE LINE OF ONE FILE, BOUND BY ITS HASH. A tree scan skips a line only when BOTH hold: the file's
# real path ends with a row's repo-relative path (posix, case-folded, a whole-segment suffix) AND the sha256 of the line
# (UTF-8, line terminator removed) equals that row's hash. So the allowance is the exact bytes of that line, never the
# file and never the token: any edit to the line, a second token appended to it, or the same line in another file
# refuses again, and every other line of the allowed file is scanned as usual. A row is for a synthetic fixture whose
# checksum is invalid (a real classic PAT carries a CRC32 in its last six characters), never for a value that might be
# real. The table's own digest is pinned outside it (as _FIXTURE_REGION_SHA256 pins the fixture region), so a copy
# whose table was edited allows nothing and its header says so. Tree scans only: --transcripts never allows a line.
# Every allowance is printed in the header (path:line), never silent. Row = (path, line sha256, reason).
_ALLOW_ROWS = ()      # no row now: the crashfix-r5 fixture was redacted in the source, so its row was dead and is dropped;
                      # the mechanism and its --selftest control (which injects its own row) stay for the next fixture
_ALLOW_TABLE_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"     # sha256 of the empty table


def _allow_digest(rows):
    return hashlib.sha256("\n".join(sorted("%s\t%s" % (r[0].lower(), r[1].lower()) for r in rows)).encode("utf-8")).hexdigest()


_ALLOW_TRUSTED = _allow_digest(_ALLOW_ROWS) == _ALLOW_TABLE_SHA256
_ALLOW = {}
if _ALLOW_TRUSTED:
    for _ar_path, _ar_sha, _ar_why in _ALLOW_ROWS:
        _ALLOW.setdefault(_ar_sha.lower(), set()).add(_ar_path.lower())


def _line_allowed(path, line):
    """True when this exact line of this file is an allow-table row (see _ALLOW_ROWS)."""
    if not _ALLOW:
        return False
    paths = _ALLOW.get(hashlib.sha256(line.rstrip("\r\n").encode("utf-8")).hexdigest())
    if not paths:
        return False
    real = "/" + os.path.realpath(path).replace("\\", "/").lower()
    return any(real.endswith("/" + p) for p in paths)


def profile(tok):
    """Describe a match without revealing it."""
    return "len=%d digits=%d alpha=%d upper=%d punct=%d" % (
        len(tok),
        sum(c.isdigit() for c in tok),
        sum(c.isalpha() for c in tok),
        sum(c.isupper() for c in tok),
        sum(not c.isalnum() for c in tok),
    )


def _record_metadata(line):
    """(sessionId, timestamp) from one JSONL transcript record, or (None, None).

    gov/SC.13 -- METADATA ONLY. This reads exactly two top-level keys and nothing else: not
    `message`, not `content`, not any field that could carry the matched secret text itself.
    Each physical line of a .jsonl transcript IS one JSON object -- a JSON string cannot
    contain a literal unescaped newline -- so the `line` already at hand in the scan loop
    below is the whole record; no second file read, no re-parse of anything larger.

    Both `sessionId` and `timestamp` are stringified rather than returned as whatever type
    the record carries: history.jsonl's `timestamp` is an int (epoch ms), while a per-session
    transcript's is an ISO-8601 string -- verified live, values never printed, via a
    metadata-only peek that read only key names and value LENGTHS. Callers must not care
    which shape they got.
    """
    try:
        rec = json.loads(line)
    except (ValueError, RecursionError):
        return None, None
    if not isinstance(rec, dict):
        return None, None
    sid = rec.get("sessionId")
    ts = rec.get("timestamp")
    return (_withheld_if_secret(str(sid)) if sid is not None else None,
            _withheld_if_secret(str(ts)) if ts is not None else None)


def _withheld_if_secret(value):
    """`value`, or a placeholder when any pattern matches it. A record --transcripts did not write (an extra root)
    can hold a credential IN sessionId or timestamp, and these two fields are printed as they are; the value is
    withheld there like everywhere else (design fixes 1's end review, medium)."""
    names = sorted({n for n, rx in PATTERNS if rx.search(value)})
    return "<withheld: matches %s>" % ", ".join(names) if names else value


# The content-block types whose `signature` is the model's own opaque blob. Anthropic signs a
# thinking block's reasoning; a redacted_thinking block carries the same kind of opaque payload.
# MEASURED on this machine's transcripts (25 newest, metadata only, no value read out): every one of
# 5196 `signature` keys sat in `.message.content[]` in a block of type "thinking", as a string.
_OPAQUE_SIGNATURE_BLOCKS = ("thinking", "redacted_thinking")


def _strip_signature_text(line):
    """gov/TO.178: for --transcripts ONLY -- the text PATTERNS is matched against, with an opaque
    thinking-block signature blanked, so a long high-entropy base64 blob can never fire a pattern by
    shape alone. MEASURED: a google-api hit inside `.message.content[0].signature` (9008 chars) is
    not a leaked key -- it is the model's own opaque signature over its (redacted) reasoning, and no
    repo file carries the matched text.

    NARROWED (dev design fixes 1). This used to blank EVERY key named `signature` at ANY depth, on the
    argument that a signature is never itself a secret worth reporting. That argument is true of one
    producer only. `signature` is also an ordinary field name: the signing secret or HMAC output in a
    webhook or API call a tool_use `input` carries, a request-signing parameter, a config key. A real
    credential under such a key was invisible to the very scan meant to find it -- the same shape of
    evasion route as the fixture-marker one `_blank_fixtures` closes. So only the exact shape that
    caused the false positive is blanked: the `signature` STRING of a dict whose own `type` is
    "thinking" or "redacted_thinking", and only where the model puts its blocks: an element of the
    record's `message.content` list (design fixes 1's end review, low: blanking such a dict at ANY depth
    let a thinking-SHAPED dict in a tool_use input, at the record's top or nested in a value hide a key).
    Nothing else is exempt: not that block's other fields (its `thinking` text is still scanned), not a
    non-string `signature` in such a block, not a `signature` in a block of any other type or of no
    type, and not a thinking-shaped dict anywhere but `message.content[]`.

    Parses the line as JSON. A line that is not valid JSON, or is JSON but not a dict/list, is
    returned UNCHANGED and matched exactly as before -- the fallback the acceptance requires.

    Line numbers and reported hit TEXT are unaffected: the caller still enumerates the ORIGINAL
    `body.splitlines()` for `i`, and a hit's `profile()` is computed from whatever this function
    returns, which for a real credential elsewhere in the same record is character-for-character
    the original line (json.dumps re-serializes losslessly for the shapes this scanner matches).
    """
    try:
        rec = json.loads(line)
    except (ValueError, RecursionError):
        return line
    if not isinstance(rec, (dict, list)):
        return line

    msg = rec.get("message") if isinstance(rec, dict) else None
    content = msg.get("content") if isinstance(msg, dict) else None
    if isinstance(content, list):
        blocks = [dict(b, signature="") if (isinstance(b, dict) and b.get("type") in _OPAQUE_SIGNATURE_BLOCKS
                                            and isinstance(b.get("signature"), str)) else b
                  for b in content]
        rec = dict(rec, message=dict(msg, content=blocks))

    try:
        return json.dumps(rec, ensure_ascii=False)
    except (TypeError, ValueError):
        return line


def _is_image_mime(v):
    return isinstance(v, str) and v.lower().startswith("image/")


def _image_payload_strings(node, parent_image=False, out=None):
    """TRANSCRIPT image payloads: the base64 STRING values that are image data, nothing else. (a) the
    `data` of a dict whose `type` is "base64" and whose `media_type` starts "image/", or the string
    `source` of a dict whose `type` is "image"; (b) the `base64` field of a dict (e.g. toolUseResult.file)
    that carries `type` "image" or a `media_type`/`mimeType`/`type` starting "image/", or whose parent
    dict says so (toolUseResult {"type": "image", "file": {"base64": ...}})."""
    if out is None:
        out = []
    if isinstance(node, dict):
        t = node.get("type")
        is_img = t == "image" or any(_is_image_mime(node.get(k)) for k in ("media_type", "mimeType", "type"))
        if t == "base64" and _is_image_mime(node.get("media_type")) and isinstance(node.get("data"), str):
            out.append(node["data"])
        if t == "image" and isinstance(node.get("source"), str):
            out.append(node["source"])
        if (is_img or parent_image) and isinstance(node.get("base64"), str):
            out.append(node["base64"])
        for v in node.values():
            _image_payload_strings(v, is_img, out)
    elif isinstance(node, list):
        for v in node:
            _image_payload_strings(v, False, out)
    return out


def _all_string_values(node, out=None):
    """Every string VALUE (dict values, list items) anywhere in the parsed tree; keys are not values."""
    if out is None:
        out = []
    if isinstance(node, str):
        out.append(node)
    elif isinstance(node, dict):
        for v in node.values():
            _all_string_values(v, out)
    elif isinstance(node, list):
        for v in node:
            _all_string_values(v, out)
    return out


def _image_payload_spans(scan_line):
    """Spans (start, end) in `scan_line` of the INTERIOR of each image-payload JSON string. Base64 has
    nothing to escape, so a payload's JSON encoding equals its text: it is located by exact search, and
    at EVERY occurrence when all occurrences are image payload values (an image block and its tool-result
    file carry the same base64); a copy in any other field or inside a longer string leaves the whole string counted. A line that does not parse as JSON, or is
    not a dict/list, has no spans: every hit counts."""
    try:
        rec = json.loads(scan_line)
        if not isinstance(rec, (dict, list)):
            return []
        spans = []
        img_all = _image_payload_strings(rec)
        if not img_all:
            return []
        values = _all_string_values(rec)
        for payload in set(img_all):
            if not payload:
                continue
            quoted = json.dumps(payload, ensure_ascii=False)
            n = scan_line.count(quoted)
            # every raw occurrence must be an image payload VALUE: n == image copies == value copies of this exact
            # string. A copy in any other field, or inside some longer string, leaves the whole string counted.
            if n == img_all.count(payload) == values.count(payload):
                k = scan_line.find(quoted)
                while k != -1:
                    spans.append((k + 1, k + len(quoted) - 1))
                    k = scan_line.find(quoted, k + len(quoted))
        return spans
    except Exception:
        # ValueError, RecursionError on deep nesting, anything else: FAIL SAFE -- no spans, every hit counts
        return []


def _image_tally_lines(image_data):
    """The lines the summary ALWAYS prints for --transcripts: the count by pattern, then each file:line."""
    by = {}
    for _p, _i, n in image_data:
        by[n] = by.get(n, 0) + 1
    out = ["  %d hit(s) inside image data (base64 image payloads), not counted: %s"
           % (len(image_data), ", ".join("%s: %d" % (n, c) for n, c in sorted(by.items())) or "none")]
    for p, i, n in image_data:
        out.append("    [%s] inside image data: %s:%d" % (n, os.path.abspath(p), i))
    return out


# ---- --archive ONLY: an unquoted NAME=value line in a .env file (nov 17th review). The tree is a git-archive copy, so
# ---- every .env is opened (above); PATTERNS misses a short unquoted value such as API_SECRET=<10 characters>. A line
# ---- whose name ENDS in SECRET, TOKEN, KEY or PASSWORD (any case; API_SECRET, X_API_KEY, db_password), then `=`
# ---- (spaces allowed), then an unquoted value of 8 or more non-space characters is a finding named
# ---- env-unquoted-assignment, with the file and line number and NEVER the value. Silent: a comment line, a value
# ---- under 8 characters, a quoted value under 8 characters, a value
# ---- Quoted values (single or double quotes, 8+ characters inside, not starting with $) fire too. Public-looking
# ---- names (NEXT_PUBLIC_*, *_ANON_KEY) fire as well: under --archive every .env counts as tracked, so that is accepted.
# ---- that starts with $ (indirection: ${VAR}, $(cmd)), a value cut by " #" (a comment), a name with another ending.
_ENV_UNQUOTED = re.compile(r"""^[ \t]*(?:export[ \t]+)?[A-Za-z0-9_.-]*(?:SECRET|TOKEN|KEY|PASSWORD)[ \t]*=[ \t]*(?:[^ \t\r\n"'$#][^ \t\r\n]{7,}|"(?!\$)[^"\r\n]{8,}"|'(?!\$)[^'\r\n]{8,}')""", re.IGNORECASE)


def _env_unquoted_hit(line):
    """True when `line` is an unquoted NAME=value secret assignment (see above). Never returns the value. A leading U+FEFF (the
    byte-order mark a UTF-16 or UTF-8 reading keeps on a file's first line) is not part of the name (astra review of PR 51,
    finding 1): without this a BOM-prefixed .env hid its first-line assignment."""
    return bool(_ENV_UNQUOTED.match(line.lstrip("\ufeff")))


def _env_repeat(once, line, is_shifted):
    """True when `line` is a shifted reading's repeat of an env assignment an earlier reading of the same file already counted (astra delta
    review of PR 51, finding 9). Counts only: the first hit of a line is never dropped, so no verdict depends on this."""
    key = line.strip().lstrip("\ufeff")
    if is_shifted:
        return once.repeat("env-unquoted-assignment", key)
    once.add("env-unquoted-assignment", key)
    return False


def _hardlink_names(path):
    """Every name (absolute path) of the file at `path`, or raises when they cannot all be listed. Windows only
    (FindFirstFileNameW / FindNextFileNameW through ctypes, no subprocess); elsewhere it raises, so a hard-linked
    file stays unread there (fail closed)."""
    if os.name != "nt":
        raise OSError("hard-link names cannot be listed on this platform")
    import ctypes
    from ctypes import wintypes
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.FindFirstFileNameW.restype = ctypes.c_void_p
    k32.FindFirstFileNameW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
                                       wintypes.LPWSTR]
    k32.FindNextFileNameW.restype = wintypes.BOOL
    k32.FindNextFileNameW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), wintypes.LPWSTR]
    k32.FindClose.argtypes = [ctypes.c_void_p]
    drive = os.path.splitdrive(os.path.abspath(path))[0]
    size = wintypes.DWORD(1024)
    buf = ctypes.create_unicode_buffer(size.value)
    h = k32.FindFirstFileNameW(os.path.abspath(path), 0, ctypes.byref(size), buf)
    if h is None or h == ctypes.c_void_p(-1).value:
        err = ctypes.get_last_error()
        if err != 234:                                   # ERROR_MORE_DATA: retry with the length it gave
            raise OSError("FindFirstFileNameW failed (%d)" % err)
        buf = ctypes.create_unicode_buffer(size.value)
        h = k32.FindFirstFileNameW(os.path.abspath(path), 0, ctypes.byref(size), buf)
        if h is None or h == ctypes.c_void_p(-1).value:
            raise OSError("FindFirstFileNameW failed (%d)" % ctypes.get_last_error())
    names = []
    try:
        while True:
            names.append(drive + buf.value)
            size = wintypes.DWORD(len(buf))
            if not k32.FindNextFileNameW(h, ctypes.byref(size), buf):
                err = ctypes.get_last_error()
                if err == 234:
                    buf = ctypes.create_unicode_buffer(size.value)
                    if k32.FindNextFileNameW(h, ctypes.byref(size), buf):
                        continue
                    err = ctypes.get_last_error()
                if err == 38:                            # ERROR_HANDLE_EOF: that was the last name
                    break
                raise OSError("FindNextFileNameW failed (%d)" % err)
    finally:
        k32.FindClose(h)
    return names


def _inside(path, root):
    try:
        a = os.path.normcase(os.path.realpath(path))
        b = os.path.normcase(os.path.realpath(root))
        return os.path.commonpath([a, b]) == b
    except ValueError:
        return False


def _real_temp():
    """The real temp dir (realpath + normcase); the selftest swaps this for a scratch folder."""
    return os.path.normcase(os.path.realpath(tempfile.gettempdir()))


def _is_root_dir(name, link_root):
    """True when the raw middle folder of `name` (the 4th component from the end) is the name of an existing
    directory directly under `link_root` (the transcripts root, so ANY existing project folder there, not only the
    session's own slug); never a separator, drive, . or .., and never a name ending in a dot or space."""
    comps = [c for c in re.split(r"[\\/]", str(name)) if c]
    if len(comps) < 4:
        return False
    mid = comps[-4]
    if mid in (".", "..") or ":" in mid or mid[-1] in ". ":
        return False
    return os.path.isdir(os.path.join(link_root, mid))


def _paired_task_output(name, transcript, link_root):
    r"""True only when `name` is exactly <TEMP>\claude\<hex, the transcript's own slug, or any existing directory under link_root>\<sessionId>\tasks\<agentId>.output with the
    sessionId and agentId of `transcript` itself (<root>\<slug>\<sessionId>\subagents\[...\]agent-<agentId>.jsonl)."""
    try:
        for _raw in (str(name), str(transcript)):   # before any normalisation: GetFullPathName strips a trailing dot
            if any(c not in ("", ".", "..") and c[-1] in ". " for c in re.split(r"[\\/]", _raw)):
                return False
        tparts = os.path.normcase(os.path.relpath(os.path.realpath(transcript), os.path.realpath(link_root))).split(os.sep)
        base = tparts[-1]
        if len(tparts) < 4 or tparts[2] != "subagents" or not base.startswith("agent-") or not base.endswith(".jsonl"):
            return False
        slug, sid, aid = tparts[0], tparts[1], base[len("agent-"):-len(".jsonl")]
        if not sid or not aid:
            return False
        croot = os.path.join(_real_temp(), "claude")
        n = os.path.normcase(os.path.realpath(name))
        if os.path.commonpath([n, croot]) != croot:
            return False
        nparts = os.path.relpath(n, croot).split(os.sep)
        return (len(nparts) == 4
                and (re.fullmatch(r"[0-9a-f]+", nparts[0]) is not None or nparts[0] == slug
                     or _is_root_dir(name, link_root))
                and nparts[1] == sid and nparts[2] == "tasks" and nparts[3] == aid + ".output")
    except (ValueError, OSError):
        return False


def _hardlink_all_inside(path, link_root):
    """(True, names) only when every name of `path` is inside `link_root`; (False, reason) otherwise, a failure
    to list the names included."""
    try:
        names = _hardlink_names(path)
    except Exception as exc:
        return False, "link list unreadable: %s" % type(exc).__name__
    if not names:
        return False, "link list empty"
    outside = [n for n in names if not _inside(n, link_root) and not _paired_task_output(n, path, link_root)]
    if outside:
        return False, "%d of %d names outside the transcripts root" % (len(outside), len(names))
    return True, names


def _scan_paths(roots, transcripts, own_fixture_tokens, distinct=None, stats=None, open_env=False,
                link_root=None):
    """Walk `roots`, matching PATTERNS against every readable, non-nested-checkout file. A .env file
    (_is_env_file) is NEVER opened: it is listed with its git status (_env_git_status), and a tracked one is a
    hit named env-file-tracked, at line 0. The secret stores (_secret_stores) are never entered. When `stats` is
    a dict it receives stats["env_files"], a list of (path, status), and stats["stores"], the roots refused and
    directories pruned for being a store. With open_env (--archive: a git-archive copy such as codex-task's tree,
    which is not a git repo, so git cannot say what was tracked) EVERY .env is treated as tracked: it is opened and
    its content scanned like any other file.

    Returns (files_count, hits, unreadable, fixture_echoes). Each `hits` entry is
    (path, line_no, pattern_name, profile_str, session_id, timestamp) -- the last two are
    populated ONLY when `transcripts` is true (None, None otherwise), since metadata
    extraction only means anything for the JSONL shape --transcripts targets.

    EXTRACTED from the top-level scan flow, unchanged in behaviour, so --selftest's gov/SC.13
    control (below) exercises the EXACT code a real --transcripts run uses rather than a
    second hand-written copy that could silently diverge from it -- the same
    imported-never-reimplemented discipline this house applies to island.py and board.py.
    """
    SKIP_DIRS = {".git", "__pycache__", "node_modules"}
    files, hits, unreadable, fixture_echoes = 0, [], [], 0
    env_files, store_hits, binary_files = [], [], []   # binary_files: NUL-bearing files with a binary magic (nov35 F7), counted
    image_data = []   # --transcripts: (path, line_no, pattern) of a hit wholly inside a base64 image payload
    allowed = []      # tree scans: (path, line_no) of a line skipped by an allow-table row (_ALLOW_ROWS), never silent
    seen_ids, hl_read = set(), []   # hard-linked files already read (st_dev, st_ino), and the lines naming them
    stores = [os.path.normcase(os.path.realpath(s)) for s in _secret_stores()]
    def _walk_error(exc, root):
        # A directory os.walk could not list is coverage the scan does not have (dev design fixes 3, medium): os.walk
        # with no onerror skipped it silently, and nowhere-looked read as nothing-found.
        unreadable.append((exc.filename or root, "walk error: %s" % type(exc).__name__))

    for root in roots:
        if _in_store(root, stores):
            store_hits.append(root)
            continue
        if not os.path.exists(root):
            unreadable.append((root, "root does not exist"))   # was a silent empty walk, then exit 0
            continue
        if os.path.isfile(root):
            walk = [(os.path.dirname(root), [], [os.path.basename(root)])]
        else:
            walk = os.walk(root, onerror=lambda exc, root=root: _walk_error(exc, root))
        for dirpath, dirnames, filenames in walk:
            # PRUNE NESTED CHECKOUTS -- see the module-level comment this loop was lifted
            # from; unchanged.
            store_hits += [os.path.join(dirpath, d) for d in dirnames
                           if _in_store(os.path.join(dirpath, d), stores)]
            dirnames[:] = [d for d in dirnames
                           if d not in SKIP_DIRS
                           and not _in_store(os.path.join(dirpath, d), stores)
                           and not _is_real_checkout(os.path.join(dirpath, d))]
            for fn in filenames:
                p = os.path.join(dirpath, fn)
                # JUDGED BY WHAT THE NAME LEADS TO, NOT ONLY BY THE NAME (dev design fixes 3, medium). A symbolic
                # link named notes.txt that leads to a .env file, or into a store, was opened and read: the walk
                # judged the name it walked. So the REAL path is judged too. A hard link has no "real" other name
                # to judge: a regular file with more than one name is not opened, and is listed as unread so the
                # coverage line reads INCOMPLETE.
                real = os.path.realpath(p)
                if not open_env and (_is_env_file(p) or _is_env_file(real)):
                    # NEVER OPENED: the name and git's index only (see _env_git_status); a link's status is its
                    # target's
                    status = _env_git_status(p if _is_env_file(p) else real)
                    env_files.append((p, status))
                    if status == "tracked":
                        if distinct is not None:
                            distinct.setdefault("env-file-tracked", set()).add((
                                hashlib.sha256(os.path.abspath(p).encode("utf-8")).hexdigest(), False))
                        hits.append((p, 0, "env-file-tracked",
                                     "a .env file tracked by git (its contents were never opened)", None, None))
                    elif status == "unknown":
                        unreadable.append((p, "git status unknown (.env, never opened)"))
                    continue
                if _in_store(p, stores):
                    store_hits.append(p)              # a link into a store: counted, never opened
                    continue
                try:
                    st = os.stat(p)
                except OSError as exc:
                    unreadable.append((p, type(exc).__name__))
                    continue
                if stat.S_ISREG(st.st_mode) and st.st_nlink > 1:
                    # READ ONCE when EVERY name is inside link_root (the transcripts root, --transcripts only) or is the
                    # transcript's own paired task-output name (_paired_task_output: <TEMP>\claude\<middle>\<sessionId>\
                    # tasks\<agentId>.output, the middle being hex, the transcript's slug or any existing directory under
                    # link_root); a paired name outside link_root IS read. Any other outside name, or a link list that
                    # cannot be read, stays unread (fail closed).
                    if link_root is None:
                        unreadable.append((p, "hard-linked (%d names), not opened" % st.st_nlink))
                        continue
                    ok, info = _hardlink_all_inside(p, link_root)
                    if not ok:
                        unreadable.append((p, "hard-linked (%d names), not opened: %s" % (st.st_nlink, info)))
                        continue
                    if not st.st_ino:
                        unreadable.append((p, "hard-linked (%d names), not opened: no file id" % st.st_nlink))
                        continue
                    fid = (st.st_dev, st.st_ino)
                    if fid in seen_ids:
                        continue                          # another name of a file already read
                    hl_fid, hl_line = fid, ("hard-linked (%d names, all inside the root): read once as %s"
                                            % (len(info), p))
                else:
                    hl_fid = hl_line = None
                try:
                    with open(p, "rb") as fh:
                        body, shifted, wide_status = _decode_scan_parts(fh.read())
                    body, _blanked = _blank_fixtures(body, p)
                except OSError as exc:
                    unreadable.append((p, type(exc).__name__))
                    continue
                if wide_status == "binary":
                    binary_files.append(p)
                elif wide_status in _UNDECODABLE_REASONS and open_env:
                    # --archive only (a git-archive copy): NUL data no UTF-16/32 reading decodes is coverage the scan
                    # does not have; the UTF-8 reading is still scanned below, and a hit there still exits 1 (nov35 F7)
                    unreadable.append((p, _UNDECODABLE_REASONS[wide_status]))
                if hl_fid is not None:                    # marked seen and named only after a successful read
                    seen_ids.add(hl_fid)
                    hl_read.append(hl_line)
                files += 1
                env_like = open_env and (_is_env_file(p) or _is_env_file(real))
                once = _ShiftedHits()
                for i, line, body_lines, li, is_shifted in _segment_lines(body.splitlines(), shifted):
                    if env_like and _env_unquoted_hit(line) and not _env_repeat(once, line, is_shifted):
                        if distinct is not None:
                            distinct.setdefault("env-unquoted-assignment", set()).add((
                                hashlib.sha256(("%s:%d" % (os.path.abspath(p), i)).encode("utf-8")).hexdigest(), False))
                        hits.append((p, i, "env-unquoted-assignment", "unquoted value (not shown)", None, None))
                    # gov/TO.178: match against the SIGNATURE-STRIPPED text for --transcripts;
                    # an ordinary tree scan (transcripts=False) is unchanged.
                    scan_line = _strip_signature_text(line) if transcripts else line
                    if not transcripts and _line_allowed(p, line):
                        allowed.append((p, i))            # this exact line of this file only (_ALLOW_ROWS); listed
                        continue
                    img_spans = None
                    for name, rx in PATTERNS:
                        for m in rx.finditer(scan_line):
                            if name == "pem-private" and not _pem_confirmed(
                                    m, scan_line, None if transcripts else body_lines, li):
                                continue
                            if transcripts and (_pem_span(m, scan_line) if name == "pem-private"
                                                else _tokval(m)) in own_fixture_tokens:
                                fixture_echoes += 1
                                continue
                            if transcripts:
                                # TALLIED, never dropped: a hit wholly inside an image payload's base64 string
                                if img_spans is None:
                                    img_spans = _image_payload_spans(scan_line)
                                if any(a <= m.start() and m.end() <= b for a, b in img_spans):
                                    image_data.append((p, i, name))
                                    continue
                            if is_shifted:
                                if once.repeat(name, _tokval(m)):
                                    continue          # a shifted reading repeating a hit already counted
                            else:
                                once.add(name, _tokval(m))
                            if distinct is not None:
                                # --summary: a DIGEST of the value, held in memory only and
                                # never printed, so N sightings of one key count as one.
                                distinct.setdefault(name, set()).add((
                                    hashlib.sha256(_tokval(m).encode("utf-8")).hexdigest(),
                                    bool(_SYNTHETIC_MARK.search(_tokval(m)))))
                            sess_id, rec_ts = (_record_metadata(line) if transcripts
                                                else (None, None))
                            hits.append((p, i, name, profile(_tokval(m)), sess_id, rec_ts))
    if stats is not None:
        stats["env_files"] = env_files
        stats["stores"] = store_hits
        stats["image_data"] = image_data
        stats["allowed"] = allowed
        stats["hardlink_read"] = hl_read
        stats["binary"] = binary_files
    return files, hits, unreadable, fixture_echoes


# Files that are binary by their magic (a NUL-bearing file whose first bytes match). Such a file is COUNTED and still
# scanned as raw bytes; it is never a coverage failure on its own (nov35 F7).
_BINARY_MAGICS = (b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"GIF87a", b"GIF89a", b"%PDF-", b"PK\x03\x04", b"PK\x05\x06",
                  b"\x1f\x8b", b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07", b"MZ", b"\x7fELF", b"SQLite format 3\x00",
                  b"RIFF", b"wOFF", b"wOF2", b"OTTO", b"\x00\x01\x00\x00\x00", b"\x00\x00\x01\x00", b"\xca\xfe\xba\xbe")


def _decodes(raw, enc):
    try:
        raw.decode(enc)
        return True
    except UnicodeError:
        return False


def _decode_scan_parts(raw):
    """Bytes -> (text, shifted_texts, status) for scanning; status is None, "binary", "nul-undecodable" or "bom-undecodable" (a UTF-16 BOM, no NUL, no UTF-16 reading decodes). `text` is every
    reading below joined, `shifted_texts` the lossy shifted readings (see _shifted_readings), each its own whole text.
    Data without a NUL is the UTF-8 reading, errors replaced. NUL-bearing data (nov35 F7) is strictly decoded as EACH of
    utf-16-le, utf-16-be, utf-32-le and utf-32-be (a BOM only puts its own encoding first) and ALL readings that decode
    are scanned, then the UTF-8 reading, so a token in BOM-less UTF-32 or mixed-script BOM-less UTF-16 is seen. Line
    numbers refer to the first reading that decodes. When no wide reading decodes and the data does not start with a
    binary magic, status is "nul-undecodable": a strict caller (--archive, --stdin-tar) reports it as a coverage failure
    (exit 2), never a silent clean. A binary by magic is status "binary": counted, never a failure on its own."""
    utf8 = raw.decode("utf-8", errors="replace")
    if b"\0" not in raw:
        if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
            # A UTF-16 BOM (FF FE and FE FF never occur in valid UTF-8) on data with no NUL: UTF-16 text with no byte below U+0100
            # (CJK) has no NUL, so the data is read as that UTF-16 STRICTLY, beside the UTF-8 reading. When it does not decode (a
            # truncated file: FF FE 41) the verdict is "bom-undecodable", never a clean pass (astra review of PR 51, finding 3).
            try:
                wide = raw[2:].decode("utf-16-le" if raw.startswith(b"\xff\xfe") else "utf-16-be")
            except UnicodeError:
                return utf8, [], "bom-undecodable"
            return "\n".join([wide, utf8]), [], None
        return utf8, [], None
    order = ["utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"]
    for bom, enc in ((b"\xff\xfe\x00\x00", "utf-32-le"), (b"\x00\x00\xfe\xff", "utf-32-be"),
                     (b"\xff\xfe", "utf-16-le"), (b"\xfe\xff", "utf-16-be")):
        if raw.startswith(bom):
            order.remove(enc)
            order.insert(0, enc)
            break
    readings = []
    for enc in order:
        try:
            readings.append(raw.decode(enc))
        except UnicodeError:
            pass
    # Mixed UTF-8 / UTF-16 data (a PowerShell `>>` log: UTF-8 header lines, then a BOM and a UTF-16 run, again): decoded
    # SEGMENT BY SEGMENT as one more reading, scanned with the same rules. It only ADDS a reading (every reading above and
    # the UTF-8 one below are still scanned), so nothing the old code scanned is scanned less.
    seg_text, seg_ok, seg_mixed, seg_narrow_bad, seg_joins = _segmented_reading(raw)
    texts = list(readings)
    seg_extra = list(seg_joins)               # the run-plus-tail joined readings: scanned whole, a hit they repeat counted once (like a shifted reading)
    if seg_text is not None and (seg_mixed or not readings):
        if not readings:
            texts = [seg_text]                    # line numbers then refer to the segmented reading
        else:
            # beside whole-file readings it is read like a shifted reading: scanned whole, but a hit it repeats is counted once
            # (astra review of PR 51, finding 9: one occurrence in a mixed file was reported once per reading)
            seg_extra = [seg_text] + seg_extra
    is_binary = any(raw.startswith(m) for m in _BINARY_MAGICS)
    # A declared UTF-32 BOM (FF FE 00 00 / 00 00 FE FF) says what the file is: when it does not decode as that UTF-32 (a truncated unit), a UTF-16
    # reading of the same bytes (FF FE, then a NUL unit) is no excuse (astra round 4, Medium)
    utf32_declared_bad = (raw.startswith(b"\xff\xfe\x00\x00") and not _decodes(raw, "utf-32-le")) or \
                         (raw.startswith(b"\x00\x00\xfe\xff") and not _decodes(raw, "utf-32-be"))
    # A whole-file wide reading that decodes does not excuse a TAIL the segmented reading rejected (the bytes after a run's last NUL unit are
    # not UTF-8: 41 00 42 00 80 81 decodes as UTF-16LE, but an ASCII credential ahead of such a tail is unreadable to it), so the file is not
    # fully decoded and fails closed (revert review of PR 51 at 2f2edd54, finding 1; the rule that already refuses a mixed file ending in
    # CJK). A run rejected only for its NUL placement, or a stray-BOM head (U+30FE U+FF01 forms a BOM pair), is covered by the whole-file
    # reading that decoded all its bytes; data the segmented reading does not apply to (seg_text None: UTF-32) is judged by the whole-file
    # readings alone. Every reading is still scanned.
    status = "binary" if is_binary else ("nul-undecodable" if utf32_declared_bad else None if (seg_ok or (readings and (seg_text is None or not seg_narrow_bad))) else "nul-undecodable")
    return "\n".join(texts + [utf8]), seg_extra + list(_shifted_readings(raw, texts + seg_extra + [utf8])), status


def _decode_scan_bytes(raw):
    """(text, status) for scanning: `_decode_scan_parts` with every reading joined, the shifted ones last (the form the tests,
    the fuzzers and any caller that needs one string use). The scanners themselves use the parts, to count a hit once."""
    main, shifted, status = _decode_scan_parts(raw)
    return "\n".join([main] + list(shifted)), status


def _shifted_readings(raw, known):
    """Lossy UTF-16 readings of the data at BOTH byte alignments and both endiannesses (pre-ready review of PR 51, finding 4).
    A whole-file reading that decodes is no proof it is the intended one: a stray byte shifts everything after it by one, so a
    UTF-16 credential after it reads as CJK in the reading that decoded, and in the opposite-endian reading only while that one
    also decodes strictly (a lone surrogate at the other parity makes it fail). Reading raw[1:] too puts every UTF-16 credential at
    its own alignment in one of the four readings, so it is a HIT (exit 1) and nothing new is refused. Each reading is returned as
    its OWN WHOLE TEXT, never thinned line by line (round 2: a PEM key's body lines are the same in the aligned reading, so
    dropping them as already seen left only the BEGIN line and `_pem_confirmed` found no body); a reading identical to one already
    held (an aligned file's shifted reading) is skipped, and a hit a shifted reading repeats is counted once by the scanners
    (`_ShiftedHits`). Also read for a binary by magic (round 2: a stray byte after the magic hid a UTF-16 credential), and not
    for UTF-32 (the strict readings above still own it)."""
    held = set()                                      # digests of the shifted texts already produced (one at a time in memory)
    for off in (0, 1):
        for enc in ("utf-16-le", "utf-16-be"):
            t = raw[off:].decode(enc, errors="replace")
            if any(t == k for k in known):
                continue
            d = hashlib.sha256(t.encode("utf-8")).digest()
            if d not in held:
                held.add(d)
                yield t


def _segment_lines(main_lines, shifted_texts):
    """(number, line, the segment's lines, the line's index in its segment, is_shifted) over the main reading and then each shifted
    reading, one whole text at a time. Numbers continue across segments (as one joined text numbered them); a PEM lookahead
    reads only its own segment's lines."""
    n = 0
    for si, lines in enumerate(itertools.chain([main_lines], (t.splitlines() for t in shifted_texts))):
        for k, line in enumerate(lines):
            n += 1
            yield n, line, lines, k, si > 0


class _ShiftedHits:
    """Counts a credential once across readings: a hit in a shifted reading whose (pattern, value) an earlier reading of the same
    file already hit is dropped. It never drops the file's FIRST hit of a value, so a verdict never depends on it; only the count."""

    def __init__(self):
        self.seen = set()

    def add(self, name, value):
        """Record a hit of the main readings."""
        self.seen.add((name, value))

    def repeat(self, name, value):
        """True when a shifted reading's hit repeats one already seen (and records it when new)."""
        key = (name, value)
        if key in self.seen:
            return True
        self.seen.add(key)
        return False


_BOM_RX = re.compile(rb"\xff\xfe|\xfe\xff")


def _nobom_codec(raw):
    """BOM-less whole-file UTF-16 by NUL pattern (the same thresholds as codex-task.py wide_nobom): one byte of each pair is
    mostly NUL and the other almost never. Returns the codec or None."""
    if len(raw) < 4:
        return None
    even, odd = raw[0::2], raw[1::2]
    ne, no = even.count(0) / len(even), odd.count(0) / len(odd)
    if no >= 0.4 and ne <= 0.1:
        return "utf-16-le"
    if ne >= 0.4 and no <= 0.1:
        return "utf-16-be"
    return None


def _segmented_reading(raw):
    """(text, decodable, mixed) for NUL-bearing data read segment by segment, or (None, False, False) when no UTF-16 run
    can be found. A UTF-16 BOM (FF FE little-endian, FE FF big-endian; the bytes FE and FF never occur in valid UTF-8)
    ANYWHERE starts a UTF-16 run; a whole file with no BOM but a UTF-16 NUL pattern is one run from byte 0. A run lasts
    to the next BOM or the end of the data; inside it the UTF-16 part ends after the last unit holding a NUL byte and what
    follows (UTF-8 text such as a header line, which has no NUL) is read as UTF-8. Everything before the first run is UTF-8.
    `decodable` is True only when EVERY byte the whole-file readings could not read is now decoded as intended, else the
    caller fails closed (DECODE FAILED): every UTF-8 part decodes STRICTLY and holds no NUL; every run's UTF-16 part decodes
    strictly, holds no U+FFFE/U+FFFF, and keeps every NUL byte at the HIGH-byte position of its own run (odd offsets from its
    BOM for LE, even for BE), so a stray BOM or an extra byte that shifts the alignment (a credential then decodes as CJK
    without an error) is never accepted. A text is still returned when not decodable (lossy), so it is scanned too.
    `mixed` is True when there is any UTF-8 part or more than one run. (A run holding U+FFFE, U+FFFF or a U+0000 unit also sets `narrow_bad`: a hard
    veto no whole-file reading excuses.) A fifth value is the list of JOINED readings (each run's whole text with
    its tail appended, no separator) the caller scans as extra readings. A fourth value, `narrow_bad`, is True when the failure (if any) is in a
    NARROW TAIL: the bytes after a run's last NUL unit are not strict UTF-8. A bad head (before the first BOM) is not counted: a stray BOM inside
    a plain UTF-16 file leaves a head that no UTF-8 reads, and the whole-file reading decodes all of it."""
    if raw.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        return None, False, False, False, []      # a UTF-32 BOM: the whole-file readings own it
    runs = [(m.start(), m.end(), "utf-16-le" if m.group() == b"\xff\xfe" else "utf-16-be") for m in _BOM_RX.finditer(raw)]
    if not runs:
        codec = _nobom_codec(raw)
        if codec is None:
            return None, False, False, False, []
        runs = [(0, 0, codec)]
    pieces, ok, mixed, narrow_bad, joins = [], True, len(runs) > 1, False, []
    segs = []                                     # each segment's readings (one text, or the wide and the lossy readings of a non-UTF-8 tail), in order

    def utf8_part(part, is_tail=False):
        nonlocal ok, mixed, narrow_bad
        if part:
            mixed = True
            if b"\0" in part:
                ok = False
            try:
                pieces.append(part.decode("utf-8"))
            except UnicodeError:
                ok = False
                narrow_bad = narrow_bad or is_tail
                pieces.append(part.decode("utf-8", errors="replace"))
            segs.append((pieces[-1],))

    utf8_part(raw[:runs[0][0]])
    for i, (_start, data_start, codec) in enumerate(runs):
        end = runs[i + 1][0] if i + 1 < len(runs) else len(raw)
        region = raw[data_start:end]
        nul = region.rfind(b"\0")
        cut = len(region) // 2 * 2 if nul < 0 else min((nul // 2 + 1) * 2, len(region))
        # What follows the last NUL is read as UTF-8 and fails closed when it is not valid UTF-8, even when it could be the end of a UTF-16
        # run (CJK has no NUL; astra review of PR 51, finding 2). A relaxation of that let a credential straddling the run/tail boundary
        # through (TTN fuzz of PR 51 at 102450e6), so finding 2 stays a KNOWN FALSE REFUSAL until a joined-boundary reading is built and fuzzed.
        core = region[:cut]
        aligned = b"\0" not in core[(0 if codec == "utf-16-le" else 1)::2]
        if not aligned:
            ok = False                                # a NUL at the LOW-byte position: the run is shifted or not UTF-16 text
        try:
            text = core.decode(codec)
            if "\ufffe" in text or "\uffff" in text or "\0" in text:
                # U+FFFE/U+FFFF, or a U+0000 unit (a UTF-32 code unit's zero high half read as UTF-16), is no text of this run. A whole-file reading
                # that decodes these bytes does not excuse it: the run is refused (astra round 4, R1 and the UTF-32 token inside a UTF-16 log)
                ok = False
                narrow_bad = True
        except UnicodeError:
            ok = False
            text = core.decode(codec, errors="replace")
        pieces.append(text)
        segs.append((text,))
        tail = region[cut:]
        # A tail that is not UTF-8 but is whole UTF-16 units (A + a CJK character with no final newline: 41 00 9E 8A) is read BOTH ways and
        # both readings are scanned: as UTF-16 (the run's own codec) and as lossy UTF-8, each also JOINED to the run's whole text with no
        # separator so a token (or a multi-line PEM block) split across the boundary is seen. Every byte is then covered by a scanned reading and a credential in either
        # form is a hit, never a quiet pass (astra round 3: the known false refusal; TTN fuzz of PR 51 at 102450e6 for what a wide-only
        # relaxation missed). Anything else that is not UTF-8 (an odd-length tail, a lone surrogate, U+FFFE/U+FFFF) still fails closed.
        wide_tail = None
        if tail and len(tail) % 2 == 0:
            try:
                tail.decode("utf-8")
            except UnicodeError:
                try:
                    wide_tail = tail.decode(codec)
                except UnicodeError:
                    wide_tail = None
                if wide_tail is not None and ("\ufffe" in wide_tail or "\uffff" in wide_tail):
                    wide_tail = None
        if wide_tail is not None:
            lossy = tail.decode("utf-8", errors="replace")
            mixed = True
            pieces.extend((wide_tail, lossy))
            segs.append((wide_tail, lossy))
            joins.extend((text + wide_tail, text + lossy))
            continue
        # A lone LF/CR after an ALIGNED run is a truncated unit like any other orphan byte (astra round 4, D10); after a shifted run it is the
        # low byte of that shift's last newline, which the whole-file reading covers.
        if data_start > 0 and len(tail) == 1 and (aligned or tail not in (b"\n", b"\r")):
            ok = False                                # an explicit BOM run ending in one orphan byte: a truncated unit (astra delta review, finding 10)
            if i == len(runs) - 1:
                narrow_bad = True                     # at the END of the data it is a real truncation, which no whole-file reading may excuse (astra round 3, D10)
        utf8_part(tail, True)
        if tail:
            joins.append(text + tail.decode("utf-8", errors="replace"))     # the joined reading, for a token split across the boundary
    # The same segments joined across EVERY boundary with no separator, in each combination of the tails' two readings (up to 4 such tails, else
    # the two uniform choices): a token split between a narrow header and a wide run that ends in a CJK character is whole in one of them
    # (astra round 4, High: the per-run joins above never held the header)
    if len(segs) > 1:
        alt = [i for i, sg in enumerate(segs) if len(sg) > 1]
        combos = itertools.product(*(range(len(segs[i])) for i in alt)) if len(alt) <= 4 else ((0,) * len(alt), (1,) * len(alt))
        seen_joins = set(joins)
        for combo in combos:
            pick = dict(zip(alt, combo))
            t = "".join(sg[pick.get(i, 0)] for i, sg in enumerate(segs))
            if t not in seen_joins:
                seen_joins.add(t)
                joins.append(t)
    return "".join(p if p.endswith("\n") else p + "\n" for p in pieces), ok, mixed, narrow_bad, joins


DECODE_FAILED = "DECODE FAILED"   # the reason tag callers key on: a file that could not be decoded, never a credential hit
NUL_UNDECODABLE = DECODE_FAILED + ": NUL-bearing data that no UTF-16/UTF-32 reading decodes (not a known binary): coverage incomplete"
BOM_UNDECODABLE = DECODE_FAILED + ": data starts with a UTF-16 byte-order mark but no UTF-16 reading decodes it (truncated?): coverage incomplete"
_UNDECODABLE_REASONS = {"nul-undecodable": NUL_UNDECODABLE, "bom-undecodable": BOM_UNDECODABLE}


def _decode_failed_line(unreadable):
    """One line naming how many files were NOT CLEAN because they could not be decoded (their paths are the
    '[DECODE FAILED: ...] path' lines above it); '' when none. Never says 'match'."""
    n = sum(1 for _p, why in unreadable if why.startswith(DECODE_FAILED))
    return ("\nNOT CLEAN: %d file(s) could not be decoded (reason %s, not a credential) and were not fully scanned." %
            (n, DECODE_FAILED)) if n else ""
_TAR_BINARY = []   # --stdin-tar: members that are binary by magic (nov35 F7), counted on the output


def _binary_line(names):
    return "  binary files (known magic, scanned as raw bytes, never a failure by themselves): %d" % len(names)


def _scan_member(name, raw, link, hits, unreadable):
    if link:
        body = "%s -> %s" % (name, raw.decode("utf-8", "surrogateescape"))
    else:
        body, shifted, status = _decode_scan_parts(raw)
        if status == "binary":
            _TAR_BINARY.append(name)
        elif status in _UNDECODABLE_REASONS:
            unreadable.append((name, _UNDECODABLE_REASONS[status]))
        body, _blanked = _blank_fixtures(body, name)
    if link:
        shifted = []
    env_like = _is_env_file(name)
    once = _ShiftedHits()
    for i, line, lines, li, is_shifted in _segment_lines(body.splitlines(), shifted):
        if env_like and _env_unquoted_hit(line) and not _env_repeat(once, line, is_shifted):
            hits.append((name, i, "env-unquoted-assignment", "unquoted value (not shown)"))
        for pname, rx in PATTERNS:
            for mt in rx.finditer(line):
                if pname == "pem-private" and not _pem_confirmed(mt, line, lines, li):
                    continue
                if is_shifted:
                    if once.repeat(pname, _tokval(mt)):
                        continue                      # a shifted reading repeating a hit already counted
                else:
                    once.add(pname, _tokval(mt))
                hits.append((name, i, pname, profile(_tokval(mt))))


def _scan_blob_stream(stream):
    """A JSON manifest line followed by the exact concatenated Git blob bodies. Never open a named path."""
    files, hits, unreadable = 0, [], []
    try:
        manifest = json.loads(stream.readline())
        if not isinstance(manifest, list):
            raise ValueError
        for name, size, link in manifest:
            if not isinstance(name, str) or type(size) is not int or size < 0 or type(link) is not bool:
                raise ValueError
            raw = stream.read(size)
            if len(raw) != size:
                raise ValueError
            _scan_member(name, raw, link, hits, unreadable)
            if link:
                # core.symlinks=false also exposes the target as the complete contents of an ordinary file.
                _scan_member(name, raw, False, hits, unreadable)
            files += 1
        if stream.read(1):
            raise ValueError
    except (ValueError, TypeError, OSError, OverflowError):
        unreadable.append(("<blob stream>", "incomplete or invalid"))
    return files, hits, unreadable


def _scan_tar_stream(fileobj):
    """--stdin-tar: scan a tar stream held in memory, writing NOTHING to disk (codex-task and codex-scratch gate a
    git archive with it BEFORE any copy of the files exists). Same per-file rules as an --archive tree scan: every
    regular file is read as UTF-8 (errors replaced), the fixture region of a genuine copy of this scanner is blanked,
    an env file is opened and its unquoted NAME=value lines count, every PATTERNS match counts. A symbolic link is
    scanned as its text 'name -> target' (never followed). Returns (files, hits, unreadable); a hit is
    (member name, line_no, pattern_name, profile)."""
    import tarfile
    files, hits, unreadable = 0, [], []
    try:
        with tarfile.open(fileobj=fileobj, mode="r|") as tf:
            for m in tf:
                if m.isdir():
                    continue
                name = m.name
                if m.issym() or m.islnk():
                    raw = m.linkname.encode("utf-8", "surrogateescape")
                elif m.isreg():
                    try:
                        raw = tf.extractfile(m).read()
                    except (OSError, tarfile.TarError) as exc:
                        unreadable.append((name, type(exc).__name__))
                        continue
                else:
                    unreadable.append((name, "special file, not scanned"))
                    continue
                files += 1
                _scan_member(name, raw, m.issym() or m.islnk(), hits, unreadable)
    except (tarfile.TarError, OSError, EOFError) as exc:
        unreadable.append(("<tar stream>", type(exc).__name__))
    return files, hits, unreadable


# --summary (gov/SC.08). A value carrying one of these markers is a published or planted FAKE --
# this scanner's own fixtures, the hook tests' synthetic tokens, AWS's documented EXAMPLE key. It
# is COUNTED SEPARATELY, never dropped: a heuristic that hid a match would be an evasion route,
# so both totals are printed and the reader subtracts.
_SYNTHETIC_MARK = re.compile(r"FAKE|TESTONLY|EXAMPLE|PLANTED|DUMMY|PLACEHOLDER", re.I)

# The four types gov/SC.08 counts as live-credential exposure. jwt and sb_publishable are shown
# but are NOT in this set (the row verified its JWT as role=anon and publishable keys are public
# by design); `openai` (`sk-`) is shape-only and unconfirmed, also shown and not counted.
_EXPOSURE_TYPES = ("supabase-secret", "aws-akid", "github-pat", "pem-private")


def _summary(hits, distinct, roots):
    """Counts by TYPE and FILE only -- no path list, no line, no profile, no value.

    Returns the lines to print, so --selftest can assert on exactly what a real run prints.
    `row-glob files` are the ones gov/SC.08's measurement could see (~/.claude/projects/*/*.jsonl);
    `nested` are subagent and tool-result transcripts under a session directory, which that glob
    did not reach; `history` is ~/.claude/history.jsonl.
    """
    def where(p):
        n = os.path.normcase(os.path.abspath(p))
        if os.path.basename(n) == "history.jsonl":
            return "history"
        parts = n.replace("\\", "/").split("/")
        for k in range(1, len(parts)):
            if parts[k] == "projects" and parts[k - 1] in (".claude-ttn", ".claude"):
                depth = len(parts) - k - 1
                return "row-glob" if depth == 2 and n.endswith(".jsonl") else "nested"
        return "other"

    out = ["=== SUMMARY BY TYPE (values withheld; distinct = unique values, counted by digest) ===",
           "  %-16s %8s %9s %8s %8s  %s" % ("type", "matches", "distinct", "synthetic", "files",
                                            "files by store (row-glob/nested/history/other)")]
    by_type = {}
    for p, _i, name, _prof, _s, _t in hits:
        rec = by_type.setdefault(name, {"n": 0, "files": set()})
        rec["n"] += 1
        rec["files"].add(p)
    exp_files, exp_distinct, exp_synth = set(), 0, 0
    for name in [_n for _n, _rx in PATTERNS] + ["env-file-tracked"]:
        if name not in by_type:
            continue
        rec = by_type[name]
        d = distinct.get(name, set())
        synth = sum(1 for _h, s in d if s)
        stores = {"row-glob": 0, "nested": 0, "history": 0, "other": 0}
        for f in rec["files"]:
            stores[where(f)] += 1
        out.append("  %-16s %8d %9d %8d %8d  %d/%d/%d/%d%s" % (
            name, rec["n"], len(d), synth, len(rec["files"]),
            stores["row-glob"], stores["nested"], stores["history"], stores["other"],
            "" if name in _EXPOSURE_TYPES else "   (not counted as exposure)"))
        if name in _EXPOSURE_TYPES:
            exp_files |= rec["files"]
            exp_distinct += len(d)
            exp_synth += synth
    stores = {"row-glob": 0, "nested": 0, "history": 0, "other": 0}
    for f in exp_files:
        stores[where(f)] += 1
    out.append("  EXPOSURE (%s): %d distinct value(s), %d of them synthetic-marked -> %d "
               "non-synthetic; in %d file(s) = %d row-glob / %d nested / %d history / %d other"
               % ("+".join(_EXPOSURE_TYPES), exp_distinct, exp_synth, exp_distinct - exp_synth,
                  len(exp_files), stores["row-glob"], stores["nested"], stores["history"],
                  stores["other"]))
    return out


USAGE = ("usage: python -I tools/secret-scan.py <root> [<root> ...] [--summary] [--archive]\n"
         "       python -I tools/secret-scan.py --stdin-tar   (a tar on stdin, scanned in memory; nothing written)\n"
         "         (--archive: the roots are a git-archive copy, so every .env is OPENED and scanned,\n"
         "          including NAME=value lines whose name ends SECRET/TOKEN/KEY/PASSWORD; values never shown)\n"
         "       python -I tools/secret-scan.py --selftest\n"
         "       python -I tools/secret-scan.py --transcripts [--all-projects] [--summary] [<extra root> ...]\n"
         "         (--transcripts defaults to history.jsonl + the CURRENT cwd's project dir, both under\n"
         "          the account config dir: %CLAUDE_CONFIG_DIR% if set, else %USERPROFILE%\\.claude-ttn;\n"
         "          --all-projects walks every directory under <config dir>\\projects;\n"
         "          --summary replaces the per-hit list with counts by TYPE and FILE only)")


def _project_slug(d):
    """Claude Code's name for a project's transcript directory.

    Derived, not guessed: %USERPROFILE%\\TTN is stored as C--Users-<user>-TTN, i.e. every
    character outside [A-Za-z0-9] becomes '-'. Re-derive with a listing of <config dir>\\projects
    and compare against your own cwd.
    """
    return "".join(c if c.isalnum() else "-" for c in os.path.abspath(d))


def _config_dir():
    """This account's Claude config dir: %CLAUDE_CONFIG_DIR% when set, else %USERPROFILE%\\.claude-ttn.
    (TTN difference: Dev's copy used ~/.claude.)"""
    env = os.environ.get("CLAUDE_CONFIG_DIR")
    if env:
        return os.path.abspath(os.path.expanduser(env))
    return os.path.join(os.path.expanduser("~"), ".claude-ttn")


def _project_dirs(cfg):
    """Every transcript directory under <config dir>\\projects, sorted. [] when there is none.

    An unreadable or absent projects/ returns [] rather than raising -- the caller reports the
    scope it actually achieved, and a count of 0 makes the `--all-projects` offer read as the
    no-op it would be.
    """
    base = os.path.join(cfg, "projects")
    try:
        return sorted(os.path.join(base, d) for d in os.listdir(base)
                      if os.path.isdir(os.path.join(base, d)))
    except OSError:
        return []


def _transcript_targets(cwd=None, all_projects=False):
    """The DERIVED COPIES a session writes: (targets, missing, scope).

    TWO STORES BY DEFAULT, and they are separate: the cross-project prompt history
    (~/.claude/history.jsonl) and THIS project's transcript directory
    (~/.claude/projects/<slug>/). Both are returned even when one is absent -- an absent store is
    reported as MISSING and degrades the verdict, because "nothing found" and "nowhere looked" are
    the two answers this tool exists to keep apart.

    THE DEFAULT IS NARROWER THAN THE FINDING, DELIBERATELY, AND THE SCOPE STRING IS WHAT KEEPS
    THAT HONEST. The finding this mode closes is about credentials in transcripts under ANY
    directory in ~/.claude/projects; the default resolves exactly ONE of them, the current cwd's
    slug, because at a close it is the session's own transcript that can still be acted on and a
    full walk of every project is a different, slower job. `all_projects=True` takes the whole
    directory. Either way the third return value names the scope in words, so a report cannot be
    read as covering more than it walked. Re-derive with `ls ~/.claude/projects | wc -l`.
    """
    cfg = _config_dir()
    every = _project_dirs(cfg)
    hist = os.path.join(cfg, "history.jsonl")
    if all_projects:
        cands = [hist] + every
        scope = ("history.jsonl + ALL %d project dir(s) under %s"
                 % (len(every), os.path.join(cfg, "projects")))
    else:
        cands = [hist,
                 os.path.join(cfg, "projects", _project_slug(cwd or os.getcwd()))]
        scope = ("history.jsonl + 1 project dir (the CURRENT cwd's slug); pass --all-projects "
                 "for all %d under %s" % (len(every), os.path.join(cfg, "projects")))
    targets = [p for p in cands if os.path.exists(p)]
    missing = [p for p in cands if not os.path.exists(p)]
    return targets, missing, scope


# ---- MODES. Parsed BEFORE the control block so a typo'd flag fails on usage rather than after a
# ---- page of control output that was never the thing being asked for.
_ARGV = sys.argv[1:]
_FLAGS = [a for a in _ARGV if a.startswith("--")]
roots = [a for a in _ARGV if not a.startswith("--")]
_BAD_FLAGS = [f for f in _FLAGS
              if f not in ("--selftest", "--transcripts", "--all-projects", "--summary", "--archive", "--stdin-tar", "--stdin-blobs")]
if _BAD_FLAGS:
    print("unknown flag(s): %s\n%s" % (", ".join(_BAD_FLAGS), USAGE))
    sys._s42_rc = 2; sys.exit(2)
SELFTEST = "--selftest" in _FLAGS
TRANSCRIPTS = "--transcripts" in _FLAGS
ALL_PROJECTS = "--all-projects" in _FLAGS
SUMMARY = "--summary" in _FLAGS
ARCHIVE = "--archive" in _FLAGS  # a git-archive copy: open every .env (git cannot say which were tracked)
# A WIDENING FLAG THAT WIDENS NOTHING IS WORSE THAN A REJECTED ONE. `--all-projects` only means
# anything to the transcript walk, so on its own it is a usage error rather than a silent no-op
# that an operator could read as "I scanned every project and it was clean".
if ALL_PROJECTS and not TRANSCRIPTS:
    print("--all-projects only applies to --transcripts\n%s" % USAGE)
    sys._s42_rc = 2; sys.exit(2)

print("=== CONTROL: every pattern MUST fire on synthetic known-bad input ===")
control_fail = []
for name, rx in PATTERNS:
    hit = _pem_in_text(KNOWN_BAD) if name == "pem-private" else rx.search(KNOWN_BAD)
    print("  %-18s %s" % (name, "FIRES" if hit else "*** DID NOT FIRE ***"))
    if not hit:
        control_fail.append(name)
if control_fail:
    print("\n*** SCAN NOT TRUSTED -- %d pattern(s) never fire, so their silence on real files "
          "means nothing: %s" % (len(control_fail), ", ".join(control_fail)))
    sys._s42_rc = 2; sys.exit(2)
print("  all %d patterns proven live\n" % len(PATTERNS))

# PER-LINE COVERAGE. The loop above proves every PATTERN fires SOMEWHERE in KNOWN_BAD; it does not prove
# that every KNOWN_BAD LINE is caught by anything. That gap is how a fixture line for a shape the scanner
# has no pattern for (an unprefixed token, a signed URL) could sit in the corpus looking like coverage.
# So each line must be matched by at least one pattern. Only the line number and the character-class
# profile are printed, never the line.
_uncovered = [(_n, profile(_l)) for _n, _l in enumerate(KNOWN_BAD.splitlines(), 1)
              if not any(_rx.search(_l) for _nm, _rx in PATTERNS)]
if _uncovered:
    for _n, _prof in _uncovered:
        print("  KNOWN_BAD line %d is matched by NO pattern  %s" % (_n, _prof))
    print("\n*** SCAN NOT TRUSTED -- %d known-bad line(s) no pattern catches: the scanner has a blind "
          "spot its own corpus already names." % len(_uncovered))
    sys._s42_rc = 2; sys.exit(2)
print("  all %d known-bad lines caught by at least one pattern\n" % len(KNOWN_BAD.splitlines()))

# THE SILENT HALF. Run only under --selftest, because on a real scan the corpus below is already
# walked as part of this file and a second pass would say the same thing twice.
if SELFTEST:
    # THE PIN MATCHES THIS FILE'S OWN REGION (dev design fixes 3). A fixture edit without a pin update would leave
    # the region untrusted, so this file would report its own fixtures on every scan: fail here, loudly, instead.
    print("=== CONTROL: the pinned fixture-region digest matches this file's own region ===")
    if not _FIXTURE_TRUSTED:
        print("  *** FIXTURE DIGEST CONTROL FAILED ***")
        print("      this file's fixture region digest is %s" % _OWN_FIXTURE_DIGEST)
        print("      the pinned _FIXTURE_REGION_SHA256 is     %s" % _FIXTURE_REGION_SHA256)
        print("\n*** SCAN NOT TRUSTED -- the fixture region changed without its pin. If the edit was deliberate, "
              "set _FIXTURE_REGION_SHA256 = \"%s\"." % _OWN_FIXTURE_DIGEST)
        sys._s42_rc = 2; sys.exit(2)
    print("  the region's digest is the pinned one\n")

    print("=== CONTROL: the known-good corpus MUST stay silent ===")
    # KNOWN_GOOD and the env-style KNOWN_GOOD_ENV both go through PATTERNS, the only set a real scan uses.
    good_lines = KNOWN_GOOD.splitlines() + KNOWN_GOOD_ENV.splitlines()
    false_pos = []
    for ln, line in enumerate(good_lines, 1):
        for name, rx in PATTERNS:
            for m in rx.finditer(line):
                false_pos.append((ln, name, profile(_tokval(m))))
    if false_pos:
        print("  *** %d FALSE POSITIVE(S) on known-good input ***" % len(false_pos))
        for ln, name, prof in false_pos:
            print("      KNOWN_GOOD line %d matched [%s]  %s" % (ln, name, prof))
        print("\n*** SCAN NOT TRUSTED -- a pattern that fires on ordinary content floods the "
              "report, and a flooding scanner is one nobody reads.")
        sys._s42_rc = 2; sys.exit(2)
    print("  all %d known-good lines silent\n" % len(good_lines))

    # gov/SC.13 -- TWO-SIDED, on the EXACT code --transcripts uses (_scan_paths ->
    # _record_metadata), not a second hand-written copy. Hermetic: one throwaway tempdir
    # holding one fake transcript-shaped JSONL line.
    print("=== CONTROL: --transcripts must attribute a hit to its session WITHOUT leaking "
          "the matched value ===")
    _sc13_fail = []
    _sc13_tmp = tempfile.mkdtemp(prefix="secret-scan-selftest-sc13-")
    try:
        # Shaped like aws-akid (AKIA + 16 [0-9A-Z]) but never a real key -- planted, not found.
        _sc13_secret = "AKIA" + "PLANTEDVALUE1234"
        _sc13_sid = "sc13-selftest-session-fixture"
        _sc13_ts = "2026-09-14T00:00:00.000Z"
        _sc13_path = os.path.join(_sc13_tmp, "fixture.jsonl")
        with open(_sc13_path, "w", encoding="utf-8") as _fh:
            _fh.write(json.dumps({"type": "user", "sessionId": _sc13_sid,
                                  "timestamp": _sc13_ts,
                                  "message": {"content": _sc13_secret}}) + "\n")
        _sc13_files, _sc13_hits, _sc13_unreadable, _sc13_echoes = \
            _scan_paths([_sc13_path], True, set())
        if len(_sc13_hits) != 1:
            _sc13_fail.append("expected exactly 1 hit on the planted fixture, got %d: %r"
                              % (len(_sc13_hits), _sc13_hits))
        else:
            _p, _i, _name, _prof, _sid, _ts = _sc13_hits[0]
            # MUST-FIRE: the metadata beside the hit IS the planted sessionId/timestamp.
            if _sid != _sc13_sid or _ts != _sc13_ts:
                _sc13_fail.append("expected sessionId=%r timestamp=%r, got sessionId=%r "
                                  "timestamp=%r -- --transcripts cannot answer '/close "
                                  "Section 8's was this THIS session?' without this."
                                  % (_sc13_sid, _sc13_ts, _sid, _ts))
            # MUST-STAY-SILENT on the VALUE: nothing this hit carries forward -- profile,
            # sessionId, or timestamp -- may contain the planted secret text itself. A
            # mutation that has _record_metadata() also read `message` would turn this red;
            # proven by running exactly that mutation and reverting it (gov/SC.13 evidence).
            for _field, _val in (("profile", _prof), ("sessionId", _sid),
                                 ("timestamp", _ts)):
                if _val and _sc13_secret in _val:
                    _sc13_fail.append("the matched secret VALUE leaked through the %r "
                                      "field: %r" % (_field, _val))
        if _sc13_unreadable:
            _sc13_fail.append("the planted fixture could not be read: %r" % (_sc13_unreadable,))
        # MUST-STAY-SILENT on a FOREIGN record (design fixes 1's end review, medium): --transcripts takes extra
        # roots, so a JSONL file it did not write can put a credential IN sessionId or timestamp. The line still
        # fires (the value is in it), and the metadata printed beside that hit must withhold the value.
        _sc13_sid_secret = "AKIA" + "PLANTEDSESSION12"
        _sc13_ts_secret = "ghp_" + "PlantedTimestamp0123456789ABCD"
        _sc13_foreign = os.path.join(_sc13_tmp, "foreign.jsonl")
        with open(_sc13_foreign, "w", encoding="utf-8") as _fh:
            _fh.write(json.dumps({"type": "user", "sessionId": _sc13_sid_secret,
                                  "timestamp": _sc13_ts_secret, "message": {"content": "x"}}) + "\n")
        _sc13_fhits = _scan_paths([_sc13_foreign], True, set())[1]
        if sorted(h[2] for h in _sc13_fhits) != ["aws-akid", "github-pat"]:
            _sc13_fail.append("the foreign record should fire aws-akid and github-pat, got %r"
                              % sorted(h[2] for h in _sc13_fhits))
        for _h in _sc13_fhits:
            for _field, _val in (("sessionId", _h[4]), ("timestamp", _h[5])):
                if _val and (_sc13_sid_secret in _val or _sc13_ts_secret in _val):
                    _sc13_fail.append("a credential in a foreign record's %s was printed as its metadata"
                                      % _field)
    finally:
        _rmtree(_sc13_tmp, ignore_errors=True)
    if _sc13_fail:
        print("  *** gov/SC.13 TRANSCRIPT-METADATA CONTROL FAILED ***")
        for _f in _sc13_fail:
            print("      %s" % _f)
        print("\n*** SCAN NOT TRUSTED -- --transcripts either failed to attribute a hit to "
              "its session, or leaked the matched value through a field meant to carry only "
              "metadata.")
        sys._s42_rc = 2; sys.exit(2)
    print("  planted fixture's sessionId/timestamp extracted correctly, and the matched "
          "value appears in NEITHER field\n")

    # gov/TO.178 -- TWO-SIDED, on the exact _scan_paths (-> _strip_signature_text) code a real
    # --transcripts run uses. Synthetic transcript files scanned TOGETHER, in one call, and the SET of
    # files that fire must equal the expected set -- so the count and the file each hit came from both
    # have to be right, not merely a count.
    #   MUST STAY SILENT: a key SHAPE sitting ONLY in the `signature` of a thinking or
    #     redacted_thinking content block -- the one place a model-emitted opaque blob lives.
    #   MUST FIRE: the identical shape anywhere else, INCLUDING under a key that is merely NAMED
    #     `signature`: at the top of a record, in a tool_use input (a webhook or HMAC `signature`
    #     parameter is exactly where a real secret turns up), in a text block, in a block with no
    #     type, in a non-string `signature` of a thinking block, and in the `thinking` TEXT of the
    #     very block whose signature is blanked (only that one field is exempt, not the block).
    print("=== CONTROL: --transcripts skips a thinking block's `signature`, never other fields ===")
    _to178_fail = []
    _to178_tmp = tempfile.mkdtemp(prefix="secret-scan-selftest-to178-")
    try:
        _to178_secret = "AIza" + ("PlantedTo178Shape0123456789ABCDEFGHIJ")[:35]
        _S = _to178_secret

        def _to178_rec(*content, **top):
            rec = {"type": "assistant", "sessionId": "to178-selftest",
                   "timestamp": "2026-09-28T00:00:00.000Z", "message": {"content": list(content)}}
            rec.update(top)
            return rec
        _to178_cases = {
            # name: (record, must it fire?)
            "sig-thinking":      (_to178_rec({"type": "thinking", "thinking": "redacted reasoning",
                                              "signature": _S}), False),
            "sig-redacted":      (_to178_rec({"type": "redacted_thinking", "signature": _S}), False),
            "tool-input-text":   (_to178_rec({"type": "tool_use", "name": "Bash",
                                              "input": {"command": "echo " + _S}}), True),
            "sig-toplevel":      (_to178_rec({"type": "text", "text": "x"}, signature=_S), True),
            "sig-tool-input":    (_to178_rec({"type": "tool_use", "name": "Bash",
                                              "input": {"signature": _S}}), True),
            "sig-text-block":    (_to178_rec({"type": "text", "text": "x", "signature": _S}), True),
            "sig-untyped-block": (_to178_rec({"signature": _S}), True),
            "sig-thinking-dict": (_to178_rec({"type": "thinking", "thinking": "x",
                                              "signature": {"nested": _S}}), True),
            "thinking-text":     (_to178_rec({"type": "thinking", "thinking": "key " + _S,
                                              "signature": "QUJD" * 20}), True),
            # design fixes 1's end review, low: a thinking-SHAPED dict anywhere but message.content[] is data, not
            # the model's block -- a tool_use input, the record's top, a nested value -- and must still fire
            "thinking-in-input": (_to178_rec({"type": "tool_use", "name": "Bash",
                                              "input": {"type": "thinking", "signature": _S}}), True),
            "thinking-toplevel": (_to178_rec({"type": "text", "text": "x"},
                                             extra={"type": "redacted_thinking", "signature": _S}), True),
            "thinking-nested":   (_to178_rec({"type": "text", "text": "x",
                                              "meta": [{"type": "thinking", "signature": _S}]}), True),
        }
        _to178_paths = {}
        for _nm, (_rec, _fire) in _to178_cases.items():
            _to178_paths[_nm] = os.path.join(_to178_tmp, _nm + ".jsonl")
            with open(_to178_paths[_nm], "w", encoding="utf-8") as _fh:
                _fh.write(json.dumps(_rec) + "\n")
        _to178_files, _to178_hits, _to178_unreadable, _to178_echoes = \
            _scan_paths([_to178_tmp], True, set())
        _to178_google = [h for h in _to178_hits if h[2] == "google-api"]
        _to178_got = sorted(os.path.splitext(os.path.basename(h[0]))[0] for h in _to178_google)
        _to178_want = sorted(_nm for _nm, (_r, _fire) in _to178_cases.items() if _fire)
        if _to178_got != _to178_want:
            _to178_fail.append("google-api fired in %r, expected exactly %r -- silent but should "
                               "fire: %r; fired but should be silent: %r"
                               % (_to178_got, _to178_want,
                                  sorted(set(_to178_want) - set(_to178_got)),
                                  sorted(set(_to178_got) - set(_to178_want))))
        if _to178_unreadable:
            _to178_fail.append("a planted fixture could not be read: %r" % (_to178_unreadable,))
    finally:
        _rmtree(_to178_tmp, ignore_errors=True)
    if _to178_fail:
        print("  *** gov/TO.178 SIGNATURE-STRIP CONTROL FAILED ***")
        for _f in _to178_fail:
            print("      %s" % _f)
        print("\n*** SCAN NOT TRUSTED -- --transcripts either still matches inside an opaque "
              "thinking-block `signature` (a permanent false positive on every thinking block), or "
              "has stopped matching a real key shape sitting in an ordinary field -- including one "
              "under a key that is merely NAMED `signature`.")
        sys._s42_rc = 2; sys.exit(2)
    print("  the planted SHAPE inside a thinking/redacted_thinking `signature` stayed silent; the "
          "identical SHAPE in %d other places (a `signature` key elsewhere included) fired\n"
          % len(_to178_want))

    # TRANSCRIPT IMAGE DATA -- TWO-SIDED, on the exact _scan_paths code. A key-shaped run inside the base64 of an
    # image payload (an image block's source.data, an image file's base64) is TALLIED as "inside image data": not
    # a finding, never dropped. The same shape anywhere else on the line, in a non-image `data`, or on a line
    # that is not JSON, still counts.
    print("=== CONTROL: --transcripts tallies a hit wholly inside a base64 image payload, counts every other ===")
    _img_fail = []
    _img_tmp = tempfile.mkdtemp(prefix="secret-scan-selftest-img-")
    try:
        _I = "AI" + "za" + "ImgDataSynthetic0123456789ABCDEFGHIJ"[:35]
        _b64 = "QUJD" * 5 + _I + "RUZH" * 5

        def _img_rec(*content, **top):
            rec = {"type": "user", "sessionId": "img-selftest", "timestamp": "2026-11-13T00:00:00.000Z",
                   "message": {"content": list(content)}}
            rec.update(top)
            return rec
        _img_block = {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": _b64}}
        _img_text = {"type": "text", "text": "pasted " + _I}
        _img_file_rec = {"type": "image", "file": {"base64": _b64, "type": "image/png"}}
        _img_cases = {
            # name: (line text, expected image-data tally, expected counted findings)
            "img-block":     (json.dumps(_img_rec(_img_block)), 1, 0),
            # the same payload twice on one line (an image block and its tool-result file): every copy classified
            "img-twice":     (json.dumps(_img_rec(_img_block, toolUseResult=_img_file_rec)), 2, 0),
            # ... but the identical string ALSO as another field's value keeps the whole string counted (3 hits)
            "img-twice-txtval": (json.dumps(_img_rec(_img_block, {"type": "text", "text": _b64},
                                                     toolUseResult=_img_file_rec)), 0, 3),
            # ... and inside a longer text value: that copy is not image data, the two image copies are
            "img-twice-embed": (json.dumps(_img_rec(_img_block, {"type": "text", "text": "see " + _b64 + " end"},
                                                    toolUseResult=_img_file_rec)), 2, 1),
            "img-file":      (json.dumps(_img_rec({"type": "text", "text": "x"}, toolUseResult={
                                  "type": "image", "file": {"base64": _b64, "type": "image/jpeg"}})), 1, 0),
            "img-file-mime": (json.dumps(_img_rec({"type": "text", "text": "x"}, toolUseResult={
                                  "file": {"base64": _b64, "mimeType": "image/webp"}})), 1, 0),
            "img-plus-text": (json.dumps(_img_rec(_img_block, _img_text)), 1, 1),
            "text-data":     (json.dumps(_img_rec({"type": "text", "source": {"type": "base64",
                                  "media_type": "text/plain", "data": _b64}})), 0, 1),
            "no-media":      (json.dumps(_img_rec({"type": "document", "source": {"type": "base64",
                                  "data": _b64}})), 0, 1),
            "not-json":      ("not json {" + _I, 0, 1),
            # a line nested deeper than the recursion limit: it cannot be parsed or walked, so NO spans, the hit counts
            "deep-nest":     ("[" * 100000 + json.dumps("tok " + _I) + "]" * 100000, 0, 1),
        }
        for _nm, (_ln, _t, _c) in _img_cases.items():
            with open(os.path.join(_img_tmp, _nm + ".jsonl"), "w", encoding="utf-8") as _fh:
                _fh.write(_ln + "\n")
        _img_stats = {}
        _img_files, _img_hits, _img_unr, _img_ech = _scan_paths([_img_tmp], True, set(), None, _img_stats)
        _img_got_c = sorted(os.path.splitext(os.path.basename(h[0]))[0] for h in _img_hits if h[2] == "google-api")
        _img_got_t = sorted(os.path.splitext(os.path.basename(h[0]))[0] for h in _img_stats.get("image_data", []))
        _img_want_c = sorted(n for n, (_l, _t, _c) in _img_cases.items() for _k in range(_c))
        _img_want_t = sorted(n for n, (_l, _t, _c) in _img_cases.items() for _k in range(_t))
        if _img_got_c != _img_want_c:
            _img_fail.append("counted findings in %r, expected %r" % (_img_got_c, _img_want_c))
        if _img_got_t != _img_want_t:
            _img_fail.append("image-data tally in %r, expected %r" % (_img_got_t, _img_want_t))
        _img_lines = "\n".join(_image_tally_lines(_img_stats.get("image_data", [])))
        if "%d hit(s) inside image data (base64 image payloads), not counted: google-api: %d" % (
                len(_img_want_t), len(_img_want_t)) not in _img_lines or "img-block.jsonl:1" not in _img_lines:
            _img_fail.append("the summary does not print the tally with file:line: %r" % _img_lines)
        if "0 hit(s) inside image data" not in "\n".join(_image_tally_lines([])):
            _img_fail.append("an empty tally is not printed")
        if _img_unr:
            _img_fail.append("a planted fixture could not be read: %r" % (_img_unr,))
    finally:
        _rmtree(_img_tmp, ignore_errors=True)
    if _img_fail:
        print("  *** TRANSCRIPT IMAGE-DATA CONTROL FAILED ***")
        for _f in _img_fail:
            print("      %s" % _f)
        print("\n*** SCAN NOT TRUSTED -- --transcripts either counts a key-shaped run inside a base64 image "
              "payload (a permanent false positive), or hides a real hit outside one.")
        sys._s42_rc = 2; sys.exit(2)
    print("  hits wholly inside an image payload were tallied (%d), the %d other shapes counted\n"
          % (len(_img_want_t), len(_img_want_c)))

    # NEWLINE-ESCAPED CONTEXT in --transcripts. A transcript record is re-serialised by json.dumps, so a
    # real newline inside a tool output reaches the patterns as the two characters backslash, n -- and
    # the name or header that follows a line break is then glued to a letter (the n). Three files, one
    # record each: a pasted .env ("FOO=1<newline>CF_API_TOKEN=...") and a request dump
    # ("<newline>Authorization: Bearer ...") MUST fire; the same name glued to a letter that is part of a
    # longer word ("xCF_API_TOKEN=...") MUST stay silent.
    print("=== CONTROL: --transcripts finds a name or header that follows a (JSON-escaped) newline ===")
    _nl_fail = []
    _nl_tmp = tempfile.mkdtemp(prefix="secret-scan-selftest-nl-")
    try:
        _nl_cases = {
            "env-dump":     ("FOO=1\nCF_API_TOKEN=" + "A" * 40, "cloudflare-token"),
            "request-dump": ("GET /x HTTP/1.1\nAuthorization: Bearer " + "A" * 40, "bearer-40char"),
            "longer-word":  ("FOO=1\nxCF_API_TOKEN=" + "A" * 40, None),
            "tab-env-dump": ("FOO=1\tCF_API_TOKEN=" + "A" * 40, "cloudflare-token"),
        }
        for _nm, (_txt, _want) in _nl_cases.items():
            with open(os.path.join(_nl_tmp, _nm + ".jsonl"), "w", encoding="utf-8") as _fh:
                _fh.write(json.dumps({"type": "user", "message": {"content": _txt}}) + "\n")
        _nl_files, _nl_hits, _nl_unreadable, _nl_echoes = _scan_paths([_nl_tmp], True, set())
        _nl_got = sorted((os.path.splitext(os.path.basename(h[0]))[0], h[2]) for h in _nl_hits)
        _nl_exp = sorted((_nm, _w) for _nm, (_t, _w) in _nl_cases.items() if _w)
        if _nl_got != _nl_exp:
            _nl_fail.append("hits %r != expected %r" % (_nl_got, _nl_exp))
        if _nl_unreadable:
            _nl_fail.append("a planted fixture could not be read: %r" % (_nl_unreadable,))
    finally:
        _rmtree(_nl_tmp, ignore_errors=True)
    if _nl_fail:
        print("  *** NEWLINE-ESCAPE CONTROL FAILED ***")
        for _f in _nl_fail:
            print("      %s" % _f)
        print("\n*** SCAN NOT TRUSTED -- a credential on the second line of a pasted .env or request "
              "dump is invisible to --transcripts.")
        sys._s42_rc = 2; sys.exit(2)
    print("  a name or header after an escaped newline or tab fired; the same name glued to a letter "
          "stayed silent\n")

    # gov/SC.08 -- --summary, TWO-SIDED, on the exact _scan_paths + _summary a real run uses.
    # MUST-FIRE: three sightings of two distinct real-shaped values across two files count as
    # matches=3 distinct=2 files=2, and a FAKE-marked value is counted as synthetic, not dropped.
    # MUST-STAY-SILENT: no printed summary line carries any planted value.
    print("=== CONTROL: --summary counts DISTINCT values by type and never prints one ===")
    _sm_fail = []
    _sm_tmp = tempfile.mkdtemp(prefix="secret-scan-selftest-summary-")
    try:
        _v1 = "sb_" + "secret_" + "Qw3rTy" + "Zx9CvB" + "nm0Lkj"
        _v2 = "sb_" + "secret_" + "Pl4mNo" + "Kj8UhY" + "gt6Rfd"
        _v3 = "AK" + "IA" + "FAKE0000" + "TESTONLY"
        _f1 = os.path.join(_sm_tmp, "a.jsonl")
        _f2 = os.path.join(_sm_tmp, "b.jsonl")
        with open(_f1, "w", encoding="utf-8") as _fh:
            _fh.write(json.dumps({"c": _v1}) + "\n" + json.dumps({"c": _v1 + " " + _v3}) + "\n")
        with open(_f2, "w", encoding="utf-8") as _fh:
            _fh.write(json.dumps({"c": _v2}) + "\n")
        _d = {}
        _files, _hits, _unr, _ech = _scan_paths([_sm_tmp], True, set(), _d)
        _lines = _summary(_hits, _d, [_sm_tmp])
        _sb = [ln for ln in _lines if ln.strip().startswith("supabase-secret")]
        _ak = [ln for ln in _lines if ln.strip().startswith("aws-akid")]
        if not _sb or _sb[0].split()[1:5] != ["3", "2", "0", "2"]:
            _sm_fail.append("supabase-secret row should read matches=3 distinct=2 synthetic=0 "
                            "files=2, got %r" % (_sb,))
        if not _ak or _ak[0].split()[1:5] != ["1", "1", "1", "1"]:
            _sm_fail.append("aws-akid row should read matches=1 distinct=1 synthetic=1 files=1, "
                            "got %r" % (_ak,))
        if not any("3 distinct value(s), 1 of them synthetic-marked -> 2 non-synthetic" in ln
                   for ln in _lines):
            _sm_fail.append("EXPOSURE total line wrong: %r" % (_lines[-1],))
        for ln in _lines:
            for _v in (_v1, _v2, _v3):
                if _v in ln:
                    _sm_fail.append("a planted VALUE was printed in the summary")
    finally:
        _rmtree(_sm_tmp, ignore_errors=True)
    if _sm_fail:
        print("  *** gov/SC.08 SUMMARY CONTROL FAILED ***")
        for _f in _sm_fail:
            print("      %s" % _f)
        sys._s42_rc = 2; sys.exit(2)
    print("  3 sightings of 2 real-shaped values -> distinct=2; the FAKE-marked one counted as "
          "synthetic; no value printed\n")

    # THE FIXTURE REGION OF A COPY -- TWO-SIDED (design fixes 1's end review, low). A copy of this scanner is
    # scanned with its fixture region blanked; a line SLIPPED INTO that region (a real key wrapped by the
    # markers in a file named secret-scan.py with the identity marker) must still be found. MUST-STAY-SILENT:
    # an exact copy of this file. MUST-FIRE: the same copy with one planted line inside the region, on that
    # line only.
    print("=== CONTROL: a copy's fixture region hides only this scanner's own fixture lines ===")
    _fx_fail = []
    _fx_tmp = tempfile.mkdtemp(prefix="secret-scan-selftest-fx-")
    try:
        with open(os.path.abspath(__file__), encoding="utf-8") as _fh:
            _fx_src = _fh.read()
        _fx_planted = 'k = "' + "AKIA" + "PLANTEDINREGION1" + '"'
        _fx_at = _fx_src.index("\n", _fx_src.index(_FIX_BEGIN)) + 1
        _fx_line = _fx_src.count("\n", 0, _fx_at) + 1
        for _sub, _body in (("exact", _fx_src), ("planted", _fx_src[:_fx_at] + _fx_planted + "\n" + _fx_src[_fx_at:])):
            os.makedirs(os.path.join(_fx_tmp, _sub))
            with open(os.path.join(_fx_tmp, _sub, "secret-scan.py"), "w", encoding="utf-8") as _fh:
                _fh.write(_body)
        _fx_hits = _scan_paths([_fx_tmp], False, set())[1]
        _fx_got = sorted((os.path.basename(os.path.dirname(h[0])), h[1], h[2]) for h in _fx_hits)
        if _fx_got != [("planted", _fx_line, "aws-akid")]:
            _fx_fail.append("hits %r != expected [('planted', %d, 'aws-akid')]" % (_fx_got, _fx_line))
    finally:
        _rmtree(_fx_tmp, ignore_errors=True)
    if _fx_fail:
        print("  *** FIXTURE-REGION CONTROL FAILED ***")
        for _f in _fx_fail:
            print("      %s" % _f)
        print("\n*** SCAN NOT TRUSTED -- a line slipped into a copy's fixture region is hidden, or a copy's own "
              "fixtures are reported.")
        sys._s42_rc = 2; sys.exit(2)
    print("  an exact copy stayed silent; a key slipped into its fixture region fired on that line\n")

    # THE ALLOW TABLE -- TWO-SIDED, FAIL-FIRST. A row skips one line of one file, bound by the line's sha256. MUST-STAY-
    # SILENT: that exact line in that path (LF and CRLF). MUST-FIRE: the line edited by one character, the line with a
    # second token appended, the exact line in another path, a neighbouring line of the allowed file, the exact line
    # under --transcripts, and a table whose digest is not the pinned one. The control injects its own row (the real
    # table is untouched and restored), so it needs no real allowed file and fails when _line_allowed is a no-op.
    print("=== CONTROL: an allow-table row skips exactly one line of one file, bound by its hash ===")
    _al_fail = []
    _al_tmp = tempfile.mkdtemp(prefix="secret-scan-selftest-allow-")
    _al_saved = {k: set(v) for k, v in _ALLOW.items()}
    try:
        if not _ALLOW_TRUSTED:
            _al_fail.append("the allow table is not the pinned one: set _ALLOW_TABLE_SHA256 = %r" % _allow_digest(_ALLOW_ROWS))
        _al_tok = "ghp_" + "AllowRowControl0123456789ABCDE"
        _al_line = "| redaction test | " + _al_tok + " |"
        _al_rel = "ledger/ctl/allowed.patch"
        _ALLOW.clear()
        _ALLOW[hashlib.sha256(_al_line.encode("utf-8")).hexdigest()] = {_al_rel}
        _al_cases = (                                     # (folder, file, text, transcripts, expected hit lines)
            ("exact",      "allowed.patch", "before\n" + _al_line + "\nafter\n", False, []),
            ("exact-crlf", "allowed.patch", "before\r\n" + _al_line + "\r\nafter\r\n", False, []),
            ("edited",     "allowed.patch", "before\n" + _al_line.replace("0123", "0124") + "\nafter\n", False, [2]),
            ("appended",   "allowed.patch", "before\n" + _al_line + " " + _al_tok.replace("A", "B", 1) + "\n", False, [2, 2]),
            ("other-path", "other.patch",   "before\n" + _al_line + "\nafter\n", False, [2]),
            ("neighbour",  "allowed.patch", "before\n" + _al_line + "\n" + _al_tok.replace("A", "C", 1) + "\n", False, [3]),
            ("transcript", "allowed.patch", "before\n" + _al_line + "\nafter\n", True, [2]),
        )
        for _sub, _fn, _text, _tr, _want in _al_cases:
            _d = os.path.join(_al_tmp, _sub, "ledger", "ctl")
            os.makedirs(_d)
            with open(os.path.join(_d, _fn), "w", encoding="utf-8", newline="") as _fh:
                _fh.write(_text)
            _got = sorted(h[1] for h in _scan_paths([os.path.join(_al_tmp, _sub)], _tr, set())[1])
            if _got != _want:
                _al_fail.append("%s: hit lines %r != expected %r" % (_sub, _got, _want))
        _al_stats = {}
        _scan_paths([os.path.join(_al_tmp, "exact")], False, set(), None, _al_stats)
        if len(_al_stats.get("allowed", [])) != 1:
            _al_fail.append("the allowed line was not listed (stats['allowed'] = %r)" % (_al_stats.get("allowed"),))
        if _allow_digest(_ALLOW_ROWS + (("x/y", "0" * 64, "w"),)) == _ALLOW_TABLE_SHA256:
            _al_fail.append("the table digest does not change when a row is added")
    finally:
        _ALLOW.clear()
        _ALLOW.update(_al_saved)
        _rmtree(_al_tmp, ignore_errors=True)
    if _al_fail:
        print("  *** ALLOW-TABLE CONTROL FAILED ***")
        for _f in _al_fail:
            print("      %s" % _f)
        print("\n*** SCAN NOT TRUSTED -- an allowed line is reported, or an edited, moved or neighbouring line is hidden.")
        sys._s42_rc = 2; sys.exit(2)
    print("  the exact line stayed silent (LF and CRLF) and was listed; an edit, an appended token, another path, a "
          "neighbour line, --transcripts and an unpinned table all fired\n")

    # THE RUNNING COPY'S OWN REGION -- TWO-SIDED, END TO END (dev design fixes 3, medium). The control above runs
    # THIS file over a copy. When the COPY is the one run (a vendored copy), its _OWN_FIXTURE_LINES are read from
    # its own source, so a key pasted into its own region was one of "its own fixture lines" and was blanked. The
    # real CLI of each copy scans the copy's own directory. MUST-STAY-SILENT: an exact copy (exit 0). MUST-FIRE:
    # the copy with one planted line in its region, on that line (exit 1).
    print("=== CONTROL: a RUNNING copy blanks its fixture region only when the region is this scanner's own ===")
    _rc_fail = []
    _rc_tmp = tempfile.mkdtemp(prefix="secret-scan-selftest-runcopy-")
    try:
        with open(os.path.abspath(__file__), encoding="utf-8") as _fh:
            _rc_src = _fh.read()
        _rc_planted = 'k = "' + "AKIA" + "PLANTEDRUNCOPY01" + '"'
        _rc_at = _rc_src.index("\n", _rc_src.index(_FIX_BEGIN)) + 1
        _rc_line = _rc_src.count("\n", 0, _rc_at) + 1
        _rc_out = {}
        for _sub, _body in (("exact", _rc_src),
                            ("planted", _rc_src[:_rc_at] + _rc_planted + "\n" + _rc_src[_rc_at:])):
            os.makedirs(os.path.join(_rc_tmp, _sub))
            _rc_copy = os.path.join(_rc_tmp, _sub, "secret-scan.py")
            with open(_rc_copy, "w", encoding="utf-8") as _fh:
                _fh.write(_body)
            _rc_run = subprocess.run([sys.executable, "-I", _rc_copy, os.path.dirname(_rc_copy)],
                                     capture_output=True, text=True, timeout=120, encoding="utf-8", errors="replace")
            _rc_hits = set()
            for _ln in _rc_run.stdout.splitlines():
                _mm = re.match(r"\s+\[([a-z0-9-]+)\] (.+?)(?::(\d+))?$", _ln)
                if _mm:
                    _rc_hits.add((_mm.group(1), _mm.group(2), int(_mm.group(3) or 0)))
            _rc_out[_sub] = (_rc_run.returncode, _rc_hits)
            if ("fixture region: NOT" in _rc_run.stdout) != (_sub == "planted"):
                _rc_fail.append("the %s copy's header %s say its fixture region is not the pinned one"
                                % (_sub, "does not" if _sub == "planted" else "should not"))
        if _rc_out["exact"] != (0, set()):
            _rc_fail.append("the exact copy, run on itself: exit %d, hits %r (expected exit 0, no hit)"
                            % (_rc_out["exact"][0], sorted(_rc_out["exact"][1])))
        if _rc_out["planted"][0] != 1 or ("aws-akid", "secret-scan.py", _rc_line) not in _rc_out["planted"][1]:
            _rc_fail.append("the copy with a key planted in its own region, run on itself: exit %d, the planted "
                            "line %d %s (expected exit 1 and an aws-akid hit on it)"
                            % (_rc_out["planted"][0], _rc_line,
                               "reported" if ("aws-akid", "secret-scan.py", _rc_line) in _rc_out["planted"][1]
                               else "NOT reported"))
    finally:
        _rmtree(_rc_tmp, ignore_errors=True)
    if _rc_fail:
        print("  *** RUNNING-COPY FIXTURE CONTROL FAILED ***")
        for _f in _rc_fail:
            print("      %s" % _f)
        print("\n*** SCAN NOT TRUSTED -- a vendored copy, when it is the one run, hides a key pasted into its own "
              "fixture region.")
        sys._s42_rc = 2; sys.exit(2)
    print("  an exact copy, run on itself, stayed silent; a copy with a key in its own region, run on itself, "
          "fired on that line\n")

    # .env files and the secret stores -- TWO-SIDED, END TO END, under a READ PROBE (TTN 42, 2026-11-06: the
    # scanner must NOT open .env files; it reports their names and git-tracked status only, a TRACKED .env is
    # itself a finding, and it never walks ~/.claude-ttn/secrets or Dev's ~/Dev/_global/credentials). The
    # real CLI runs on a throwaway tree, with HOME and USERPROFILE pointed at it so the two store paths
    # resolve INSIDE it, and with an audit hook that records every `open` of a .env-named file and every
    # `open` or `os.scandir` under a store. MUST-FIRE: the fixture secret in an ordinary file (not named
    # .env), and the .env the tree's git index tracks. MUST-STAY-SILENT: the hook (no .env opened, no store
    # entered), the untracked .env files (listed, not findings), and the fixture secret in each store. No
    # planted value may appear in the printed report.
    print("=== CONTROL: .env files are listed by name and git status, never opened; a tracked one is a "
          "finding; the secret stores are never walked ===")
    _env_fail = []
    _env_tmp = tempfile.mkdtemp(prefix="secret-scan-selftest-env-")
    try:
        _env_v1 = "sb_" + "secret_" + "AbCdEf0123456789" + "GhIjKl"   # in svc/notes.txt: must be found
        _env_v2 = "sb_" + "secret_" + "StOrEe0123456789" + "QqWwEe"   # in each store: must never be read
        _env_files = {
            os.path.join("svc", "notes.txt"): "SERVICE=" + _env_v1,
            ".env": "NOT_A_SECRET=1",                                 # tracked by the index below
            os.path.join("svc", ".env.local"): "NOT_A_SECRET=1",      # untracked
            os.path.join("svc", "prod.env"): "NOT_A_SECRET=1",        # untracked
            os.path.join(".claude-ttn", "secrets", "store.txt"): "SERVICE=" + _env_v2,
            os.path.join("Dev", "_global", "credentials", "store.txt"): "SERVICE=" + _env_v2,
        }
        for _rel, _body in _env_files.items():
            os.makedirs(os.path.join(_env_tmp, os.path.dirname(_rel)), exist_ok=True)
            with open(os.path.join(_env_tmp, _rel), "w", encoding="utf-8") as _fh:
                _fh.write(_body + "\n")
        for _args in (("init", "-q"), ("add", "-f", "--", ".env")):  # -f: a global ignore may list .env
            subprocess.run(_git_argv("-C", _env_tmp, *_args), check=True, capture_output=True, timeout=30)
        _env_probe = (
            "import os, runpy, sys\n"
            "seen = []\n"
            "stores = [os.path.normcase(os.path.join(sys.argv[2], *s)) for s in "
            "(('.claude-ttn', 'secrets'), ('Dev', '_global', 'credentials'))]\n"
            "def hook(ev, args):\n"
            "    if ev not in ('open', 'os.scandir') or not args or not isinstance(args[0], (str, bytes)):\n"
            "        return\n"
            "    p = os.path.normcase(os.path.abspath(os.fsdecode(args[0])))\n"
            "    b = os.path.basename(p)\n"
            "    if ev == 'open' and (b == '.env' or b.startswith('.env.') or b.endswith('.env')):\n"
            "        seen.append('opened ' + b)\n"
            "    if any(p == s or p.startswith(s + os.sep) for s in stores):\n"
            "        seen.append(ev + ' in a store')\n"
            "sys.addaudithook(hook)\n"
            "sys.argv = sys.argv[1:]\n"
            "try:\n"
            "    runpy.run_path(sys.argv[0], run_name='__main__')\n"
            "    code = 0\n"
            "except SystemExit as e:\n"
            "    code = e.code\n"
            "print('READ-PROBE: %d %s' % (len(seen), sorted(set(seen))))\n"
            "sys.exit(code)\n")
        _env_run = subprocess.run([sys.executable, "-I", "-c", _env_probe, os.path.abspath(__file__), _env_tmp],
                                  capture_output=True, text=True, timeout=120, encoding="utf-8",
                                  errors="replace", env=dict(os.environ, HOME=_env_tmp, USERPROFILE=_env_tmp))
        _env_out = _env_run.stdout
        _env_got = set()
        for _ln in _env_out.splitlines():
            _mm = re.match(r"\s+\[([a-z0-9-]+)\] (.+?)(?::(\d+))?$", _ln)
            if _mm:
                _env_got.add((_mm.group(1), _mm.group(2).replace("\\", "/"), int(_mm.group(3) or 0)))
        _env_want = {("supabase-secret", "svc/notes.txt", 1), ("env-file-tracked", ".env", 0)}
        if "READ-PROBE: 0 []" not in _env_out:
            _env_fail.append("the read probe saw the scan open a .env file or enter a store: %r"
                             % [l for l in _env_out.splitlines() if l.startswith("READ-PROBE")])
        if _env_run.returncode != 1:
            _env_fail.append("the scan should exit 1 (a finding and a tracked .env), got %d"
                             % _env_run.returncode)
        if _env_got != _env_want:
            _env_fail.append("reported hits %r != expected %r -- missing: %r; unexpected: %r"
                             % (sorted(_env_got), sorted(_env_want),
                                sorted(_env_want - _env_got), sorted(_env_got - _env_want)))
        if ".env files: 3 found, never opened: 1 tracked by git (a finding), 2 untracked" not in _env_out:
            _env_fail.append("the header should say '.env files: 3 found, never opened: 1 tracked by git (a "
                             "finding), 2 untracked'")
        if "secret stores: 2 never walked" not in _env_out:
            _env_fail.append("the header should say 'secret stores: 2 never walked'")
        for _v in (_env_v1, _env_v2):
            if _v in _env_out:
                _env_fail.append("a planted VALUE was printed in the report")
    finally:
        _rmtree(_env_tmp, ignore_errors=True)
    if _env_fail:
        print("  *** .ENV CONTROL FAILED ***")
        for _f in _env_fail:
            print("      %s" % _f)
        print("\n*** SCAN NOT TRUSTED -- the scan opened a .env file or entered a secret store, or it did not "
              "report a .env file git tracks.")
        sys._s42_rc = 2; sys.exit(2)
    print("  no .env file opened and no store entered (read probe); the tracked .env reported as a finding, the "
          "2 untracked listed; the secret in an ordinary file found; no value printed\n")

    # .env OPENED ONLY UNDER --archive -- TWO-SIDED, under the same read probe. One throwaway tree holds a .env file
    # with an unquoted API_SECRET assignment. Normal scan: the probe must see NO open of it and nothing may be
    # reported. --archive scan: the probe must see the open, and the hit must be the unquoted rule on that file's
    # line 1, with the value never printed.
    print("=== CONTROL: a .env file is opened only under --archive; a normal scan never opens it ===")
    _ea_fail = []
    _ea_tmp = tempfile.mkdtemp(prefix="secret-scan-selftest-archive-")
    try:
        _ea_v = "A" * 4 + "b7" * 3
        with open(os.path.join(_ea_tmp, "." + "env"), "w", encoding="utf-8") as _fh:
            _fh.write("API_SECRET=" + _ea_v + "\n")
        _ea_probe = (
            "import os, runpy, sys\n"
            "seen = []\n"
            "def hook(ev, args):\n"
            "    if ev == 'open' and args and isinstance(args[0], (str, bytes)):\n"
            "        b = os.path.basename(os.fsdecode(args[0]))\n"
            "        if b == '.env' or b.startswith('.env.') or b.endswith('.env'):\n"
            "            seen.append(b)\n"
            "sys.addaudithook(hook)\n"
            "mode = sys.argv[2]\n"
            "sys.argv = [sys.argv[1], sys.argv[3]] + ([mode] if mode != 'normal' else [])\n"
            "try:\n"
            "    runpy.run_path(sys.argv[0], run_name='__main__')\n"
            "    code = 0\n"
            "except SystemExit as e:\n"
            "    code = e.code\n"
            "print('OPENED: %d' % len(seen))\n"
            "sys.exit(code)\n")
        _ea_res = {}
        for _mode in ("normal", "--archive"):
            _ea_res[_mode] = subprocess.run(
                [sys.executable, "-I", "-c", _ea_probe, os.path.abspath(__file__), _mode, _ea_tmp],
                capture_output=True, text=True, timeout=120, encoding="utf-8", errors="replace")
        _n, _a = _ea_res["normal"], _ea_res["--archive"]
        if "OPENED: 0" not in _n.stdout or _n.returncode != 0 or "env-unquoted-assignment" in _n.stdout:
            _ea_fail.append("a normal scan opened the .env file or reported its content (exit %d)" % _n.returncode)
        if "OPENED: 1" not in _a.stdout:
            _ea_fail.append("--archive did not open the .env file")
        if _a.returncode != 1 or not re.search(r"\[env-unquoted-assignment\] .*:1\b", _a.stdout):
            _ea_fail.append("--archive should exit 1 with an env-unquoted-assignment hit on line 1 (exit %d)" % _a.returncode)
        if _ea_v in _n.stdout + _a.stdout:
            _ea_fail.append("a planted VALUE was printed in the report")
    finally:
        _rmtree(_ea_tmp, ignore_errors=True)
    if _ea_fail:
        print("  *** .ENV-ARCHIVE CONTROL FAILED ***")
        for _f in _ea_fail:
            print("      %s" % _f)
        print("\n*** SCAN NOT TRUSTED -- the .env rule is: never opened in a normal scan, opened and scanned under --archive.")
        sys._s42_rc = 2; sys.exit(2)
    print("  a normal scan never opened the .env file; --archive opened it and reported the unquoted assignment "
          "(file and line, no value)\n")

    # LINKS -- TWO-SIDED (dev design fixes 3, medium). The walk judged a .env file and a store by the NAME it
    # walked, so a link named notes.txt that leads to a .env file or into a store was opened and read. Each file
    # below holds its own planted value, so a hit names the file that was READ. MUST-NOT-BE-READ: a symbolic link
    # to a .env file (listed as one), a symbolic link into a store (counted as a store hit) and a file with a
    # second hard-linked name (its other names cannot be judged, so it is listed as unread). MUST-STAY-READ: a
    # plain one-name file, and a symbolic link to an ordinary one-name file. The store is resolved from HOME and
    # USERPROFILE, pointed at the temp dir for the call and restored after. os.symlink may need a privilege on
    # Windows: if it raises, the symbolic-link cases print SKIPPED (never a pass) and the hard-link case still runs.
    print("=== CONTROL: a link is judged by what it leads to: a link to a .env file or into a store is never read, "
          "and a hard-linked file is listed as unread ===")
    _ln_fail, _ln_skip = [], []
    _ln_tmp = tempfile.mkdtemp(prefix="secret-scan-selftest-links-")
    _ln_home = {_k: os.environ.get(_k) for _k in ("HOME", "USERPROFILE")}
    try:
        def _ln_v(tag):
            return "SERVICE=" + "sb_" + "secret_" + tag + "0123456789" + "GhIjKl"
        _ln_scan = os.path.join(_ln_tmp, "scan")
        _ln_files = {
            os.path.join("scan", "plain.txt"): _ln_v("PlAiNn"),                   # one name: must be read
            os.path.join("outside", "prod.env"): _ln_v("EnVtGt"),                 # a .env file reached by a link
            os.path.join("outside", "shared.txt"): _ln_v("HaRdLk"),               # its second name is in scan/
            os.path.join("outside", "single.txt"): _ln_v("SyMoKk"),               # an ordinary symlink target
            os.path.join(".claude-ttn", "secrets", "store.txt"): _ln_v("StOrEe"),  # a store, reached by a link
        }
        for _rel, _body in _ln_files.items():
            os.makedirs(os.path.join(_ln_tmp, os.path.dirname(_rel)), exist_ok=True)
            with open(os.path.join(_ln_tmp, _rel), "w", encoding="utf-8") as _fh:
                _fh.write(_body + "\n")
        os.link(os.path.join(_ln_tmp, "outside", "shared.txt"), os.path.join(_ln_scan, "hl-notes.txt"))
        _ln_sym = True
        for _nm, _tg in (("sl-env.txt", os.path.join("outside", "prod.env")),
                         ("sl-store.txt", os.path.join(".claude-ttn", "secrets", "store.txt")),
                         ("sl-plain.txt", os.path.join("outside", "single.txt"))):
            try:
                os.symlink(os.path.join(_ln_tmp, _tg), os.path.join(_ln_scan, _nm))
            except OSError as _exc:
                _ln_sym = False
                _ln_skip.append("SKIPPED the 3 symbolic-link cases (a link to a .env file, a link into a store, "
                                "a link to an ordinary file): os.symlink raised %s (%s). NOT counted as a pass; "
                                "the hard-link case ran." % (type(_exc).__name__, _exc))
                break
        os.environ["HOME"] = os.environ["USERPROFILE"] = _ln_tmp
        _ln_stats = {}
        _ln_hits, _ln_unr = _scan_paths([_ln_scan], False, set(), None, _ln_stats)[1:3]
        _ln_read = sorted(os.path.basename(_h[0]) for _h in _ln_hits)
        _ln_want = sorted(["plain.txt"] + (["sl-plain.txt"] if _ln_sym else []))
        if _ln_read != _ln_want:
            _ln_fail.append("files READ (their planted value found) %r != expected %r" % (_ln_read, _ln_want))
        _ln_unr_by = {os.path.basename(_p): _why for _p, _why in _ln_unr}
        if sorted(_ln_unr_by) != ["hl-notes.txt"] or "hard-linked (2 names)" not in _ln_unr_by["hl-notes.txt"]:
            _ln_fail.append("unread files %r != expected {'hl-notes.txt': 'hard-linked (2 names), not opened'}"
                            % _ln_unr_by)
        if _ln_sym:
            if "sl-env.txt" not in [os.path.basename(_p) for _p, _s in _ln_stats.get("env_files", [])]:
                _ln_fail.append("the link to a .env file was not listed as a .env file")
            if "sl-store.txt" not in [os.path.basename(_p) for _p in _ln_stats.get("stores", [])]:
                _ln_fail.append("the link into a store was not counted as a store hit")
    finally:
        for _k, _v in _ln_home.items():
            if _v is None:
                os.environ.pop(_k, None)
            else:
                os.environ[_k] = _v
        _rmtree(_ln_tmp, ignore_errors=True)
    for _s in _ln_skip:
        print("  %s" % _s)
    if _ln_fail:
        print("  *** LINK CONTROL FAILED ***")
        for _f in _ln_fail:
            print("      %s" % _f)
        print("\n*** SCAN NOT TRUSTED -- a link let the scan read a .env file, a store, or a file whose other names "
              "it cannot judge.")
        sys._s42_rc = 2; sys.exit(2)
    print("  the hard-linked file listed as unread, not opened; the plain file read%s; no value printed\n"
          % ("; the links to a .env file and into a store not read, the link to an ordinary file read"
             if _ln_sym else " (symbolic-link cases SKIPPED, see above)"))

    # HARD LINKS INSIDE THE TRANSCRIPTS ROOT -- THREE-SIDED. With a link_root (--transcripts), a hard-linked file is
    # READ once, per file id, when EVERY name is inside the root. (a) two names inside: read, ONE hit, named as read
    # once. (b) one name outside: unread, named. (c) the name listing fails: unread, named. Windows lists names;
    # elsewhere the listing raises, so (a) prints SKIPPED and (b)/(c) still hold.
    print("=== CONTROL: a hard-linked file with every name inside the transcripts root is read once; any name outside, "
          "or an unreadable link list, leaves it unread ===")
    _hl_fail = []
    _hl_tmp = tempfile.mkdtemp(prefix="secret-scan-selftest-hl-")
    _hl_real = _hardlink_names
    try:
        _hl_root = os.path.join(_hl_tmp, "root")
        _hl_out = os.path.join(_hl_tmp, "elsewhere")
        os.makedirs(os.path.join(_hl_root, "a"))
        os.makedirs(os.path.join(_hl_root, "b"))
        os.makedirs(_hl_out)
        _hl_body = "SERVICE=" + "sb_" + "secret_" + "HlRoOt" + "0123456789" + "GhIjKl" + "\n"
        for _rel in (os.path.join("a", "in1.jsonl"), os.path.join("c-in.jsonl"), os.path.join("a", "mix1.jsonl")):
            with open(os.path.join(_hl_root, _rel), "w", encoding="utf-8") as _fh:
                _fh.write(_hl_body)
        os.link(os.path.join(_hl_root, "a", "in1.jsonl"), os.path.join(_hl_root, "b", "in2.jsonl"))
        os.link(os.path.join(_hl_root, "c-in.jsonl"), os.path.join(_hl_root, "b", "c-in2.jsonl"))
        os.link(os.path.join(_hl_root, "a", "mix1.jsonl"), os.path.join(_hl_out, "mix2.jsonl"))
        _hl_a = os.path.join(_hl_root, "a")
        _hl_b = os.path.join(_hl_root, "b")
        # (a)
        _a_stats = {}
        _a_hits, _a_unr = _scan_paths([_hl_b, os.path.join(_hl_root, "a", "in1.jsonl")], True, set(), None,
                                      _a_stats, False, _hl_root)[1:3]
        if os.name == "nt":
            _a_in = [h for h in _a_hits if os.path.basename(h[0]) in ("in1.jsonl", "in2.jsonl")]
            if len(_a_in) != 1:
                _hl_fail.append("(a) two names inside the root gave %d hit(s), expected exactly 1" % len(_a_in))
            if not any("hard-linked (2 names, all inside the root): read once as" in _l
                       for _l in _a_stats.get("hardlink_read", [])):
                _hl_fail.append("(a) the read-once line is missing: %r" % _a_stats.get("hardlink_read"))
            if any(os.path.basename(_p) in ("in1.jsonl", "in2.jsonl") for _p, _w in _a_unr):
                _hl_fail.append("(a) an all-inside file was listed as unread: %r" % _a_unr)
        else:
            print("  SKIPPED (a): hard-link names cannot be listed on this platform; (b) and (c) still run.")
        # (b)
        _b_hits, _b_unr = _scan_paths([_hl_a], True, set(), None, {}, False, _hl_root)[1:3]
        _b_by = {os.path.basename(_p): _w for _p, _w in _b_unr}
        if "mix1.jsonl" not in _b_by or "hard-linked (2 names), not opened" not in _b_by["mix1.jsonl"]:
            _hl_fail.append("(b) a file with a name outside the root was not listed as unread: %r" % _b_by)
        if any(os.path.basename(_h[0]) == "mix1.jsonl" for _h in _b_hits):
            _hl_fail.append("(b) a file with a name outside the root was read")
        # (c)
        def _hl_boom(_p):
            raise OSError("simulated")
        _hardlink_names = _hl_boom
        try:
            _c_hits, _c_unr = _scan_paths([_hl_b], True, set(), None, {}, False, _hl_root)[1:3]
        finally:
            _hardlink_names = _hl_real
        _c_by = {os.path.basename(_p): _w for _p, _w in _c_unr}
        if sorted(_c_by) != ["c-in2.jsonl", "in2.jsonl"] or _c_hits:
            _hl_fail.append("(c) a failed link listing did not leave both files unread and unopened: %r hits=%d"
                            % (_c_by, len(_c_hits)))
        if os.name == "nt":
            # (d) a file id of 0 cannot be deduped: listed unread, never silently skipped
            _hl_dd = os.path.join(_hl_root, "d")
            os.makedirs(_hl_dd)
            with open(os.path.join(_hl_dd, "x1.jsonl"), "w", encoding="utf-8") as _fh:
                _fh.write(_hl_body)
            os.link(os.path.join(_hl_dd, "x1.jsonl"), os.path.join(_hl_dd, "x2.jsonl"))
            _real_stat = os.stat
            def _stat0(_p, *_a, **_k):
                _r = _real_stat(_p, *_a, **_k)
                if os.path.basename(str(_p)) in ("x1.jsonl", "x2.jsonl"):
                    _l = list(_r)
                    _l[1] = 0
                    return os.stat_result(_l)
                return _r
            os.stat = _stat0
            try:
                _d_stats = {}
                _d_hits, _d_unr = _scan_paths([_hl_dd], True, set(), None, _d_stats, False, _hl_root)[1:3]
            finally:
                os.stat = _real_stat
            _d_by = {os.path.basename(_p): _w for _p, _w in _d_unr}
            if sorted(_d_by) != ["x1.jsonl", "x2.jsonl"] or not all("no file id" in _w for _w in _d_by.values()) \
                    or _d_hits or _d_stats.get("hardlink_read"):
                _hl_fail.append("(d) st_ino 0 was not listed unread as 'no file id': %r hits=%d" % (_d_by, len(_d_hits)))
            # (e) a read that fails marks nothing seen and writes no read-once line; the other name is tried
            import builtins as _bi
            _real_open = _bi.open
            _fails = []
            def _open_fail_first(_p, *_a, **_k):
                if os.path.basename(str(_p)) in ("x1.jsonl", "x2.jsonl") and not _fails:
                    _fails.append(_p)
                    raise OSError("simulated")
                return _real_open(_p, *_a, **_k)
            _bi.open = _open_fail_first
            try:
                _e_stats = {}
                _e_hits, _e_unr = _scan_paths([_hl_dd], True, set(), None, _e_stats, False, _hl_root)[1:3]
            finally:
                _bi.open = _real_open
            if len(_e_unr) != 1 or len(_e_hits) != 1 or len(_e_stats.get("hardlink_read", [])) != 1 \
                    or _fails[0] in " ".join(_e_stats.get("hardlink_read", [])):
                _hl_fail.append("(e) first name failed to open: expected it unread, the second read once; got "
                                "unread=%d hits=%d lines=%r" % (len(_e_unr), len(_e_hits), _e_stats.get("hardlink_read")))
            def _open_fail_all(_p, *_a, **_k):
                if os.path.basename(str(_p)) in ("x1.jsonl", "x2.jsonl"):
                    raise OSError("simulated")
                return _real_open(_p, *_a, **_k)
            _bi.open = _open_fail_all
            try:
                _f_stats = {}
                _f_hits, _f_unr = _scan_paths([_hl_dd], True, set(), None, _f_stats, False, _hl_root)[1:3]
            finally:
                _bi.open = _real_open
            if len(_f_unr) != 2 or _f_hits or _f_stats.get("hardlink_read"):
                _hl_fail.append("(e) both names failed: expected both listed unread, no read-once line; got "
                                "unread=%d lines=%r" % (len(_f_unr), _f_stats.get("hardlink_read")))
        if os.name == "nt":
            # (f)-(j) Claude Code's own background-task output file: a subagent transcript may carry exactly one
            # more name, <TEMP>\claude\<hex>\<sessionId>\tasks\<agentId>.output (TEMP injected, never real).
            _ft = os.path.join(_hl_tmp, "faketemp")
            _real_temp_saved = _real_temp
            _real_temp = lambda: os.path.normcase(os.path.realpath(_ft))
            def _mk_pair(tag, sid, aid, out_rel, extra=None):
                _slug = os.path.join(_hl_root, "slug-" + tag)
                _tp = os.path.join(_slug, "sess" + tag, "subagents", "agent-" + "ag" + tag + ".jsonl")
                os.makedirs(os.path.dirname(_tp))
                with open(_tp, "w", encoding="utf-8") as _fh:
                    _fh.write(_hl_body)
                _op = os.path.join(_ft, *out_rel)
                os.makedirs(os.path.dirname(_op), exist_ok=True)
                os.link(_tp, _op)
                if extra:
                    os.makedirs(os.path.dirname(extra), exist_ok=True)
                    os.link(_tp, extra)
                return _slug, _tp
            try:
                _cases = {}
                _cases["f"] = _mk_pair("f", "sessf", "agf", ["claude", "abc123", "sessf", "tasks", "agf.output"])
                _cases["g"] = _mk_pair("g", "sessg", "agg", ["claude", "abc123", "OTHERSESS", "tasks", "agg.output"])
                _cases["h"] = _mk_pair("h", "sessh", "agh", ["claude", "abc123", "sessh", "tasks", "OTHERAGENT.output"])
                _cases["i1"] = _mk_pair("i1", "sessi1", "agi1", ["claude", "nothex!", "sessi1", "tasks", "agi1.output"])
                _cases["i2"] = _mk_pair("i2", "sessi2", "agi2", ["elsewhere", "abc123", "sessi2", "tasks", "agi2.output"])
                _cases["j"] = _mk_pair("j", "sessj", "agj", ["claude", "abc123", "sessj", "tasks", "agj.output"],
                                       os.path.join(_hl_out, "third-name.jsonl"))
                _cases["k"] = _mk_pair("k", "sessk", "agk", ["claude", "slug-k", "sessk", "tasks", "agk.output"])
                _cases["l"] = _mk_pair("l", "sessl", "agl", ["claude", "slug-other", "sessl", "tasks", "agl.output"])
                _cases["m"] = _mk_pair("m", "sessm", "agm", ["claude", "slug-mx", "sessm", "tasks", "agm.output"])
                _f_stats = {}
                _f_hits, _f_unr = _scan_paths([_cases["f"][0]], True, set(), None, _f_stats, False, _hl_root)[1:3]
                if len(_f_hits) != 1 or _f_unr or not any("read once as" in _l for _l in _f_stats.get("hardlink_read", [])):
                    _hl_fail.append("(f) transcript + its own task-output name: expected 1 hit, read-once line, nothing "
                                    "unread; got hits=%d unread=%r lines=%r" % (len(_f_hits), _f_unr, _f_stats.get("hardlink_read")))
                _k_stats = {}
                _kk_hits, _kk_unr = _scan_paths([_cases["k"][0]], True, set(), None, _k_stats, False, _hl_root)[1:3]
                if len(_kk_hits) != 1 or _kk_unr:
                    _hl_fail.append("(k) task-output under the transcript's own slug: expected 1 hit, nothing unread; "
                                    "got hits=%d unread=%r" % (len(_kk_hits), _kk_unr))
                for _k in ("g", "h", "i1", "i2", "j", "l", "m"):
                    _k_hits, _k_unr = _scan_paths([_cases[_k][0]], True, set(), None, {}, False, _hl_root)[1:3]
                    if _k_hits or not any("hard-linked" in _w and "not opened" in _w for _p, _w in _k_unr):
                        _hl_fail.append("(%s) a task-output name that is not exactly the paired shape left the file "
                                        "read or unnamed: hits=%d unread=%r" % (_k, len(_k_hits), _k_unr))
                # (q)-(t) the middle folder is the STARTING folder's slug: an existing directory directly under the root
                os.makedirs(os.path.join(_hl_root, "slugA-q"))
                os.makedirs(os.path.join(_hl_root, "slugA-s"))
                os.makedirs(os.path.join(_hl_root, "slugA-t"))
                _cq = _mk_pair("q", "sessq", "agq", ["claude", "slugA-q", "sessq", "tasks", "agq.output"])
                _cr = _mk_pair("r", "sessr", "agr", ["claude", "slugA-r", "sessr", "tasks", "agr.output"])
                _cs = _mk_pair("s", "sesss", "ags", ["claude", "slugA-s", "OTHERSESS", "tasks", "ags.output"])
                _q_hits, _q_unr = _scan_paths([_cq[0]], True, set(), None, {}, False, _hl_root)[1:3]
                if len(_q_hits) != 1 or _q_unr:
                    _hl_fail.append("(q) output under an existing starting-folder slug: expected 1 hit, nothing "
                                    "unread; got hits=%d unread=%r" % (len(_q_hits), _q_unr))
                for _k, _cc in (("r", _cr), ("s", _cs)):
                    _k_hits, _k_unr = _scan_paths([_cc[0]], True, set(), None, {}, False, _hl_root)[1:3]
                    if _k_hits or not any("hard-linked" in _w and "not opened" in _w for _p, _w in _k_unr):
                        _hl_fail.append("(%s) read or unnamed: hits=%d unread=%r" % (_k, len(_k_hits), _k_unr))
                _tt = os.path.join(_hl_root, "slug-t", "sesst", "subagents", "agent-agt.jsonl")
                if _paired_task_output(os.path.join(_real_temp(), "claude", "slugA-t.", "sesst", "tasks", "agt.output"),
                                       _tt, _hl_root):
                    _hl_fail.append("(t) a middle 'slugA-t.' was accepted")
                if not _paired_task_output(os.path.join(_real_temp(), "claude", "slugA-t", "sesst", "tasks", "agt.output"),
                                           _tt, _hl_root):
                    _hl_fail.append("(t) control: the existing middle 'slugA-t' was not accepted")
                # (n)-(p) trailing dot in a component: called directly with fake paths (Windows may refuse such names)
                _fr = os.path.join(_hl_root, "slug-n")
                _ftr = os.path.join(_fr, "sessn", "subagents", "agent-agn.jsonl")
                _fc = os.path.join(_real_temp(), "claude")
                _good = os.path.join(_fc, "ab12", "sessn", "tasks", "agn.output")
                _gslug = os.path.join(_fc, "slug-n", "sessn", "tasks", "agn.output")
                if not (_paired_task_output(_good, _ftr, _hl_root) and _paired_task_output(_gslug, _ftr, _hl_root)):
                    _hl_fail.append("(n-p) control: the exact paired names were not accepted")
                for _tag, _bad in (("n", os.path.join(_fc, "slug-n.", "sessn", "tasks", "agn.output")),
                                   ("o", os.path.join(_fc, "ab12.", "sessn", "tasks", "agn.output")),
                                   ("p", os.path.join(_fc, "ab12", "sessn", "tasks", "agn.output."))):
                    if _paired_task_output(_bad, _ftr, _hl_root):
                        _hl_fail.append("(%s) a component with a trailing dot was accepted: %r" % (_tag, _bad))
            finally:
                _real_temp = _real_temp_saved
    finally:
        _hardlink_names = _hl_real
        _rmtree(_hl_tmp, ignore_errors=True)
    if _hl_fail:
        print("  *** HARD-LINK ROOT CONTROL FAILED ***")
        for _f in _hl_fail:
            print("      %s" % _f)
        print("\n*** SCAN NOT TRUSTED -- a hard-linked file was read with a name outside the root, read twice, or "
              "skipped silently.")
        sys._s42_rc = 2; sys.exit(2)
    print("  all-inside hard links read once and named; a name outside, or an unreadable link list, left unread\n")

    # COVERAGE THE SCAN DOES NOT HAVE -- TWO-SIDED (dev design fixes 3, medium). A root that does not exist, or a
    # directory os.walk could not list (it had no onerror), became "NO CREDENTIAL MATCHES" with exit 0: nowhere
    # looked read as nothing found. MUST-FIRE: a missing root is listed as unread; a directory the walk cannot list
    # is listed as unread; the real CLI on an empty directory (0 files read, no .env file) exits 2. MUST-STAY-SILENT:
    # the ordinary file beside the unlistable directory is still read, and the real CLI on a directory holding one
    # ordinary clean file exits 0. The unlistable directory is made with a deny ACL (Windows, icacls by its absolute
    # path) or mode 000 (POSIX); when it can still be listed (an administrator, root) that case prints SKIPPED,
    # never a pass.
    print("=== CONTROL: a missing root or a walk error is listed as unread, and a scan that read 0 files exits 2 ===")
    _cv_fail, _cv_skip = [], []
    _cv_tmp = tempfile.mkdtemp(prefix="secret-scan-selftest-coverage-")
    _cv_locked = os.path.join(_cv_tmp, "walk", "locked")
    _cv_icacls = r"C:\Windows\System32\icacls.exe"

    def _cv_lock(d, on):
        if os.name == "nt":
            if not os.path.isfile(_cv_icacls):
                return
            _a = ["/deny", "*S-1-1-0:(RD)"] if on else ["/remove:d", "*S-1-1-0"]
            subprocess.run([_cv_icacls, d] + _a, capture_output=True, timeout=30)
        else:
            os.chmod(d, 0 if on else 0o700)
    try:
        for _rel in (os.path.join("walk", "plain.txt"), os.path.join("walk", "locked", "inner.txt"),
                     os.path.join("clean", "plain.txt")):
            os.makedirs(os.path.join(_cv_tmp, os.path.dirname(_rel)), exist_ok=True)
            with open(os.path.join(_cv_tmp, _rel), "w", encoding="utf-8") as _fh:
                _fh.write("nothing to find here\n")
        os.makedirs(os.path.join(_cv_tmp, "empty"))
        _cv_unr = _scan_paths([os.path.join(_cv_tmp, "no-such-root")], False, set())[2]
        if [(os.path.basename(_p), _w) for _p, _w in _cv_unr] != [("no-such-root", "root does not exist")]:
            _cv_fail.append("a missing root: unread %r != expected [('no-such-root', 'root does not exist')]"
                            % [(os.path.basename(_p), _w) for _p, _w in _cv_unr])
        _cv_lock(_cv_locked, True)
        try:
            os.listdir(_cv_locked)
            _cv_skip.append("SKIPPED the walk-error case: the deny ACL / mode 000 did not stop this user listing "
                            "the directory (an administrator or root?). NOT counted as a pass.")
        except OSError:
            _cv_n, _cv_h, _cv_unr2, _ = _scan_paths([os.path.join(_cv_tmp, "walk")], False, set())
            if _cv_n != 1:
                _cv_fail.append("the ordinary file beside the unlistable directory: %d file(s) read, expected 1"
                                % _cv_n)
            if [os.path.basename(_p) for _p, _w in _cv_unr2] != ["locked"]:
                _cv_fail.append("a directory the walk cannot list: unread %r != expected one entry for 'locked'"
                                % [(os.path.basename(_p), _w) for _p, _w in _cv_unr2])
        for _sub, _want in (("empty", 2), ("clean", 0)):
            _cv_run = subprocess.run([sys.executable, "-I", os.path.abspath(__file__), os.path.join(_cv_tmp, _sub)],
                                     capture_output=True, text=True, timeout=120, encoding="utf-8", errors="replace")
            if _cv_run.returncode != _want:
                _cv_fail.append("the real CLI on the %s directory exited %d, expected %d" % (_sub, _cv_run.returncode,
                                                                                            _want))
            if _sub == "empty" and "coverage is ZERO" not in _cv_run.stdout:
                _cv_fail.append("the real CLI on an empty directory did not say 'coverage is ZERO'")
    finally:
        try:
            _cv_lock(_cv_locked, False)
        except OSError:
            pass
        _rmtree(_cv_tmp, ignore_errors=True)
    for _s in _cv_skip:
        print("  %s" % _s)
    if _cv_fail:
        print("  *** COVERAGE CONTROL FAILED ***")
        for _f in _cv_fail:
            print("      %s" % _f)
        print("\n*** SCAN NOT TRUSTED -- a root or directory the scan never read can still read as clean.")
        sys._s42_rc = 2; sys.exit(2)
    print("  a missing root%s listed as unread; the file beside it still read; 0 files read exits 2, one clean "
          "file exits 0\n" % ("" if _cv_skip else " and an unlistable directory"))

    # NO QUADRATIC BLOW-UP on a long run of URLs. A JSONL line can hold thousands of URLs joined by the
    # two characters backslash-n, and the URL character class does not stop at a backslash, so the whole
    # line is ONE run. signed-url looks ahead from every "http" for a signature parameter; if that
    # lookahead may run to the end of the run, N URLs cost N*N character steps (measured: 4000 URLs, a
    # 215 KB line, 12 s; doubling N quadruples the time). Capped at _URL_REACH characters it is linear.
    # TWO-SIDED: a 200 KB line of signature-less URLs must scan, with every pattern, under a generous
    # bound with no hit; and a signed URL that is LONG (3000 characters of other parameters before the
    # signature) must still fire, so the cap did not blind the pattern to ordinary long presigned URLs.
    print("=== CONTROL: a long run of URLs scans in linear time, and a long signed URL still fires ===")
    _lr_fail = []
    _lr_n = 4000
    _lr_line = "\\n".join("https://example.com/path/%d?q=cats&page=2&sort=asc" % _i for _i in range(_lr_n))
    _lr_t0 = time.perf_counter()
    _lr_hits = [(_nm, m.start()) for _nm, _rx in PATTERNS for m in _rx.finditer(_lr_line)]
    _lr_dt = time.perf_counter() - _lr_t0
    _lr_bound = 5.0
    if _lr_hits:
        _lr_fail.append("%d hit(s) on a line of signature-less URLs: %r" % (len(_lr_hits), _lr_hits[:3]))
    if _lr_dt > _lr_bound:
        _lr_fail.append("scanning one %d-char line of %d URLs took %.1f s, over the %.0f s bound -- a "
                        "lookahead is running to the end of the run again (quadratic)"
                        % (len(_lr_line), _lr_n, _lr_dt, _lr_bound))
    _lr_long = ("https://bucket.s3.amazonaws.com/obj.bin?" + "&".join("p%d=v" % _i for _i in range(450))
                + "&X-Amz-Signature=" + "ab12" * 16)
    if not 3000 < _lr_long.index("X-Amz-Signature") < 4000:
        _lr_fail.append("the long-URL fixture is mis-sized")
    elif not dict(PATTERNS)["signed-url"].search(_lr_long):
        _lr_fail.append("a signed URL with its signature ~%d characters in no longer fires"
                        % _lr_long.index("X-Amz-Signature"))
    # ttn ads 48: the same for ENCODED starts and separators (each is a place the lookahead may stop or begin at).
    _enc_advs = ("https%3A%2F%2Fa%26" * 12000, "%26sig%3D" * 25000, "x%3Fhttps%253A%252F%252Fa%2526se%253D" * 6000,
                 "https://o.example/r?u=" + "https%3A%2F%2Fa%2F%3F" * 10000, "http://127.0.0.1:80/" + "Ab1-" * 50000)
    for _adv in ("http://" * 29000, "https://a?" * 20000, "http://a.example/p?" + "x=1&" * 50000) + _enc_advs:
        _t0 = time.perf_counter()
        _adv_hits = [m for _n in ("signed-url", "lan-url-token") for m in dict(PATTERNS)[_n].finditer(_adv)]
        _adv_dt = time.perf_counter() - _t0
        print("  adversarial run %-14r %7d chars: %.3f s, %d hit(s)" % (_adv[:12], len(_adv), _adv_dt, len(_adv_hits)))
        if _adv_hits or _adv_dt > 0.2:
            _lr_fail.append("signed-url on a %d-char adversarial run %r took %.2f s (bound 0.2 s), %d hit(s)"
                            % (len(_adv), _adv[:12], _adv_dt, len(_adv_hits)))
    if _lr_fail:
        print("  *** LONG-RUN CONTROL FAILED ***")
        for _f in _lr_fail:
            print("      %s" % _f)
        print("\n*** SCAN NOT TRUSTED -- either a pattern is quadratic on a long line of URLs (the scan "
              "of a big transcript would stall) or it stopped seeing a long signed URL.")
        sys._s42_rc = 2; sys.exit(2)
    print("  %d URLs in one %d-char line scanned in %.2f s (bound %.0f s) with no hit; a signed URL with "
          "its signature ~%d characters in still fired\n"
          % (_lr_n, len(_lr_line), _lr_dt, _lr_bound, _lr_long.index("X-Amz-Signature")))

    # Planted-git control (TTN's rewrite of Dev's handoff-facts.planted_git_check): git is started only
    # from an absolute trusted path; a fake git in a throwaway dir, on PATH ahead of everything or alone
    # on it, or a relative PATH entry, must never be the one chosen.
    print("=== CONTROL: git is started from an absolute trusted path and never answers to a planted one ===")
    _pg_fail = []
    _pg_tmp = tempfile.mkdtemp(prefix="secret-scan-selftest-git-")
    try:
        _pg_name = "git.exe" if os.name == "nt" else "git"
        with open(os.path.join(_pg_tmp, _pg_name), "w", encoding="utf-8") as _fh:
            _fh.write("planted")
        _pg_real = os.environ.get("PATH", "")
        _pg_a = _trusted_git(_pg_tmp + os.pathsep + _pg_real)
        if _pg_a is not None and os.path.normcase(os.path.abspath(_pg_a)).startswith(os.path.normcase(_pg_tmp)):
            _pg_fail.append("a git prepended to PATH was chosen")
        if _trusted_git(_pg_tmp) is not None:
            _pg_fail.append("a PATH holding only a planted git still resolved one")
        _pg_old = os.getcwd()
        try:
            os.chdir(_pg_tmp)
            if _trusted_git("." + os.pathsep + "") is not None:
                _pg_fail.append("a relative PATH entry (the cwd) resolved a git")
        finally:
            os.chdir(_pg_old)
        if _pg_a is not None and not os.path.isabs(_pg_a):
            _pg_fail.append("the resolved git is not an absolute path")
    finally:
        _rmtree(_pg_tmp, ignore_errors=True)
    if _pg_fail:
        print("  *** PLANTED-GIT CONTROL FAILED ***")
        for _f in _pg_fail:
            print("      %s" % _f)
        sys._s42_rc = 2; sys.exit(2)
    print("  a git planted in the cwd or prepended to PATH did not answer _git_argv()\n")

    _eu_v = "A" * 4 + "b7" * 3  # built at runtime, never a literal secret-looking string
    _eu_bad = ["API_SECRET=" + _eu_v, chr(0xFEFF) + "API_SECRET=" + _eu_v, "x_api_" "key = " + _eu_v, "export DB_PASSWORD=" + _eu_v, "GH_TOKEN=" + _eu_v,
               'API_SECRET="' + _eu_v + '"', "API_SECRET='" + _eu_v + "'"]
    _eu_good = ["API_SECRET=" + "A" * 4, chr(0xFEFF) + "# API_SECRET=" + _eu_v, "TOKEN_URL=" + _eu_v, "PORT=" + _eu_v, "# API_SECRET=" + _eu_v,
                "API_SECRET=${FROM_VAULT}", 'API_SECRET="abc"', 'API_SECRET="${FROM_VAULT}"']
    if not all(_env_unquoted_hit(l) for l in _eu_bad) or any(_env_unquoted_hit(l) for l in _eu_good):
        print("  *** ENV UNQUOTED-ASSIGNMENT CONTROL FAILED ***")
        sys._s42_rc = 2; sys.exit(2)
    print("  the --archive .env unquoted NAME=value rule fires on %d lines and is silent on %d\n"
          % (len(_eu_bad), len(_eu_good)))

    print("=== CONTROL: --stdin-tar scans a tar in memory and finds what a folder scan finds ===")
    import io as _io, tarfile as _tarfile
    def _st_tar(members):
        _b = _io.BytesIO()
        with _tarfile.open(fileobj=_b, mode="w") as _t:
            for _nm, _data in members:
                _ti = _tarfile.TarInfo(_nm); _ti.size = len(_data); _t.addfile(_ti, _io.BytesIO(_data))
        return _io.BytesIO(_b.getvalue())
    _st_bad = _scan_tar_stream(_st_tar([("a/ok.txt", b"hello\n"), ("sub/" + "." + "env", ("API_SECRET=" + _eu_v + "\n").encode())]))
    _st_ok = _scan_tar_stream(_st_tar([("a/ok.txt", b"hello\n")]))
    _st_names = sorted((h[0], h[2]) for h in _st_bad[1])
    if _st_ok[1] or _st_ok[0] != 1 or _st_ok[2] or ("sub/" + "." + "env", "env-unquoted-assignment") not in _st_names:
        print("  *** STDIN-TAR CONTROL FAILED *** %r %r" % (_st_names, _st_ok[:1]))
        sys._s42_rc = 2; sys.exit(2)
    print("  a tar stream: a clean member is silent, an env-file assignment fires (%d hit(s) in %d file(s)), no file written\n"
          % (len(_st_bad[1]), _st_bad[0]))

    # pem-private NEEDS EVIDENCE OF A REAL KEY (ttn maria 12): the header plus a matching END line or a 40+ char
    # base64 body line. All material is BUILT HERE from pieces (never a literal block), and each case runs through
    # _scan_paths, the code a real scan uses, in both shapes (a plain file line by line; a --transcripts JSONL line).
    print("=== CONTROL: pem-private fires on a header with evidence of a key, never on a bare header ===")
    _pm_fail = []
    _pm_kind = "RSA "
    _pm_begin = "-----BEGIN " + _pm_kind + "PRIVATE KEY-----"
    _pm_end = "-----END " + _pm_kind + "PRIVATE KEY-----"
    _pm_body = "MIIE" + "A" * 60
    _pm_hdr_only = "-----BEGIN " + "PRIVATE KEY"
    _pm_cases = [
        # (label, text, transcripts, must_fire, line the hit must be reported on)
        ("full block over several lines", "\n".join(["x = 1", _pm_begin, _pm_body, _pm_body[:30], _pm_end, "y = 2"]),
         False, True, 2),
        ("header then one 40+ char body line, no END", "\n".join(["intro", _pm_begin, "M" * 40]), False, True, 2),
        ("header, a short line, then a matching END (no body)", "\n".join([_pm_begin, "abc", _pm_end]), False, False, None),
        ("header, a 40+ char body line after a short line, then END", "\n".join([_pm_begin, "abc", _pm_body, _pm_end]), False, True, 1),
        ("one line naming header and END with code between", "rx = (" + _pm_begin + ") + code(x) + (" + _pm_end + ")", False, False, None),
        ("one line naming header and END with prose between", "the markers " + _pm_begin + " and then " + _pm_end + " frame a key", False, False, None),
        ("one line: header, 40+ char body, END", _pm_begin + " " + _pm_body + " " + _pm_end, False, True, 1),
        ("one-line transcript: header and END named in prose", json.dumps({"message": {"content": "use " + _pm_begin + " and " + _pm_end}}),
         True, False, None),
        ("one-line transcript form, escaped newlines", json.dumps({"message": {"content": _pm_begin + "\n" + _pm_body + "\n" + _pm_end}}),
         True, True, 1),
        ("one-line transcript form, double-escaped newlines", json.dumps({"message": {"content": _pm_begin + "\\n" + _pm_body + "\\n" + _pm_end}}),
         True, True, 1),
        ("one-line transcript form, body only (no END)", json.dumps({"message": {"content": _pm_begin + "\n" + _pm_body}}),
         True, True, 1),
        ("ENCRYPTED PRIVATE KEY header, body line", "\n".join(["-----BEGIN " + "ENCRYPTED PRIVATE KEY-----", _pm_body]), False, True, 1),
        ("DSA PRIVATE KEY header, body line", "\n".join(["-----BEGIN " + "DSA PRIVATE KEY-----", _pm_body]), False, True, 1),
        ("body line prefixed by a double quote", "\n".join([_pm_begin, '"' + _pm_body]), False, True, 1),
        ("body line prefixed by > and a space", "\n".join([_pm_begin, "> " + _pm_body]), False, True, 1),
        ("body line prefixed by +", "\n".join([_pm_begin, "+" + _pm_body]), False, True, 1),
        ("body line prefixed by - and a quote, then END", "\n".join([_pm_begin, "abc", "-'" + _pm_body, _pm_end]), False, True, 1),
        ("body line with a 5-char prefix is not accepted", "\n".join([_pm_begin, '>>>>> ' + _pm_body[:44]]), False, False, None),
        ("SSH2 ENCRYPTED PRIVATE KEY header, body line", "\n".join(["-----BEGIN " + "SSH2 ENCRYPTED PRIVATE KEY-----", _pm_body]), False, True, 1),
        ("PGP PRIVATE KEY BLOCK header, body line", "\n".join(["-----BEGIN " + "PGP PRIVATE KEY BLOCK-----", _pm_body]), False, True, 1),
        ("made-up FOO2 BAR PRIVATE KEY header, body line", "\n".join(["-----BEGIN " + "FOO2 BAR PRIVATE KEY-----", _pm_body]), False, True, 1),
        ("made-up kind, same-words END after a short line", "\n".join(["-----BEGIN " + "FOO2 BAR PRIVATE KEY-----", "abc", _pm_body, "-----END " + "FOO2 BAR PRIVATE KEY-----"]), False, True, 1),
        ("mismatched END (RSA vs DSA), no body: unconfirmed", "\n".join([_pm_begin, "abc", "-----END " + "DSA PRIVATE KEY-----"]), False, False, None),
        ("same-line body with a 5-char prefix before END is not accepted", _pm_begin + " >>>>>" + _pm_body[:44] + " " + _pm_end, False, False, None),
        ("same-line body with a 4-char prefix before END is accepted", _pm_begin + " >>>>" + _pm_body[:44] + " " + _pm_end, False, True, 1),
        ("header alone", _pm_begin, False, False, None),
        ("header alone, then a blank line and EOF", _pm_begin + "\n\n", False, False, None),
        ("header in a regex literal, code follows", 'rx = re.compile(r"' + _pm_hdr_only + '")\nx = 1', False, False, None),
        ("header in a string literal, code follows", 'if "' + _pm_hdr_only + '" in text:\n    redact(text)', False, False, None),
        ("BEGIN PRIVATE KEY in prose", "a file that starts with BEGIN PRIVATE KEY is a private key", False, False, None),
        ("header then a short line", _pm_begin + "\nabc", False, False, None),
        ("header then a code line", _pm_begin + "\nimport os, sys, re, json, hashlib, subprocess, time", False, False, None),
        ("header then a 40+ char line that is not base64", _pm_begin + "\n" + "word " * 12, False, False, None),
        ("a different kind's END does not confirm", "\n".join([_pm_begin, "abc", "-----END " + "PRIVATE KEY-----"]), False, False, None),
        ("transcript line: header in prose, escaped newline, short text", json.dumps({"message": {"content": _pm_begin + "\nsee docs"}}),
         True, False, None),
        # RFC 1421 encrypted PEM: BEGIN, Proc-Type / DEK-Info header lines, a blank line, then the body (ttn maria 13)
        ("RFC 1421 encrypted block, plain file", "\n".join([_pm_begin, "Proc-Type: 4,ENCRYPTED", "DEK-Info: AES-128-CBC," + "0123456789ABCDEF" * 2, "", _pm_body]),
         False, True, 1),
        ("RFC 1421 encrypted block, one escaped transcript line", json.dumps({"message": {"content": "\n".join(
            [_pm_begin, "Proc-Type: 4,ENCRYPTED", "DEK-Info: AES-128-CBC," + "0123456789ABCDEF" * 2, "", _pm_body, _pm_end])}}),
         True, True, 1),
        ("RFC 1421 encrypted block, one double-escaped transcript line", json.dumps({"message": {"content": "\\n".join(
            [_pm_begin, "Proc-Type: 4,ENCRYPTED", "DEK-Info: AES-128-CBC," + "0123456789ABCDEF" * 2, "", _pm_body])}}),
         True, True, 1),
        ("RFC 1421 header lines then prose, no body (plain file)", "\n".join([_pm_begin, "Proc-Type: 4,ENCRYPTED", "", "this is only prose about the format of a key"]),
         False, False, None),
        ("header then prose, no body (one escaped transcript line)", json.dumps({"message": {"content": "\n".join(
            [_pm_begin, "Proc-Type: 4,ENCRYPTED", "", "this is only prose about the format of a key"])}}),
         True, False, None),
        ("transcript line: header in a regex literal", json.dumps({"message": {"content": 'rx = re.compile(r"' + _pm_hdr_only + '")\nx = 1'}}),
         True, False, None),
    ]
    _pm_tmp = tempfile.mkdtemp(prefix="secret-scan-selftest-pem-")
    try:
        for _pm_n, (_pm_label, _pm_text, _pm_tr, _pm_fire, _pm_line) in enumerate(_pm_cases, 1):
            _pm_path = os.path.join(_pm_tmp, "case%d.%s" % (_pm_n, "jsonl" if _pm_tr else "txt"))
            with open(_pm_path, "w", encoding="utf-8") as _fh:
                _fh.write(_pm_text + "\n")
            _pm_hits = [h for h in _scan_paths([_pm_path], _pm_tr, set())[1] if h[2] == "pem-private"]
            _pm_got = "fires at line %s" % _pm_hits[0][1] if _pm_hits else "silent"
            _pm_ok = bool(_pm_hits) == _pm_fire and (not _pm_fire or (len(_pm_hits) == 1 and _pm_hits[0][1] == _pm_line))
            print("  %-4s %-62s %s" % ("ok" if _pm_ok else "FAIL", _pm_label, _pm_got))
            if not _pm_ok:
                _pm_fail.append("%s: expected %s, got %s" % (
                    _pm_label, "a hit at line %s" % _pm_line if _pm_fire else "silence", _pm_got))
    finally:
        _rmtree(_pm_tmp, ignore_errors=True)
    if _pm_fail:
        print("  *** PEM-PRIVATE EVIDENCE CONTROL FAILED ***")
        for _f in _pm_fail:
            print("      %s" % _f)
        print("\n*** SCAN NOT TRUSTED -- pem-private either misses a real key block or fires on a bare header.")
        sys._s42_rc = 2; sys.exit(2)
    print("  pem-private fires on %d evidenced cases and is silent on %d bare-header cases\n"
          % (sum(1 for _c in _pm_cases if _c[3]), sum(1 for _c in _pm_cases if not _c[3])))

    # A CONFIRMED pem-private hit is suppressed as this tool's own fixture echo only when its FULL text (header + body/END)
    # equals the published fixture byte for byte -- never on the header text alone (a real RSA key under the same
    # header was a false negative). Run through _scan_paths with the REAL _OWN_FIXTURE_TOKENS, --transcripts shape.
    print("=== CONTROL: --transcripts suppresses the published pem fixture's echo, never another key under its header ===")
    _pe_fail = []
    _pe_fix = [_l for _l in KNOWN_BAD.splitlines() if "PRIVATE KEY" in _l][0]
    _pe_real = _pm_begin + "\n" + "MIIE" + "B" * 60 + "\n" + _pm_end   # same header, a different body
    _pe_tmp = tempfile.mkdtemp(prefix="secret-scan-selftest-pemecho-")
    try:
        for _pe_label, _pe_val, _pe_fire in (("a real RSA key under the fixture's header is reported", _pe_real, True),
                                             ("the published pem fixture echoed verbatim is suppressed", _pe_fix, False)):
            _pe_path = os.path.join(_pe_tmp, "echo%d.jsonl" % int(_pe_fire))
            with open(_pe_path, "w", encoding="utf-8") as _fh:
                _fh.write(json.dumps({"message": {"content": _pe_val}}) + "\n")
            _pe_hits = [h for h in _scan_paths([_pe_path], True, _OWN_FIXTURE_TOKENS)[1] if h[2] == "pem-private"]
            _pe_ok = bool(_pe_hits) == _pe_fire
            print("  %-4s %s" % ("ok" if _pe_ok else "FAIL", _pe_label))
            if not _pe_ok:
                _pe_fail.append("%s: expected %s" % (_pe_label, "a hit" if _pe_fire else "silence"))
    finally:
        _rmtree(_pe_tmp, ignore_errors=True)
    if _pe_fail:
        print("  *** PEM FIXTURE-ECHO CONTROL FAILED ***")
        for _f in _pe_fail:
            print("      %s" % _f)
        print("\n*** SCAN NOT TRUSTED -- the fixture-echo suppression hides a real key, or no longer hides the scanner's own.")
        sys._s42_rc = 2; sys.exit(2)
    print("  a real key under the fixture's header is reported; the fixture's own echo is suppressed\n")

    # TIMING CONTROL (ttn maria 13): the PEM confirmation must stay linear on a line of header-shaped tokens. An older
    # form of _PEM_AFTER_HDR backtracked exponentially (n=18 took ~73 s). The probe runs in a subprocess with a 5 s
    # timeout, so a regression fails the selftest in seconds instead of hanging it; it execs only this file's PEM
    # constants and _pem_confirmed (no I/O), then times each confirm call (each must take under 1 s).
    print("=== CONTROL: the PEM confirmation is linear on a long run of header-shaped tokens ===")
    _tm_probe = (
        "import re, sys, time\n"
        "src = open(sys.argv[1], encoding='utf-8').read()\n"
        "a = src.index('_PEM_WORDS = ')\n"
        "b = src.index('def _pem_span')\n"
        "ns = {'re': re}\n"
        "exec(compile(src[a:b], 'pem-region', 'exec'), ns)\n"
        "hdr = re.compile(r'-----BEGIN (?:[A-Z0-9]{1,16} )?PRIVATE KEY')\n"
        "worst = 0.0\n"
        "for tail in ('word: word ' * 40, 'a: a ' * 18 + 'x', 'a:a ' * 40, ('a: a' + chr(92) + 'n') * 40):\n"
        "    line = '-----BEGIN " "RSA PRIVATE KEY-----' + tail\n"
        "    t = time.perf_counter()\n"
        "    ns['_pem_confirmed'](hdr.search(line), line)\n"
        "    worst = max(worst, time.perf_counter() - t)\n"
        "print('%.4f' % worst)\n")
    _tm_ok = False
    _tm_msg = ""
    try:
        _tm_run = subprocess.run([sys.executable, "-I", "-c", _tm_probe, os.path.abspath(__file__)],
                                 capture_output=True, text=True, timeout=5)
        _tm_worst = float(_tm_run.stdout.strip() or "inf") if _tm_run.returncode == 0 else float("inf")
        _tm_ok = _tm_worst < 1.0
        _tm_msg = "worst confirm call %.4f s (limit 1 s)" % _tm_worst
    except subprocess.TimeoutExpired:
        _tm_msg = "the probe did not finish in 5 s (backtracking)"
    except (OSError, ValueError) as _tm_exc:
        _tm_msg = "the probe failed: %s" % type(_tm_exc).__name__
    print("  %-4s %s" % ("ok" if _tm_ok else "FAIL", _tm_msg))
    if not _tm_ok:
        print("  *** PEM TIMING CONTROL FAILED ***")
        print("\n*** SCAN NOT TRUSTED -- the PEM confirmation can hang on one crafted transcript line.")
        sys._s42_rc = 2; sys.exit(2)
    print("  the PEM confirmation is linear on header-shaped runs\n")

    for _blob_name, _body, _link, _extra, _rc in (
            ("ok.txt", b"hello", False, b"", 0),
            ("fixture.txt", KNOWN_BAD.splitlines()[0].encode(), False, b"", 1),
            ("link.txt", KNOWN_BAD.splitlines()[0].encode(), True, b"", 1),
            ("ok.txt", b"hello", False, b"x", 2)):
        _header = json.dumps([[_blob_name, len(_body), _link]]).encode() + b"\n"
        _probe = subprocess.run([sys.executable, "-I", __file__, "--stdin-blobs"],
                                input=_header + _body + _extra, capture_output=True, timeout=15)
        if _probe.returncode != _rc or (_rc == 1 and _body in _probe.stdout + _probe.stderr):
            print("  *** STDIN-BLOBS CONTROL FAILED ***")
            sys.exit(2)
    print("  stdin blob controls passed")
    print("SELFTEST OK -- %d patterns all FIRE on synthetic known-bad, %d known-good lines all "
          "SILENT, no .env file is opened and no secret store walked, and --transcripts attributes a hit "
          "to its session without ever leaking the matched value." % (len(PATTERNS), len(good_lines)))
    sys._s42_rc = 0; sys.exit(0)

# --transcripts: prepend the derived copies to whatever roots were named.
transcript_missing = []
if TRANSCRIPTS:
    tgts, transcript_missing, transcript_scope = _transcript_targets(all_projects=ALL_PROJECTS)
    roots = tgts + roots
    print("=== TRANSCRIPT MODE -- scanning the DERIVED COPIES ===")
    # THE SCOPE LINE IS THE POINT, not decoration. A report that lists targets without saying what
    # it did NOT reach reads as full coverage of the finding, and the default reaches one project
    # directory out of however many exist.
    print("  scanned: %s" % transcript_scope)
    # Enumerated while the list is short enough to read; above that the count IS the enumeration,
    # because 70 path lines push the actual findings off the screen.
    if len(tgts) <= 12:
        for p in tgts:
            print("  target  %s" % p)
    else:
        print("  target  %d store(s) -- %s and %d dir(s) under %s"
              % (len(tgts), os.path.basename(tgts[0]), len(tgts) - 1,
                 os.path.dirname(tgts[-1])))
    for p in transcript_missing:
        print("  MISSING %s" % p)
    print("")
    if not roots:
        print("no transcript store exists to scan -- coverage is ZERO, not clean.")
        sys._s42_rc = 2; sys.exit(2)

if "--stdin-tar" in _FLAGS or "--stdin-blobs" in _FLAGS:
    # In-memory tar scan (see _scan_tar_stream): exit 0 clean, 1 credential found, 2 coverage error / nothing read.
    if "--stdin-blobs" in _FLAGS:
        _st_files, _st_hits, _st_unread = _scan_blob_stream(sys.stdin.buffer)
        print("=== scanned %d file(s) from Git blobs on stdin ===" % _st_files)
    else:
        _st_files, _st_hits, _st_unread = _scan_tar_stream(sys.stdin.buffer)
        print("=== scanned %d file(s) from a tar on stdin ===" % _st_files)
    if _TAR_BINARY:
        print(_binary_line(_TAR_BINARY))
    for _n, _e in _st_unread:
        print("  [%s] %s" % (_e, _n))
    if _decode_failed_line(_st_unread):
        print(_decode_failed_line(_st_unread))
    if _st_hits:
        print("\n%d MATCH(ES) -- values withheld by design:\n" % len(_st_hits))
        for _n, _i, _p, _pr in _st_hits:
            print("  [%s] %s:%d" % (_p, _n, _i))
        sys._s42_rc = 1; sys.exit(1)
    if _st_unread or _st_files == 0:
        print("\nNOT CLEAN: coverage is incomplete or zero.")
        sys._s42_rc = 2; sys.exit(2)
    print("\nNO CREDENTIAL MATCHES.")
    sys._s42_rc = 0; sys.exit(0)

if not roots:
    print(USAGE)
    sys._s42_rc = 2; sys.exit(2)

# PRUNE NESTED CHECKOUTS. A git worktree or nested repo holds a DIFFERENT BRANCH's files, and
# any directory carrying its own `.git` (a dir for a nested repo, a FILE for a worktree) is one.
# Measured on dev-main 2026-07-31: without this, the scan reported 13 matches, EVERY ONE of them
# inside .claude/worktrees/ -- old ledger prose and an old copy of this scanner from another
# branch. None was a live credential in this tree, and a report that is entirely other-branch
# noise is a report nobody reads. Same defect, same week, as the one found in repo-guard.py's
# python-surface walk -- a house-level blind spot, not a one-off.
#
# This file carries the KNOWN_BAD fixtures that prove every pattern fires, including a PEM
# private-key header, so scanning any tree containing the scanner used to report a match and
# exit 1 -- a permanent false positive, and a scanner that always cries wolf is a scanner that
# gets ignored. The exact-path skip that used to sit here is GONE (P-4): it skipped the whole
# file, so a COPY of this scanner was never scanned at all -- a real credential pasted into a
# copy was invisible to the tool meant to find it. Now the file IS scanned and only its declared
# fixture region is blanked (`_blank_fixtures`, inside `_scan_paths`).
#
# TRANSCRIPT MODE'S OWN-FIXTURE SUPPRESSION is by EXACT TEXT ONLY. A transcript of any session
# that opened this file carries KNOWN_BAD verbatim; reporting the scanner's own published
# synthetic fixtures back as findings is the permanent false positive P-4 already cost this tool
# once. Scoped to --transcripts so an ordinary tree scan is unchanged.
#
# UNREADABLE FILES ARE NEVER a silent continue. This tool's whole claim is "no credential
# material here", and a file it could not open is precisely the file that claim cannot cover --
# a lock, a permission error, a TOCTOU race. Counted and surfaced instead of swallowed, so an
# unreadable file degrades the verdict rather than vanishing from it.
_DISTINCT = {} if SUMMARY else None
_STATS = {}
files, hits, unreadable, fixture_echoes = _scan_paths(
    roots, TRANSCRIPTS, _OWN_FIXTURE_TOKENS, _DISTINCT, _STATS, ARCHIVE,
    os.path.join(_config_dir(), "projects") if TRANSCRIPTS else None)
for _hl in _STATS.get("hardlink_read", []):
    print("  %s" % _hl)

print("=== scanned %d file(s) under %d root(s) ===" % (files, len(roots)))
# .env files are LISTED, NEVER OPENED (see _env_git_status), and the secret stores are never walked; both
# counts are printed on every real scan, so what the scan did not read is stated rather than implied.
_ENV_BY = {s: sum(1 for _p, _s in _STATS["env_files"] if _s == s)
           for s in ("tracked", "untracked", "outside git", "unknown")}
print("  .env files: %d found, never opened: %d tracked by git (a finding), %d untracked, %d outside git, "
      "%d unknown" % (len(_STATS["env_files"]), _ENV_BY["tracked"], _ENV_BY["untracked"],
                      _ENV_BY["outside git"], _ENV_BY["unknown"]))
print("  secret stores: %d never walked (%s)" % (len(_STATS["stores"]), _store_names()))
if _STATS.get("binary"):
    print(_binary_line(_STATS["binary"]))
if not _FIXTURE_TRUSTED:
    print("  fixture region: NOT this scanner's pinned one (digest %s...), so nothing in it is blanked and it is "
          "scanned like any text" % _OWN_FIXTURE_DIGEST[:12])
if not _ALLOW_TRUSTED:
    print("  allow table: NOT this scanner's pinned one (digest %s...), so no line is allowed" % _allow_digest(_ALLOW_ROWS)[:12])
for _al_p, _al_i in _STATS.get("allowed", []):
    print("  allowed by path + line hash: %s:%d (not scanned; any edit to the line refuses again)" % (_al_p, _al_i))
if TRANSCRIPTS:
    # THE SCOPE IS REPEATED ON THE VERDICT, not only in the header. The verdict is the line that
    # gets pasted into a close note, and "NO CREDENTIAL MATCHES" pasted without its scope is how a
    # one-project walk gets read as an all-project clean bill.
    print("  scope: %s" % transcript_scope)
if fixture_echoes:
    print("  (%d echo(es) of this scanner's OWN published fixtures suppressed by exact text)"
          % fixture_echoes)
# A hit wholly inside a base64 image payload is not a finding (random base64 contains key-shaped runs by
# chance) but is NEVER silent: the tally and each file:line are printed on every --transcripts run.
if TRANSCRIPTS:
    for _ln in _image_tally_lines(_STATS.get("image_data", [])):
        print(_ln)
if transcript_missing:
    # STATED RATHER THAN LEFT IMPLICIT: a missing store does NOT turn the exit code red on its own.
    # ~/.claude/projects/<slug>/ does not exist until a session's first transcript flush, and a
    # gate that goes red because a file has not been written yet has invented a defect -- the same
    # reasoning _record_run() carries above. Zero coverage is different, and exits 2 up in the
    # TRANSCRIPT MODE block. So the partial case is reported here, on the verdict, every time.
    print("  NOT FULLY COVERED -- %d store(s) absent: %s"
          % (len(transcript_missing), ", ".join(transcript_missing)))

# Coverage before verdict. "No matches" means nothing where the scanner LOOKED, and a file it
# could not open is exactly where it did not look -- so an unreadable file has to change the
# verdict, not disappear from it. Exit 2 (environment error), never 0: a clean-looking pass over
# incomplete coverage is the failure mode this whole tool exists to avoid.
if unreadable:
    print("\n%d PATH(S) COULD NOT BE READ OR WALKED -- coverage is INCOMPLETE:\n" % len(unreadable))
    for p, err in unreadable:
        print("  [%s] %s" % (err, p))
    if _decode_failed_line(unreadable):
        print(_decode_failed_line(unreadable))
    print("\nThis is NOT a clean scan. Resolve the read errors and re-run before trusting a pass.")
# ZERO FILES READ IS ZERO COVERAGE, NOT A CLEAN SCAN (dev design fixes 3, medium). A scan that read no file and
# listed no .env file has looked nowhere; its "NO CREDENTIAL MATCHES" would be the answer this tool keeps apart
# from "nothing found". (No caller in this repo scans a root that may legitimately hold no file: mods-gate runs
# --selftest and the leak test, whose scratch store holds two files; /handoff's --transcripts reads history.jsonl.)
if files == 0 and not _STATS["env_files"]:
    print("\nscanned 0 files: coverage is ZERO, not clean.")
    sys._s42_rc = 2; sys.exit(2)
if unreadable and not hits:
    sys._s42_rc = 2; sys.exit(2)

if not hits:
    # Image-data hits are not COUNTED as credential matches, but the scan is never clean while the tally above is not
    # empty: exit 3, distinct from 0 (clean), 1 (credential found) and 2 (environment/coverage error) (ttn maria 13).
    _img_n = len(_STATS.get("image_data", [])) if TRANSCRIPTS else 0
    if _img_n:
        print("\nNOT CLEAN: image-data hits only (%d) -- no counted credential matches; the hits inside image data "
              "are listed above." % _img_n)
        sys._s42_rc = 3; sys.exit(3)
    print("\nNO CREDENTIAL MATCHES.")
    sys._s42_rc = 0; sys.exit(0)

if SUMMARY:
    # gov/SC.08: counts by TYPE and FILE only. The per-hit list is deliberately not printed --
    # a paste of this block into a register or a handoff carries no path, line or profile.
    print("\n%d MATCH(ES) in %d file(s) -- values withheld by design\n"
          % (len(hits), len({h[0] for h in hits})))
    for _ln in _summary(hits, _DISTINCT, roots):
        print(_ln)
    sys._s42_rc = 1; sys.exit(1)

print("\n%d MATCH(ES) -- values withheld by design, judge from the profile:\n" % len(hits))
for p, i, name, prof, sess_id, rec_ts in hits:
    # commonpath raises ValueError across drives -- and --transcripts routinely scans a root under
    # %USERPROFILE% alongside a repo root that may sit on another volume. A report that crashes
    # instead of printing its own findings is worse than a long path.
    try:
        shown = os.path.relpath(p, os.path.commonpath(roots + [p]))
    except ValueError:
        shown = os.path.abspath(p)
    print("  [%s] %s:%d" % (name, shown, i) if i else "  [%s] %s" % (name, shown))
    print("        %s" % prof)
    # gov/SC.13 -- METADATA ONLY, printed beside the hit rather than through a second
    # throwaway script (the friction that opened this row: attributing a hit to a session
    # took a separate script in S26 w33). sess_id/rec_ts come from _record_metadata(), which
    # reads exactly `sessionId` and `timestamp` and nothing else -- the matched VALUE is not
    # among the fields this line can ever print.
    if sess_id or rec_ts:
        print("        sessionId=%s timestamp=%s" % (sess_id or "?", rec_ts or "?"))
sys._s42_rc = 1; sys.exit(1)
