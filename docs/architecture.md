# Architecture of Everything Claude Needs

## Critical decisions

- **This repo is a fork, not a product we build.** `gitlikenaruto/Everything-Claude-Needs` is a fork of `affaan-m/ECC`
  (Everything Claude Code, a Claude Code plugin). It was audited and not adopted wholesale: only the React rule pack
  (`rules/react/` and the react skills) was taken. Upstream plugin content stays as upstream wrote it.
- **The AI 3.0 overlay adds routing and records only.** The overlay files are `MAP.md`, `AGENTS.md`, `CLAUDE.md`,
  `GEMINI.md`, `ops/`, `board/`, `tools/` and the overlay pages under `docs/` (index, owner, architecture, actions, records,
  rules, reference, security, acceptance) and `automation/`.
- **Upstream's own entry files were moved, not dropped.** The former `AGENTS.md` and `CLAUDE.md` are kept byte for byte in
  `ops/local-instructions.md`, mapped line by line in `docs/rules/claude-migration.md`. Upstream's `scripts/ci/catalog.js`
  reads its counts from root `AGENTS.md`, which is now the router: board row `ecn/2` holds that ruling.
- **Pull requests go to our own default branch (`main`), never to `affaan-m/ECC`.**
- **Who uses it.** No user is named in this repo. Its recorded purpose (`ops/project.json`) is an audited fork of `affaan-m/ECC`, not adopted wholesale: only its React rule pack was taken.

## Source layout

Product code keeps its native layout. Every folder has a one-line purpose in [MAP.md](../MAP.md); the main areas are:

- `agents/`, `commands/`, `skills/`, `rules/`, `hooks/`, `contexts/`: the plugin's content surfaces.
- `scripts/`: Node and shell utilities (installer, hooks, CI validators, Codex sync, release).
- `manifests/`, `schemas/`, `mcp-configs/`, `config/`: install manifests, JSON schemas and MCP catalog.
- `.agents/`, `.codex/`, `.cursor/`, `.kiro/`, `.opencode/`, `.claude/` and other dot folders: per-host packaging of the same
  content (Codex, Cursor, Kiro, OpenCode, Claude Code and more).
- `src/` and `ecc2/`: the Python LLM provider layer and the Rust ECC 2.0 control-plane scaffold.
- `tests/`: the Node test suite (`tests/run-all.js`) and the Python provider tests (`tests/test_*.py`).
- `docs/`: upstream guides, design notes, release notes and translations, plus the overlay pages listed above.

## Verification

The registered `verify` action runs `node tests/run-all.js`, the suite upstream's CI runs (`.github/workflows/ci.yml`, "Run
tests"). The registered `verify-python` action runs `python -m pytest tests/test_*.py -m "not integration"`, the Python
job in the same workflow. Run one with `py -3 tools/repo.py run verify`. Check the overlay with
`py -3 tools/repo.py check --offline`; check the map with `python tools/map-gen.py --repo . --check`.

If `verify`, `verify-python`, the overlay check or a CI guard fails, the change is not merged: fix it on the branch.

## Dependencies and deployment

Dependencies are upstream's: `package.json` and `package-lock.json` for Node, `pyproject.toml` for Python, `ecc2/Cargo.toml`
for Rust. Upstream packages the plugin for npm (`package.json` "files") and as a Claude Code plugin
(`.claude-plugin/`). Deployment details for this fork are not recorded.

## Security of this fork

- **Protected:** secret values, the private owner state in `/.ops-local/` (ignored), and whatever upstream code, hooks or workflows can reach when they are run.
- **Access:** anyone can read; changes go through pull requests to our own `main`, never to upstream.
- **Controls:** `security-scan.yml` (gitleaks, `.gitleaks.toml`) and `repo-guards.yml` run on pull requests and pushes to `main`.
- **Secrets:** none are kept in the repo; locations only, in [security/locations.md](security/locations.md).
- **Risks:** a secret committed to a public repo; upstream code, hooks or workflows run without being reviewed. The root `SECURITY.md` is upstream's and reports to upstream's maintainer.

## Code style

The fork follows upstream's configuration: `eslint.config.js`, `.prettierrc` and `.markdownlint.json`. Before adding a script, look in `scripts/lib/` and reuse what is there. Keep upstream files as upstream wrote them; our changes stay in the overlay files listed above, one purpose per pull request.
