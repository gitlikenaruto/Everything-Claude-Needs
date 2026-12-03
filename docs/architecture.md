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

## Dependencies and deployment

Dependencies are upstream's: `package.json` and `package-lock.json` for Node, `pyproject.toml` for Python, `ecc2/Cargo.toml`
for Rust. Upstream packages the plugin for npm (`package.json` "files") and as a Claude Code plugin
(`.claude-plugin/`). Deployment details for this fork are not recorded.
