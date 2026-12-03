# Working in Everything Claude Needs

Project ID `everything-claude-needs` · Everything Claude Needs is gitlikenaruto's audited fork of affaan-m/ECC (Everything Claude Code, a Claude Code plugin), not adopted wholesale: only its React rule pack was taken. · internal

- Start at [the docs index](docs/index.md). Use [the operator link](docs/owner.md) for the operating view.
- From the repo root, run `py -3 tools/repo.py list`. If Python is unavailable, open [the action list](docs/actions.md).
- Verify the checkout with `py -3 tools/repo.py check --offline`. Run the registered action for this task.
- Before editing, read the [applicable rules](docs/rules/index.md) and [active acceptance cases](docs/acceptance/index.md).
- Find related skills, agents, mods and sister projects in [the catalog](docs/reference/catalog.md).
- Use [the records guide](docs/records.md) for boards, handoffs, owner inputs and jobs.
- Board source `board/board.json` · [generated board](<board/board.html>).
- From the repo root, generate with `tools/board.py generate` and check with `tools/board.py check`.
- Work from the active PR line. Refresh the head and check projected PR size before pushing.
- Agents never write either Claude setup’s settings files. Hook and mod activation belongs to the owner console.
- Keep secret values in their designated files. Use only approved location references in docs and records.
- Client shipments, destructive changes and external sends follow the existing owner authorization rules.

## First-action rules for this project

- Project essentials: This is a vendored fork of affaan-m/ECC, so upstream plugin content is otherwise unchanged; read ops/local-instructions.md first, which keeps upstream's former AGENTS.md and CLAUDE.md verbatim (prompt defense baseline, test commands, architecture, contributing and skills table), and run the registered verify action (`py -3 tools/repo.py run verify`) before and after a change.
- Shared contract rules are pinned at Dev contract commit `f936d008c7e1`. Read [the baseline index](ops/standard/BASELINE.md) before acting; the full commit and file digests are in `ops/standard.lock.json`.
- Repo-specific exceptions: [local instructions](ops/local-instructions.md).
