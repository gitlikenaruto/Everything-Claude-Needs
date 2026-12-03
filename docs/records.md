# Records guide

Every record type has one home. This page only says where.

- Board: authored rows in `board/board.json`, generated page `board/board.html` (project `everything-claude-needs`; regenerate with `tools/board.py generate`).
- Handoffs: run `py -3 tools/repo.py where handoff`; the resolver names the canonical location.
- Codex tasks and briefs: `ledger/codex-tasks/` in TTN. Private task material never lives in this repo.
- Owner inputs and acceptance cases: see [the acceptance index](acceptance/index.md); owner words stay in TTN.
- Credentials: locations only, in [the secret locations page](security/locations.md).
