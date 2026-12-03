# Actions

The registered actions for `everything-claude-needs` come from `ops/actions.json`. List them with `py -3 tools/repo.py list`
and run one by id with `py -3 tools/repo.py run <id>`. Nothing runs through a shell.

| Action | Command | Effects | Success | Owner | Prerequisites |
| --- | --- | --- | --- | --- | --- |
| `verify` | `node tests/run-all.js` | local test run; reads the checkout, writes nothing outside it | exit code 0 | project-maintainer | node |
| `verify-python` | `python -m pytest tests/test_*.py -m not integration` | local test run; reads the checkout, writes nothing outside it | exit code 0 | project-maintainer | python3 |
| `check` | `python tools/repo.py check --offline` | read only | exit code 0 | project-maintainer | python3 |

## Runtime details

`py -3 tools/repo.py doctor --runtime` prints the resolved release and contract version. To add an action, add an
entry to `ops/actions.json` with its id, owner, prerequisites, working directory, command, arguments, effects and
success check, then update this page.
