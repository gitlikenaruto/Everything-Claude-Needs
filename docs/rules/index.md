# Rules

- Shared rules for every repo: the pinned [baseline index](../../ops/standard/BASELINE.md). Its digests are in
  `ops/standard.lock.json`.
- Rules specific to this repo: [local instructions](../../ops/local-instructions.md).
- Acceptance behavior: [acceptance cases](../acceptance/index.md).

A local rule names its owner, scope, reason and removal condition. It may not relax a protected acceptance case or the
shipment and external-send boundary.

Original instruction text moved out of the entry files: [migration map](claude-migration.md).
