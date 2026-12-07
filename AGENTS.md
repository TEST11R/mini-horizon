# Mini Horizon agent notes

This repository is the native Rust infrastructure workspace. It is not an
application UI and it does not contain Arcum Terminal business logic.

## Boundaries

- Do not copy source from `arcum-auth` (proprietary) or `arcum-terminal-v4`
  (`UNLICENSED`).
- Do not reimplement AMF Guard, SSDB, ZERO, or ANP.
- Link pinned upstream crates or write a narrow adapter.
- `MemoryKvStore` is an AMF test double. Do not describe it as SSDB.
- Laboratory TCP is cleartext. It must stay behind `LaboratoryPermit`.
- `Runtime::production()` stays refused until hybrid transport, ZERO, and live
  SSDB are actually qualified.
- Do not mark `registers/milestones.json` or `registers/acceptance.json` as
  qualified to make a checklist look finished.
- Do not add a GitHub Actions workflow as a substitute for a local `sh scripts/verify.sh` run.
- Do not claim a platform that was not executed in that run.

## Checks

```sh
sh scripts/verify.sh
```

Record the command output under `evidence/` when a checkpoint changes status.
