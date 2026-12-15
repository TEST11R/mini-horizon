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

## Required multi-MCP work (M14)

Read M14 in `registers/milestones.json` before extending MCP or agent lifecycle. Support multiple independent inbound clients and dynamically registered outbound MCP servers per application/tenant; no singleton connector. Compose canonical AMF, keep authorization independent of discovery and use scoped identities, credentials and lifecycle controls. Acknowledge this requirement in the next checkpoint and preserve all production gates. Application UI and Ship business policy remain outside Mini Horizon.

## Bulk parallel development (owner workflow)

- Work in isolated branches and isolated build directories; use the local sandbox for source preparation and fast checks wherever its dependencies are available. Use the authorized VPS laboratory for native builds when the sandbox lacks Rust or source/dependency access.
- Implement code in coherent batches across the two projects. Compile/run the implementation and fix concrete build failures before describing it as runnable; do not stop after each file for a full regression suite.
- For every implementation write, add an explicit pending check or prerequisite to `registers/bulk-test-queue.json`. Group expensive regression and qualification tests at the end of the batch. Carry unresolved checks forward with their exact source revision, command, environment and evidence status.
- Preserve all existing acceptance criteria. Deferred does not mean passed, and no unqualified change is a production release. Never disable security, bypass native authority or expose a laboratory transport to make a feature appear complete.
- Keep branch publication non-forced and verify the expected head; report compile failures, unrun tests and deployment state separately.

## Continuation evidence rule (owner request)

End every development session with a self-contained builder prompt for both Mini Horizon and Terminal V4: current branch heads and implementation revisions, actual commands and exit records, ignored tests, concrete blockers, preserved workspaces, and the next unfinished implementation tasks. Re-read current heads and logs before continuing. Never infer production readiness from a source commit, mocked test or a gateway job status.
