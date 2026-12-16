# Durable workflow result readiness

The persistent workflow service executes an exact locally assigned operation under the existing native AMF grants, caller/backend authorization, current worker generation and lease checks. It commits the durable outcome before opening the bounded ANP result stream.

The local owner supplies a live `GrantedWorkflowStep.ready` sender and waits for its receiver before requesting the result. Readiness coordinates retrieval; it does not grant execution authority, prove independent closure, or replace the final outcome. Queued work whose owner is gone is refused. Lost readiness or retrieval leaves the existing durable outcome for reconciliation; the service does not replay the operation on a new connection.

After the exact request arrives, the service reauthenticates caller, backend policy and worker before recording the scheduler report or disclosing bytes. Existing generation, expiry, per-chunk and retirement checks remain. ANP deadlines, enrollment/wake limits and durable sync requirements are unchanged.

The native lab qualification completed two operations on one persistent connection. Separate caller and worker revocation cases revoke after the owner observes durable completion, require an explicit authorization denial, retain the durable outcome, and refuse scheduler success/disclosure. These tests use authorized laboratory principal adapters and paired ANP identities. They do not qualify production Arcum Auth, independent process closure, real cross-host File Manager/PTY/MCP, ordinary executable activation or installers.

Exact published revision builds, deployment, restart/recovery and rollback remain separate acceptance requirements.
