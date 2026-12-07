# Latest checkpoint

**CP-002** — 2026-12-07

Laboratory composition runtime on Linux x86_64. Not qualified. Not production.

## Evidence

`sh scripts/verify.sh` is the local gate. The test run recorded for this
checkpoint is `evidence/CP-002-test.txt` after that command finishes.

Still true from CP-001: single-host process pair echoes `ping`, then result
code 9 on replay. Hybrid-required hello is rejected.

New in this checkpoint, all in-process or on `127.0.0.1`:

- Two logical streams on one laboratory TCP connection.
- Relay failover that stays inside one application.
- Loopback inspection API: fresh policy, then denial after the link drops.
- Non-loopback bind refused.

## Milestone rollup

See `registers/milestones.json`. Nothing there has `qualified: true`.
Section 17 two-host acceptance is `registers/acceptance.json` `"satisfied": false`.

## Next gap, in order

1. Link canonical ANP only behind its release gate. `anp-core` at `d1d754c1`
   depends on `aws-lc-rs` (`ANP_READY` is false). Do not invent a second ANP
   or a homemade hybrid handshake.
2. Wire reviewed rustls/aws-lc `X25519MLKEM768` where a C toolchain can build
   it. Keep laboratory cleartext refused when hybrid is mandatory.
3. Run `DurableGuard::open_ssdb` against a real engine. Do not add another database.
4. Only then attempt two independently configured hosts.

## Owner-requested requirement — M14 (2026-12-07)

**Multi-MCP Connector Manager is mandatory.** See M14 in `registers/milestones.json`. Mini Horizon must compose the canonical AMF gateway and support many independent inbound clients and outbound MCP servers per application/tenant, including newly registered conforming endpoints that are not hardcoded. No singleton connector, shared bearer, or discovery-as-authorization. Terminal owns Ship policy and UI; Mini Horizon owns reusable connector lifecycle and SDK, and AMF owns guarded MCP dispatch.

Prioritize M14 gateway/registry work alongside M05 and M07 because independent development access is urgent. Start with local concurrent connector and denial tests, then authenticated remote MCP acceptance and live SSDB. Remote file/command capability still requires qualified ANP, ZERO, destination Guard and exact application authority; do not expose the cleartext laboratory listener or bypass any existing gate. The earlier dependency order for production qualification remains in force.

Next developer: acknowledge M14 in the next checkpoint, report implemented versus open subrequirements and attach actual test evidence. This is a requirements-only update: CP-002 evidence, qualification flags and two-host acceptance remain unchanged.

## M14-A — multi-connector lifecycle candidate (2026-12-07)

Owner requirement acknowledged. `mh-sdk::mcp_connectors` now defines separate application/tenant/connector keys, inbound or outbound registration (outbound endpoint references are opaque, not URLs), bounded per-connector session state, explicit disable/disconnect/revoke/rotate, credential and session expiry, and revision/digest-scoped tool catalogue approvals. The laboratory SDK constructs a 128-connector directory; a caller can construct a directory with a different bounded limit. Session handles cannot cross directory instances. The registry is trusted embedding-process state, not an authenticator, destination Guard, transport, or execution API. No network listener or credentials are provisioned.

Eight focused regressions are present for four simultaneous logical registrations, namespace isolation, independent lifecycle, session quota/expiry, discovery versus approval, duplicate catalogue handling, runtime-handle isolation and bounded capacity. Source was formatted; standalone compilation on Server Lab is not yet verified (severe disk I/O pressure). Full workspace verification, canonical AMF gateway and outbound MCP client wiring, Auth, live SSDB, authenticated TLS and two-host acceptance remain open. No production activation, no change to CP-002 evidence or existing acceptance gates.

Continue on `development/m14-multi-mcp` from this candidate. First qualify these regressions and the SDK composition, then bind the manager to canonical AMF descriptors and Guard through trusted adapters. Do not treat lifecycle checks or a connector's discovery catalogue as operation authority.

## M14-B — canonical AMF protocol view candidate

The original M14-A standalone run completed with 8/8 passing regression tests. A reduced CP-002 SDK dependency composition (excluding the AMF and network process crates) logged 37 passing unit tests, zero failures; the complete doc-test run was not yet confirmed. These results apply to the prior M14-A source, not this new adapter.

M14-B imports canonical `amf_core::mcp_gateway` and its JSON digest helper. Each staged connector catalogue validates descriptors through AMF, records exact descriptor digests, and builds a stateless approved-tool-only view. An inert prepared call is private, bound to its original connector, session and revision, and must pass fresh lifecycle/approval checks before being handed to a separate guarded dispatcher. No transport, credential issuance, invocation authorization, or execution is introduced. A stale empty catalogue is rejected. Four new gateway tests are written; the reviewed source is not yet compiled. The earlier local AMF probe is still compiling a different, pre-review revision. Update the lock for the two existing dependencies; full locked workspace verification remains mandatory.

No changes to production or the canonical acceptance gates.

## M14-C — bulk connector consent and reconnect candidate

The implementation adds per-connector outbound reconnect delay (1–60 seconds), explicit transport failure/session closure and successful-handshake reset, session equality that includes directory identity, and individual descriptor approval withdrawal. Each actual consent change advances an epoch; old prepared calls cannot be revived by approving the same descriptor again. All changes are local lifecycle checks, never execution permission. The canonical AMF adapter is retained; no retry of an uncertain tool call is added. Three new regressions are staged, not yet run. See `registers/bulk-test-queue.json` for the deferred batch checks. No live endpoint, credential issuance, SSDB or qualification change.

## M14-D — guarded dispatch composition candidate

The local sandbox source connects an inert prepared AMF call to the concrete canonical GuardedMcpHttpExecutor rather than a generic execution callback. A trusted provider must authenticate the current canonical principal and connector credential revision; its app-router, tenant and caller must exactly match the connector key. Check inbound direction, call scope, token expiry, connector session and current tool consent before dispatch. After the executor returns, independently reauthenticate and recheck all lifecycle state before disclosing the result. A failed executor or changed authority after dispatch yields an unconfirmed outcome, never automatic retry. The lifecycle mutex is not held during dispatch; AMF destination authority must independently enforce current policy at effect time. No actual Auth provider, HTTP listener, endpoint activation, credential issuance, ZERO or production claim. Two focused identity tests are written. Full compile and integration tests remain in the deferred queue.

## Parallel batch — MCP discovery disclosure authority (2026-12-07)

Candidate revalidates the independently authenticated principal and credential revision after catalogue preparation, without holding the connector directory mutex during the authority call. Rebuilds the approved view under the current directory and rejects changes, expired credentials or sessions before disclosure. No execution path or production gate is changed. Deferred regression MH-P01 is recorded in the bulk test queue; compilation and tests are pending at publication.
