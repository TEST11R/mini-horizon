# M14 — multi-MCP connector manager

## M14-A: local lifecycle candidate

This module is embedded in the laboratory SDK. It is not a public MCP server, network client, authenticator or execution engine. Registration and catalogue approval methods are trusted internal calls, not untrusted request handlers. The manager stores no bearer secrets and issues no credentials. Credential versions and current time must be supplied by a trusted authentication/policy adapter.

Keys are tuples of application, tenant and connector, not concatenated strings or provider names. Multiple inbound and outbound records may be active together. Outbound endpoint references identify future reviewed endpoint configurations; they do not authorize DNS, URL resolution or arbitrary network connections. Sessions have bounded lifetimes and quotas and are confined to their issuing in-memory directory. Rotation, disable and revocation invalidate sessions; rotation and disable clear tool approval. A catalogue revision change invalidates approvals; discovery never confers execution permission. The SDK default permits 128 connector records and the standalone directory accepts a configured limit of 1 through 4096. Each connector allows at most 256 concurrent logical session records and 256 tool offers. These are conservative laboratory limits, not pricing limits.

## Remaining implementation

1. Qualify local unit tests and SDK composition. Test concurrent clients through a serialized service boundary, rather than claiming the in-memory state is a network session pool.
2. Bind canonical AMF MCP gateway, descriptors and Guard. Inject Arcum Auth identity verification and exact operation approval; retain destination revalidation. No alternate authorization engine.
3. Implement outbound MCP client lifecycle and discovery with reviewed endpoint resolution, network policy, TLS, credential custody, cancellation and protocol negotiation. No implicit authorization from untrusted metadata.
4. Persist registry and approval state through live SSDB; verify crash/restart, revisions and revocation. Add bounded audit, per-connector operation quotas and reconnect policies.
5. Qualify authenticated remote inbound MCP clients and independent outbound endpoints. Remote ZERO operations require qualified ANP and destination authority. Terminal's Ship UI and business policy remain in Terminal V4.

See M14 in the milestone register. Production approval and two-host acceptance remain false.

## M14-B: AMF descriptor and protocol composition candidate

The SDK now references the pinned canonical AMF core crate directly. `ConnectorCatalogue::stage` validates descriptors and stages canonical descriptor digests; `prepare` constructs a stateless protocol view for approved tools only. `PreparedCall` is an inert private object bound to its originating connector, session and revision; `recheck` refuses a different session, expired/revoked session or stale catalogue. The returned protocol call is not permission to execute: trusted application policy, authentication, destination Guard, nonce and effect approval still must be enforced independently. This does not implement a remote inbound listener, outbound connection establishment, subscriptions, cancellation, or persistence. Four gateway regressions are written and unrun for the reviewed revision. Prior M14-A tests passed 8/8; reduced SDK unit composition logged 37/37. Full workspace verification is open.

## Connector lifecycle and catalogue limits

The local directory exposes the current status of an exact connector record to its trusted embedding. Status separates revocation, disablement and credential expiry and reports the count of unexpired logical sessions and any active reconnect delay. The embedding must authorize disclosure. Logical sessions describe directory state. Network health requires transport evidence.

Catalogue staging applies the existing 256-tool cap before canonical AMF validation and descriptor hashing. A rejected discovery leaves the previously accepted revision and its approvals intact. The bulk test queue tracks both regressions.

## Arcum Auth principal composition

`ArcumConnectorPrincipal` composes the pinned AMF Arcum Auth authenticator with a deployment-owned lookup of the credential revision bound to the verified token. Each dispatch boundary lookup authenticates the bearer again. Invalid tokens and missing or zero revisions fail closed. A deployment must supply the independent Arcum Auth verifier and exact token-to-revision binding. No Auth endpoint, network listener or Guard replacement is introduced by the adapter.

Inbound tool-call preparation can use the same authenticated connector boundary as guarded dispatch. It checks the current identity, tool-call scope, credential revision and inbound session before passing bytes to the canonical AMF gateway. The result is an inert prepared call. This entrypoint withholds discovery responses. The separate discovery entrypoint uses the canonical strict parser and requires AMF’s tools read scope for server discovery and tool listing.

The discovery boundary checks principal and logical-session expiry again immediately before returning catalogue metadata.

## CP-005 reconciliation

The embedded SDK's mutex-protected directory is the integration candidate for current-principal and canonical AMF dispatch composition. The upstream mh-mcp manager is retained as a separate in-process fixture with its historical evidence; it must not be exposed as a second execution authority. Remote bind and production gates stay closed. Consolidated local test MH-P02 is pending.

## Local stdio discovery candidate

`mh-sdk::mcp_local` consumes a trusted, already opened local byte stream bound to one outbound endpoint reference and credential/session revision. It performs bounded modern AMF server/discover and tools/list exchanges with exact response IDs and a total deadline, refuses incomplete/paginated catalogues, conservatively classifies discovered tools as potentially effectful, and stages descriptors through canonical AMF validation only after rechecking lifecycle. No URL resolver, process launcher, remote bind, tool execution or approval is introduced. Tests MH-P03 are pending.

A failed outbound discovery on a current, correctly provisioned stream closes its logical session and applies the existing per-connector reconnect delay. Revoked or rotated sessions cannot update the delay. Discovery remains separate from execution.
