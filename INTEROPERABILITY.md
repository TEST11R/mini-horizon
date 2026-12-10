# Interoperability

## Version

`mh_contracts::CONTRACT_VERSION` is `1`. `mh_profile::PROFILE_VERSION` is `1`.
Laboratory frames are an explicit non-interoperable fixture. They are not ANP
and they are not MCP.

## AMF

Invocation scopes use AMF's identifier, digest, nonce, expiry, and policy
revision rules. Stream payload order uses `amf_contracts::stream::StreamReceiver`.
Authorization uses `amf_guard::DurableGuard::authorize`, including one-use
nonce consumption on the SSDB backend path.

A published `ServiceCatalogue` record is not submitted to Guard.

`WorkflowPlanner::plan` is the canonical planner. Mini Horizon does not
start `workflow_runtime` or `workflow_dispatch`. A plan is not a grant.

## ANP

CP-010 builds canonical draft frames in process with `anp-core` at
`d1d754c1c2b9490b78da8b6db2d8d20629683f0c`. They are not written to a socket.
`mh_anp::binding()` stays `NotWired`. `open_data_plane` does not start
`anp-transport-quic`. A structural pin is not an identity proof.

## MCP

MCP remains an application protocol inside AMF. Mini Horizon does not carry
MCP on the laboratory frame. Tool discovery would not be execution even if a
later adapter calls AMF's gateway.

## Central Horizon

In-process records, plus a laboratory HTTP inspection API on loopback.
There is no federated wire format. Fresh policy is refuse-closed. There is
no stale-policy compatibility mode. The HTTP API is not authenticated.

## Identity

Human, service, workload, and agent are `IdentityKind` labels. Arcum Auth is
not connected. Credential version checks are local to `mh-agent`.

## Profiles

| Profile | Negotiated in CP-002 |
| --- | --- |
| `Tls13X25519Mlkem768Aes256Gcm` | No. `HybridUnwired` if named, `DowngradeRejected` if absent while mandatory. |
| `LaboratoryLoopback` | Only with `NegotiationPolicy::laboratory()` and `LaboratoryPermit`. |

No automatic downgrade path exists in `negotiate`.
