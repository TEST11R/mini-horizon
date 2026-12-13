# Architecture

CP-012 status: composition runtime, laboratory link, laboratory QUIC, hybrid
TLS used by horizon-mcp, in-process canonical ANP draft control that stops
before an unreviewed proof, an AMF workflow plan that is not executed,
generation-fenced central policy and relay offers, one optional SSDB process,
ML-DSA-65 release signatures, loopback inspection, and an authenticated
sidecar socket. Not a qualified network plane. `ANP_READY` is false, so no
ANP transport is open.

```text
application
    |
    v
mh-sdk  (embedded / sidecar / federated mode flag)
    |
    +-- mh-profile   negotiate; naming hybrid is still HybridUnwired
    +-- mh-hybrid    rustls/aws-lc; horizon-mcp uses it; not ANP
    +-- mh-quic      laboratory QUIC on one loopback; not ANP
    +-- mh-session   generation, heartbeat priority, quotas, backoff, reconnect schedule, stale-heartbeat close
    +-- mh-relay     enrollment and offer generations, explicit trust, in-app reserve
    +-- mh-agent     credentials, tenant-scoped groups, audited leave, step spend
    +-- mh-workload  local leases; cancel cascades to blocked dependents; off-box refused
    +-- mh-central   fresh policy or fail closed; older revisions rejected; service digests are not grants
    +-- mh-sidecar   authenticated loopback; execute opcode refused
    +-- mh-effect    filesystem and command stay closed
    +-- mh-amf       calls AMF DurableGuard, ServiceCatalogue, and WorkflowPlanner
    +-- mh-mcp       in-process connectors; optional SSDB snapshot; horizon-mcp can reload it; remote bind refused
    +-- mh-link      laboratory TCP only, explicit permit, logical streams
    +-- mh-release   aws-lc ML-DSA-65 artifacts; unsigned manifests still rejected
    +-- mh-host      section 17 helper stays false
    +-- mh-product   Terminal V4 attach refused
    |
    +-- mh-anp       anp-core draft control in process; ANP_READY is false; no transport
    +-- mh-zero      records that ZERO does not grant execution
    +-- mh-ssdb      records that the engine was not qualified
```

## Planes

| Plane | CP-005 relationship |
| --- | --- |
| Hybrid TLS | One loopback rustls/aws-lc session. Not wired into `mh-link` or ANP. |
| ANP | `anp-core` at `de26dfab` is linked. Draft control frames are exchanged in process and stop before an unreviewed proof. `ReleaseGate::ANP_READY` is false. `anp-transport-quic` is linked through configured listen and dial entry points guarded by upstream readiness and identity review. `mh-quic` is laboratory QUIC, not ANP. |
| AMF | Git dependency. Guard authorize/revoke/insert are upstream functions. |
| SSDB | Client types are reachable through `amf-storage`. One optional engine process was probed. Not qualified. |
| ZERO | Adapter trait only. `destination_permit` is false. `admit` denies every class. |
| Auth | Not imported. Proprietary. |
| Terminal V4 | Attach refuses. Source not imported. |

## Authority

- A catalogue record is metadata.
- A relay route is not a grant.
- A peer registration is not a grant.
- A workflow ticket intersects agent capabilities. It does not union them.
- Central placement does not itself authorize execution.
- Loss of Central Horizon returns `Unavailable` or `Stale`. The last policy is
  not treated as fresh.
- Transport connectivity on the laboratory socket does not skip `DurableGuard`.
- A sidecar token is not a remote execution permit.
- Linking `anp-core` does not open a data plane while `ANP_READY` is false.

## Transport

The mandatory target profile is TLS 1.3 with `X25519MLKEM768` and
`AES-256-GCM`, then an Ed25519 + ML-DSA-65 identity profile once a reviewed
construction exists. CP-005 can complete the TLS half on one loopback socket.
It does not select a classical substitute, and it does not attach that
socket to the laboratory listener or to ANP. ML-DSA is not implemented.

`LaboratoryLoopback` exists only when the caller both clears mandatory hybrid
and presents `LaboratoryPermit`. Production negotiation cannot reach it.
Remote MCP cannot select the laboratory socket.

## Deployment

| Mode | CP-005 |
| --- | --- |
| Embedded | `Runtime::laboratory(DeploymentMode::Embedded)`. No sidecar socket. |
| Sidecar | Authenticated loopback status socket. Not a production daemon. |
| Federated | Central records exist in memory. Loopback inspection HTTP only. Not a distributed control service. |

Standalone local relay decisions do not call Central. Operations that ask for
fresh central policy fail closed without it.
