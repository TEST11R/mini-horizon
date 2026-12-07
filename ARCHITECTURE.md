# Architecture

CP-004 status: composition runtime, laboratory link, loopback inspection,
and an authenticated sidecar socket. Not a qualified network plane.

```text
application
    |
    v
mh-sdk  (embedded / sidecar / federated mode flag)
    |
    +-- mh-profile   negotiate; refuse downgrade; hybrid handshake unwired
    +-- mh-session   generation, heartbeat priority, quotas, backoff, reconnect schedule
    +-- mh-relay     enrollment, explicit trust, in-app failover
    +-- mh-agent     credentials and capability intersection
    +-- mh-workload  local leases; off-box dispatch refused
    +-- mh-central   fresh policy or fail closed; peer membership; loopback inspection HTTP
    +-- mh-sidecar   authenticated loopback; execute opcode refused
    +-- mh-effect    filesystem and command stay closed
    +-- mh-amf       calls AMF DurableGuard and ServiceCatalogue
    +-- mh-mcp       in-process connectors; remote bind refused
    +-- mh-link      laboratory TCP only, explicit permit, logical streams
    +-- mh-release   unsigned manifests rejected
    +-- mh-host      section 17 helper stays false
    +-- mh-product   Terminal V4 attach refused
    |
    +-- mh-anp       inspection record; canonical ANP is not linked
    +-- mh-zero      records that ZERO does not grant execution
    +-- mh-ssdb      records that the engine was not qualified
```

## Planes

| Plane | CP-004 relationship |
| --- | --- |
| ANP | Not linked. `ReleaseGate::ANP_READY` at `d1d754c1` is false. The QUIC adapter exists upstream and depends on aws-lc. |
| AMF | Git dependency. Guard authorize/revoke/insert are upstream functions. |
| SSDB | Client types are reachable through `amf-storage`. No engine process. |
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

## Transport

The mandatory target profile is TLS 1.3 with `X25519MLKEM768` and
`AES-256-GCM`, then an Ed25519 + ML-DSA-65 identity profile once a reviewed
construction exists. CP-004 does not implement that handshake and does not
select a classical substitute.

`LaboratoryLoopback` exists only when the caller both clears mandatory hybrid
and presents `LaboratoryPermit`. Production negotiation cannot reach it.
Remote MCP cannot select the laboratory socket.

## Deployment

| Mode | CP-004 |
| --- | --- |
| Embedded | `Runtime::laboratory(DeploymentMode::Embedded)`. No sidecar socket. |
| Sidecar | Authenticated loopback status socket. Not a production daemon. |
| Federated | Central records exist in memory. Loopback inspection HTTP only. Not a distributed control service. |

Standalone local relay decisions do not call Central. Operations that ask for
fresh central policy fail closed without it.