# Threat model

CP-002 scope is the composition runtime, the laboratory fixture, and a
loopback inspection API. It is not a threat-model sign-off for a production
network.

## Assets

- Destination grants and one-use nonces (owned by AMF Guard).
- Session generation and peer revocation state.
- Relay trust pairs and enrollment freshness.
- Agent credential versions and capability sets.
- Workload leases and idempotency records.
- Central policy freshness.

## Out of scope for this checkpoint

- Network attackers against the laboratory socket. It is cleartext and bound
  only under an explicit permit. Do not expose it.
- Callers who can already open `127.0.0.1` on the inspection port. That API
  is not authenticated. Do not bind it on a shared host as if it were an
  admin plane.
- Side-channel resistance of a handshake that does not exist here.
- ZERO syscall mediation.
- SSDB durability. A SIGKILL after a returned call kept one nonce and one
  small snapshot. That is not a torn-write test and not a durability claim.
- Software-update authenticity. No release is signed.

## Assumptions

- Upstream AMF `DurableGuard::authorize` keeps its nonce consumption behavior
  at the pinned commit.
- The process that holds `LaboratoryGuard::memory` is the trust boundary for
  that test double. Memory is not durable and not shared across hosts.
- Callers do not treat `Runtime::laboratory` as production.

## Abuse cases covered by tests

| Case | Result in CP-001 |
| --- | --- |
| Mandatory hybrid offered only laboratory cleartext | `DowngradeRejected` |
| Stale session generation | Rejected |
| Cross-application relay | `CrossApplication` |
| Relay hop without a trust pair | `UntrustedHop` |
| Second use of an AMF nonce | `Denial::Replay` |
| Different tenant | `Denial::ScopeMismatch` |
| Revoked AMF grant | `Denial::Revoked` |
| Session peer revocation with a fresh grant | `SessionRevoked` before Guard |
| Workflow ticket lists `admin` the agent does not hold | Capability omitted |
| Complete a workload without a destination permit | `DestinationDenied` |
| Central link down with cached policy | `Unavailable` |
| Hybrid-required hello on laboratory TCP | `HelloReject` code 1 |
| Replay of the fixture echo | Result code 9 |

## Known gaps

- Laboratory invoke timestamps are peer-asserted. They are not an authenticated clock.
- Session revocation is process-local and is not an AMF grant.
- No downgrade protection can be claimed for a handshake that is unwired.
- No rate limit beyond the fixed stream, payload, and pool quotas.
- No audit log is durable.
