# Security

## Reporting

Report vulnerabilities privately to the repository owner. Do not open a public
issue containing a working bypass of Guard, relay trust, or session fencing.

## Current security state

CP-008 is a laboratory checkpoint.

- No production cryptography is implemented in this repository.
- Laboratory QUIC and the hybrid TCP session use rustls and aws-lc. aws-lc
  contains C and assembly. QUIC Initial packets use AES-128-GCM as required
  by RFC 9001. That suite is not offered in the handshake. This is not ANP.
- One optional SSDB process was probed, including a SIGKILL after a call
  had returned. That probe is not an engine qualification and not a
  torn-write claim.
- The laboratory peer is cleartext. `LaboratoryPermit` is the only gate, and
  it is an API token in the type system, not a credential.
- The inspection API refuses a non-loopback bind and still accepts any local
  caller. It is not an authenticated control plane.
- Stream reflection copies bytes. It is not execution and it is not a grant.
- AMF Guard is the authorization implementation. This repository vendors none
  of its source.
- `Runtime::production()` fails closed.
- ANP release gates are not flipped by anything in this repository.
- Dependencies are pinned by `Cargo.lock` and by the AMF git revision
  `a71d5aa57d01c752aba6074050e9cb1c13415643`.

## Not security claims

Passing `sh scripts/verify.sh` does not mean the system is safe to deploy.
It means the tests in this workspace passed on that machine.
