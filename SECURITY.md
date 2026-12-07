# Security

## Reporting

Report vulnerabilities privately to the repository owner. Do not open a public
issue containing a working bypass of Guard, relay trust, or session fencing.

## Current security state

CP-002 is a laboratory checkpoint.

- No production cryptography is implemented in this repository.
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
