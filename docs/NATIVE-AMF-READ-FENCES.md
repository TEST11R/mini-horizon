# Canonical AMF native transaction read fences

Mini Horizon pins all four canonical AMF crates to `7de558f1e154516609ca80a6eebb870ed09536de`. The lockfile uses the same exact revision for the single shared native libssdb implementation. There are no local dependency patches or unrelated registry upgrades.

The adapter reuses an opaque native row version obtained during the same transaction's read. It binds that observation to the exact key and store instance. Native atomic commit still rejects stale versions, including changed-and-restored values, and rejects partial batch updates. Unconditional changes and foreign observations resolve fresh state. This does not cache authorization, relax SSDB enrollment, retry uncertain writes, or change ANP deadlines.

## Qualification

Canonical AMF: eight unit tests passed, the native transaction regression passed (one passed, zero ignored), and clippy passed with warnings denied. Locked offline Mini Horizon dependency inspection passed and resolved one canonical libssdb.

The unoptimized SDK test build passed. Its native single-cycle test failed: zero passed, one failed, zero ignored, 47 filtered; 59.76 seconds overall. The exchange phase took approximately 33.45 seconds and both endpoints reported canonical transport Timeout. Native connections decreased from 64 in the preceding profile to 53. That reduction does not qualify native worker execution.

An optimized exact-pin SDK test build and fresh native cycle are pending. The existing 15-second canonical exchange limit and lab authorization remain unchanged. Persistent multiple-operation qualification, ordinary executable worker/MCP startup, cross-host integration, signed deployment and final Auth qualification remain open. Production gates remain closed.
