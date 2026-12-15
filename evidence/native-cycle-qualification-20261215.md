# Native workflow qualification — 2026-12-15

Base revision: a5eb2fb015e12093a399510131782e67cc0356fe. The clean SDK test target and corrected fixture compiled with locked, offline dependencies and Rust 1.89. An explicitly authorized disposable native SSDB enrollment passed reads, compare-put and scan.

A fixture defect was observed: durable run creation consumed more than 30 seconds of the original 120-second worker grant before a 90-second reservation was requested. The runtime correctly refused that reservation. Durable submissions now finish before worker authorization, and reservation duration is bounded by the grant’s remaining lifetime. Credential lifetime, transport deadlines, authorization checks and replay behavior are unchanged.

The corrected native single-cycle test still failed: exit 101, one failed, 47 filtered, zero ignored. Run creation completed at 21.456 seconds, the pinned handshake took 0.135 seconds, and the application exchange ran from 31.197 to 66.175 seconds with canonical Timeout on both sides. The reservation failure is cleared; runtime completion is not established. The persistent cycle was not rerun after this failure, and the historical exit-124 cause remains unproven.

Next: diagnose and reduce native admission/dispatch work inside the bounded exchange; then qualify both native cycles. Persistent worker/MCP executable activation, cross-host execution, signed installation, restart, recovery, rollback and final Auth acceptance remain open. Full operational logs and source provenance remain in the authorized laboratory.
