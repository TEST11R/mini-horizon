# Operator-visible KVM guest capability check

On an authorized Linux x86_64 development host with access to `/dev/kvm`, compile and run the fixed disposable guest probe:

```sh
cc -std=c11 -D_GNU_SOURCE -Wall -Wextra -Werror -O2 scripts/probe-kvm-guest.c -o /path/to/private-lab/probe-kvm-guest
/path/to/private-lab/probe-kvm-guest
```

The guest writes a fixed byte to a virtual I/O port and halts. It does not boot a guest OS, use a network, modify kernel policy, hide a workload, install a service or grant destination execution. It releases all VM handles on exit. A positive result is a hardware execution prerequisite, not evidence of confidential computing, isolation against host administrators, or ZERO qualification.

Native result on srv22075: `PASS: fixed disposable KVM guest emitted expected byte and halted`. The independent production gate remains closed.
