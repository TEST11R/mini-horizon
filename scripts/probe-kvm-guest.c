/* Operator-visible hardware capability probe. Fixed inert guest; no kernel
 * policy changes, network, external guest image, or production authority. */
#include <errno.h>
#include <fcntl.h>
#include <linux/kvm.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

int main(void) {
    int kvm = -1, vm = -1, vcpu = -1, rc = 1;
    void *memory = MAP_FAILED;
    struct kvm_run *run = MAP_FAILED;
    int run_size = 0;
    const unsigned char program[] = {0xb0, 0x2a, 0xe6, 0x10, 0xf4};
    kvm = open("/dev/kvm", O_RDWR | O_CLOEXEC);
    if (kvm < 0) { perror("open /dev/kvm"); goto done; }
    if (ioctl(kvm, KVM_GET_API_VERSION, 0) != KVM_API_VERSION) {
        fputs("KVM API mismatch\n", stderr); goto done;
    }
    vm = ioctl(kvm, KVM_CREATE_VM, 0);
    if (vm < 0) { perror("create VM"); goto done; }
    memory = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (memory == MAP_FAILED) { perror("guest memory"); goto done; }
    memcpy(memory, program, sizeof(program));
    struct kvm_userspace_memory_region region = {
        .slot = 0, .guest_phys_addr = 0, .memory_size = 4096,
        .userspace_addr = (uintptr_t)memory
    };
    if (ioctl(vm, KVM_SET_USER_MEMORY_REGION, &region) < 0) {
        perror("guest memory registration"); goto done;
    }
    vcpu = ioctl(vm, KVM_CREATE_VCPU, 0);
    if (vcpu < 0) { perror("create vCPU"); goto done; }
    run_size = ioctl(kvm, KVM_GET_VCPU_MMAP_SIZE, 0);
    if (run_size < (int)sizeof(*run)) { fputs("invalid vCPU map size\n", stderr); goto done; }
    run = mmap(NULL, (size_t)run_size, PROT_READ | PROT_WRITE, MAP_SHARED, vcpu, 0);
    if (run == MAP_FAILED) { perror("map vCPU"); goto done; }
    struct kvm_sregs sregs;
    if (ioctl(vcpu, KVM_GET_SREGS, &sregs) < 0) { perror("get sregs"); goto done; }
    sregs.cs.base = 0; sregs.cs.selector = 0;
    if (ioctl(vcpu, KVM_SET_SREGS, &sregs) < 0) { perror("set sregs"); goto done; }
    struct kvm_regs regs = { .rip = 0, .rflags = 2 };
    if (ioctl(vcpu, KVM_SET_REGS, &regs) < 0) { perror("set regs"); goto done; }
    int observed = 0;
    alarm(5);
    for (int i = 0; i < 8; ++i) {
        if (ioctl(vcpu, KVM_RUN, 0) < 0) { perror("run vCPU"); goto done; }
        if (run->exit_reason == KVM_EXIT_IO && !observed &&
            run->io.direction == KVM_EXIT_IO_OUT && run->io.port == 0x10 &&
            run->io.size == 1 && run->io.count == 1 &&
            run->io.data_offset < (uint64_t)run_size &&
            *((unsigned char *)run + run->io.data_offset) == 0x2a) {
            observed = 1;
        } else if (run->exit_reason == KVM_EXIT_HLT && observed) {
            puts("PASS: fixed disposable KVM guest emitted expected byte and halted");
            rc = 0; break;
        } else {
            fprintf(stderr, "unexpected KVM exit %u\n", run->exit_reason); break;
        }
    }
done:
    alarm(0);
    if (run != MAP_FAILED) munmap(run, (size_t)run_size);
    if (vcpu >= 0) close(vcpu);
    if (vm >= 0) close(vm);
    if (memory != MAP_FAILED) munmap(memory, 4096);
    if (kvm >= 0) close(kvm);
    return rc;
}
