# Worker-isolatie: gVisor vs Firecracker

| Klasse | Runtime | Waarom |
|---|---|---|
| Parser workers (PDF/CMS/DER, mail-parsing) | gVisor runsc systrap, network=none, ro rootfs, 0 caps | syscall-interceptie zonder KVM-afhankelijkheid, snelle start |
| Omni/agent workers (code-uitvoering) | Firecracker microVM, vsock-only, geen NIC, SMT uit, ro rootfs + tmpfs scratch | hardware-isolatie voor echt onvertrouwde code |
| rout-app / rout-admin | systemd unit + Landlock/seccomp/namespaces (geen VM) | vertrouwde eigen code, laagste latentie, strikte scheiding app/admin |

Beide runtimes: digest-gepinde images, geen netwerk behalve
expliciete vsock/UDS naar de parent, swap.max=0, io_uring denied,
hardened_malloc in de guest userspace waar native.
