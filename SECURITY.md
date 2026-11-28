# Security policy — CVE-2026-99362 (NFS2ROOT)

This repository is a **local, lab-only** proof of concept for
**CVE-2026-99362**, a pre-auth heap out-of-bounds write in the Linux kernel
`nfsd` NFSv4.1/4.2 reply cache. It is intended for defensive research, patch
validation, and testing in isolated QEMU VMs.

## Authorized use only

Use these tools only against systems you own or have explicit written
authorization to test. The PoCs refuse public IP addresses; do not bypass this
with proxies or port forwarders. Never run the RCE lab against third-party,
production, or shared hosts.

## Lab-only kernel

The instrumented kernel used by the RCE demo is intentionally not hardened:

- KASLR (`nokaslr`) and `rodata=off`;
- SLUB freelist randomization/hardening and `init_on_*` disabled;
- debug prints of session/slot heap addresses;
- a lab payload function that runs `/pwn` through `call_usermodehelper()`.

Never deploy these settings or patches to a production kernel.

## Reporting

For vulnerabilities in this demo, open a private security advisory on the
GitHub repository or contact the maintainers. For the upstream CVE, follow the
kernel/distributor security process.
