# Linux VPS December 2026 Security Audit (`linux-dec2026-audit`)

A lightweight, **read-only**, zero-dependency Bash script to inspect a Linux VPS against the major December 2026 kernel, provisioning, and cryptographic advisories in under 3 seconds.

## What It Checks

1. **Kernel & Distro Backport Pointers (`CVE-2026-143532` & `CVE-2026-139281`)**
   * Reports distribution, booted kernel (`uname -r`), installed kernel packages (`dpkg`/`rpm`), and `/var/run/reboot-required`.
   * Checks RPM changelogs where available and prints direct Debian/Ubuntu security-tracker links rather than guessing patch status from upstream kernel numbers alone.
2. **`cloud-init` Provisioning Permissions (`CVE-2026-122155` / `USN-9759-1`)**
   * Reports installed `cloud-init` version, checks for OpenStack datasource traces, and flags world-readable permissions on sensitive metadata files (`/run/cloud-init/instance-data-sensitive.json`, `user-data.txt`).
3. **Dual-Stack IPv6 & Wildcard Socket Exposure**
   * Enumerates non-loopback IPv6 listeners (`[::]:*`) and wildcard IPv4 listeners (`0.0.0.0:*`) via `ss`, plus UFW `IPV6=yes` status.
4. **OpenSSH Hybrid Post-Quantum Key Exchange Readiness**
   * Verifies whether your OpenSSH build supports `mlkem768x25519-sha256` (ML-KEM-768 + X25519) or `sntrup761x25519-sha512`.

## Usage

Always inspect scripts before running them on production infrastructure:

```bash
git clone https://github.com/privatebyte-com/linux-dec2026-audit.git
cd linux-dec2026-audit
chmod +x audit.sh
./audit.sh
```

No files, firewall rules, or packages are modified.

## Full Technical Guides & Tools

* [CVE-2026-143532: Linux TCP Port Hijacking & Patch Guide](https://privatebyte.com/blog/cve-2026-143532-linux-tcp-port-hijacking-kvm-isolation)
* [CVE-2026-139281: Linux IPv6 Firewall Bypass & Patch Guide](https://privatebyte.com/blog/cve-2026-139281-linux-ipv6-firewall)
* [CVE-2026-122155: Ubuntu cloud-init Patch Guide (USN-9759-1)](https://privatebyte.com/blog/cve-2026-122155-ubuntu-cloud-init-usn-9759-1)
* [Free Post-Quantum SSH, TLS & WireGuard Readiness Checker](https://privatebyte.com/post-quantum-checker)

Maintained by [PrivateByte](https://privatebyte.com/servers) (independent KVM SSD VPS hosting with full root access and unmetered bandwidth).

## License

MIT
