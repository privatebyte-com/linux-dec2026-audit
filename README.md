<p align="center">
  <img src="./assets/banner.svg" alt="PrivateByte linux-dec2026-audit banner" width="100%" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-v1.1.0-111317?style=flat-square&labelColor=090a0b" alt="v1.1.0" />
  <img src="https://img.shields.io/badge/license-MIT-111317?style=flat-square&labelColor=090a0b" alt="MIT License" />
  <img src="https://img.shields.io/badge/mode-read--only-111317?style=flat-square&labelColor=090a0b" alt="Read-Only" />
  <a href="https://privatebyte.com/post-quantum-checker"><img src="https://img.shields.io/badge/PrivateByte-Post--Quantum%20Checker-fafafa?style=flat-square&labelColor=090a0b" alt="Post-Quantum Checker" /></a>
</p>

# Linux VPS December 2026 Security Audit (`linux-dec2026-audit` v1.1)

A lightweight, **read-only**, zero-dependency Bash script to inspect a Linux VPS against the major December 2026 kernel, Apache HTTP/2, `cloud-init`, and cryptographic advisories in under 3 seconds.

## What v1.1 Checks

| Check Layer | Advisories / Standards | Behavior |
|---|---|---|
| **Kernel & Use-After-Rebirth** | `CVE-2026-143204`, `CVE-2026-143466` (TCP/IP UAF LPE & container escape), `CVE-2026-143532` (TCP hijack), `CVE-2026-139281` (IPv6 Netfilter) | Compares booted Debian kernel packages against `DLA-4974-1` (`6.1.194-1`) & `DSA-6688-1` (`6.12.121-1`), flags `/var/run/reboot-required`, inspects RPM changelogs, and prints Ubuntu tracker URLs |
| **Apache HTTP/2 RCE** | `CVE-2026-137827` / Apache `2.4.72` (`DSA-6699-1`, `USN-9784-1`) | Checks installed `apache2`/`httpd` package versions against Debian & Ubuntu fixed baselines and scans configs for `mod_http2` + `HostnameLookups On` / `Require host` exposure |
| **`cloud-init` Provisioning** | `CVE-2026-122155` / Canonical `USN-9759-1` | Reports `cloud-init` version, OpenStack datasource traces, and flags world-readable metadata files |
| **Dual-Stack Socket Exposure** | IPv6 `[::]:*` & IPv4 `0.0.0.0:*` listeners | Enumerates non-loopback IPv6/wildcard sockets via `ss` and checks UFW `IPV6=yes` |
| **Post-Quantum OpenSSH KEX** | `mlkem768x25519-sha256` / `sntrup761x25519-sha512` | Inspects `ssh -Q kex` for hybrid post-quantum key exchange support |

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

* [Linux Use-After-Rebirth (CVE-2026-143204 & CVE-2026-143466): Patch Status & KVM Isolation](https://privatebyte.com/blog/linux-use-after-rebirth-cve-2026-143204-143466-kvm-isolation)
* [CVE-2026-137827: Apache HTTP/2 Critical RCE & Patch Guide (DSA-6699-1 / USN-9784-1)](https://privatebyte.com/blog/cve-2026-137827-apache-http2-rce-patch-guide)
* [CVE-2026-143532: Linux TCP Port Hijacking & Patch Guide](https://privatebyte.com/blog/cve-2026-143532-linux-tcp-port-hijacking-kvm-isolation)
* [CVE-2026-139281: Linux IPv6 Firewall Bypass & Patch Guide](https://privatebyte.com/blog/cve-2026-139281-linux-ipv6-firewall)
* [CVE-2026-122155: Ubuntu cloud-init Patch Guide (USN-9759-1)](https://privatebyte.com/blog/cve-2026-122155-ubuntu-cloud-init-usn-9759-1)
* [Free Post-Quantum SSH, TLS & WireGuard Readiness Checker](https://privatebyte.com/post-quantum-checker)

Maintained by [PrivateByte](https://privatebyte.com/servers) (independent KVM SSD VPS hosting with full root access and unmetered bandwidth).

## License

MIT
