#!/usr/bin/env bash
# PrivateByte Read-Only Linux VPS Audit v1.1 (December 2026 Advisories)
# Checks (strictly read-only; modifies nothing on the host):
#   1. Distribution, running kernel, pending reboot & Dec 2026 kernel CVEs:
#      - CVE-2026-143204 & CVE-2026-143466 (Use-After-Rebirth TCP/IP LPE / container escape)
#      - CVE-2026-143532 (TCP port hijacking)
#      - CVE-2026-139281 (IPv6 Netfilter firewall bypass)
#   2. Apache HTTP Server CVE-2026-137827 (mod_http2 + reverse-DNS RCE / DSA-6699-1 / USN-9784-1)
#   3. cloud-init version & world-readable metadata permissions (CVE-2026-122155 / USN-9759-1)
#   4. Dual-stack IPv6 & wildcard 0.0.0.0 listening sockets + firewall state
#   5. OpenSSH hybrid post-quantum key exchange (mlkem768x25519-sha256 / sntrup761x25519-sha512)
#
# Full guides & readiness checker:
#   https://privatebyte.com/blog/linux-use-after-rebirth-cve-2026-143204-143466-kvm-isolation
#   https://privatebyte.com/blog/cve-2026-137827-apache-http2-rce-patch-guide
#   https://privatebyte.com/blog/cve-2026-143532-linux-tcp-port-hijacking-kvm-isolation
#   https://privatebyte.com/blog/cve-2026-139281-linux-ipv6-firewall
#   https://privatebyte.com/blog/cve-2026-122155-ubuntu-cloud-init-usn-9759-1
#   https://privatebyte.com/post-quantum-checker

set -euo pipefail

RED='\033[0;31m'
YEL='\033[0;33m'
GRN='\033[0;32m'
DIM='\033[0;90m'
RST='\033[0m'

if [ ! -t 1 ]; then
  RED=''; YEL=''; GRN=''; DIM=''; RST=''
fi

hdr() { printf "\n=== %s ===\n" "$1"; }
ok()  { printf "${GRN}[OK]${RST}   %s\n" "$1"; }
wrn() { printf "${YEL}[WARN]${RST} %s\n" "$1"; }
bad() { printf "${RED}[FAIL]${RST} %s\n" "$1"; }
inf() { printf "${DIM}[INFO]${RST} %s\n" "$1"; }

printf "PrivateByte Linux VPS Read-Only Audit v1.1 (Dec 2026)\n"
printf "Host: %s | Date: %s\n" "$(hostname 2>/dev/null || echo unknown)" "$(date -u +%Y-%m-%dT%H:%M:%SZ)"

OS_ID=""
OS_VERSION_ID=""
OS_NAME="Unknown"
if [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  OS_ID="${ID:-}"
  OS_VERSION_ID="${VERSION_ID:-}"
  OS_NAME="${PRETTY_NAME:-${NAME:-Unknown}}"
fi

# ---------------------------------------------------------------------------
# 1. OS, Kernel & Pending Reboot (Use-After-Rebirth + Dec 2026 Kernel CVEs)
# ---------------------------------------------------------------------------
hdr "1. Kernel & Distro Advisories (CVE-2026-143204/143466, 143532, 139281)"

KREL="$(uname -r)"
inf "OS: ${OS_NAME}"
inf "Running kernel (uname -r): ${KREL}"

if [ -f /var/run/reboot-required ]; then
  wrn "System has /var/run/reboot-required set. Installed kernel updates are NOT active until reboot."
else
  ok "No /var/run/reboot-required flag present."
fi

if command -v dpkg-query >/dev/null 2>&1; then
  inf "Installed linux-image packages (Debian/Ubuntu):"
  dpkg-query -W -f='  - ${Package}: ${Version}\n' 'linux-image-*' 2>/dev/null | grep -v ': $' | head -n 10 || true

  # Automated Debian Bookworm / Trixie check for Use-After-Rebirth (CVE-2026-143204 / 143466)
  BOOT_PKG="linux-image-${KREL}"
  BOOT_VER="$(dpkg-query -W -f='${Version}' "${BOOT_PKG}" 2>/dev/null || true)"
  if [ "${OS_ID}" = "debian" ] && [ -n "${BOOT_VER}" ]; then
    REQ_VER=""
    [ "${OS_VERSION_ID}" = "12" ] && REQ_VER="6.1.194-1"
    [ "${OS_VERSION_ID}" = "13" ] && REQ_VER="6.12.121-1"
    if [ -n "${REQ_VER}" ]; then
      if dpkg --compare-versions "${BOOT_VER}" ge "${REQ_VER}"; then
        ok "Booted Debian kernel (${BOOT_VER}) meets Use-After-Rebirth baseline (${REQ_VER}, DLA-4974-1 / DSA-6688-1)."
      else
        bad "Booted Debian kernel (${BOOT_VER}) is older than Use-After-Rebirth fixed baseline (${REQ_VER}). Update & reboot!"
      fi
    fi
  elif [ "${OS_ID}" = "ubuntu" ]; then
    wrn "Ubuntu detected: check Ubuntu Security Notices for UBUNTU-CVE-2026-143204 and UBUNTU-CVE-2026-143466 kernel updates."
  fi

  inf "Verify exact distro backport status (do not judge by uname -r alone):"
  inf "  Debian: https://security-tracker.debian.org/tracker/CVE-2026-143204"
  inf "  Debian: https://security-tracker.debian.org/tracker/CVE-2026-143466"
  inf "  Debian: https://security-tracker.debian.org/tracker/CVE-2026-143532"
  inf "  Ubuntu: https://ubuntu.com/security/CVE-2026-143204"
elif command -v rpm >/dev/null 2>&1; then
  inf "Installed kernel RPMs:"
  rpm -q kernel 2>/dev/null | sed 's/^/  - /' || true
  for cve in CVE-2026-143204 CVE-2026-143466 CVE-2026-143532 CVE-2026-139281; do
    if rpm -q --changelog "kernel-${KREL}" 2>/dev/null | grep -qi "${cve}"; then
      ok "Booted RPM changelog references ${cve}."
    else
      wrn "${cve} not found in booted kernel RPM changelog (check vendor errata)."
    fi
  done
fi

inf "Debian fixed baselines (Use-After-Rebirth): Bookworm 6.1.194-1 (DLA-4974-1) | Trixie 6.12.121-1 (DSA-6688-1) | Sid 7.3.8-1."

# ---------------------------------------------------------------------------
# 2. Apache HTTP/2 Critical RCE (CVE-2026-137827 / DSA-6699-1 / USN-9784-1)
# ---------------------------------------------------------------------------
hdr "2. Apache HTTP/2 RCE Check (CVE-2026-137827 / Apache 2.4.72)"

APACHE_FOUND=0
if command -v dpkg-query >/dev/null 2>&1 && dpkg-query -W apache2 >/dev/null 2>&1; then
  APACHE_FOUND=1
  AP_VER="$(dpkg-query -W -f='${Version}' apache2 2>/dev/null || echo unknown)"
  inf "Installed apache2 package: ${AP_VER}"
  AP_REQ=""
  case "${OS_ID}:${OS_VERSION_ID}" in
    debian:13) AP_REQ="2.4.72-1~deb13u1" ;;
    debian:12) AP_REQ="2.4.72-1~deb12u1" ;;
    ubuntu:26.10) AP_REQ="2.4.68-1ubuntu6.3" ;;
    ubuntu:26.04) AP_REQ="2.4.66-2ubuntu2.10" ;;
    ubuntu:24.04) AP_REQ="2.4.58-1ubuntu8.21" ;;
    ubuntu:22.04) AP_REQ="2.4.52-1ubuntu4.29" ;;
  esac
  if [ -n "${AP_REQ}" ]; then
    if dpkg --compare-versions "${AP_VER}" ge "${AP_REQ}"; then
      ok "apache2 (${AP_VER}) meets fixed baseline (${AP_REQ}) for CVE-2026-137827."
    else
      bad "apache2 (${AP_VER}) is BELOW fixed baseline (${AP_REQ}) for CVE-2026-137827 (DSA-6699-1 / USN-9784-1)!"
    fi
  else
    wrn "Verify apache2 (${AP_VER}) against upstream 2.4.72 or your distribution's security notice."
  fi
elif command -v rpm >/dev/null 2>&1 && rpm -q httpd >/dev/null 2>&1; then
  APACHE_FOUND=1
  HP_VER="$(rpm -q httpd 2>/dev/null | head -n 1)"
  inf "Installed httpd RPM: ${HP_VER}"
  if rpm -q --changelog httpd 2>/dev/null | grep -qi "CVE-2026-137827"; then
    ok "httpd RPM changelog references CVE-2026-137827."
  else
    wrn "CVE-2026-137827 not found in httpd RPM changelog (verify RHSA/Alma/Rocky errata)."
  fi
elif command -v apache2 >/dev/null 2>&1 || command -v httpd >/dev/null 2>&1; then
  APACHE_FOUND=1
  inf "Apache binary detected: $( (apache2 -v 2>/dev/null || httpd -v 2>/dev/null) | head -n 1 )"
else
  ok "Apache HTTP Server (apache2/httpd) is not installed on this host."
fi

if [ "${APACHE_FOUND}" -eq 1 ]; then
  MOD_H2=0
  if command -v apache2ctl >/dev/null 2>&1 && apache2ctl -M 2>/dev/null | grep -qi "http2_module"; then
    MOD_H2=1
  elif command -v httpd >/dev/null 2>&1 && httpd -M 2>/dev/null | grep -qi "http2_module"; then
    MOD_H2=1
  fi
  RDNS_HITS=""
  for cfgdir in /etc/apache2 /etc/httpd; do
    if [ -d "${cfgdir}" ]; then
      HITS="$(grep -rniE '^[[:space:]]*(HostnameLookups[[:space:]]+(On|Double)|Require[[:space:]]+host\b)' "${cfgdir}" 2>/dev/null | head -n 8 || true)"
      [ -n "${HITS}" ] && RDNS_HITS="${RDNS_HITS}${HITS}\n"
    fi
  done
  if [ "${MOD_H2}" -eq 1 ] && [ -n "${RDNS_HITS}" ]; then
    bad "EXPOSURE PREREQUISITES MET: http2_module is loaded AND reverse-DNS directives exist!"
    printf "%b" "${RDNS_HITS}" | sed 's/^/  - /'
  elif [ "${MOD_H2}" -eq 1 ]; then
    ok "http2_module is loaded, but no HostnameLookups On / Require host directives found in standard config dirs (still patch to 2.4.72 / vendor fix)."
  else
    ok "http2_module does not appear loaded (or requires root to query apache2ctl -M)."
  fi
fi

# ---------------------------------------------------------------------------
# 3. cloud-init (CVE-2026-122155 / USN-9759-1)
# ---------------------------------------------------------------------------
hdr "3. cloud-init Provisioning Hygiene (CVE-2026-122155 / USN-9759-1)"

if command -v dpkg-query >/dev/null 2>&1 && dpkg-query -W cloud-init >/dev/null 2>&1; then
  CI_VER="$(dpkg-query -W -f='${Version}' cloud-init 2>/dev/null || echo unknown)"
  inf "Installed cloud-init package: ${CI_VER}"
  if [ -r /run/cloud-init/ds-identify.log ] && grep -qi "OpenStack" /run/cloud-init/ds-identify.log 2>/dev/null; then
    wrn "OpenStack datasource detected in /run/cloud-init/ds-identify.log. Verify USN-9759-1 fixed version!"
  else
    ok "No OpenStack datasource signature found in /run/cloud-init/ds-identify.log (or log absent)."
  fi
elif command -v cloud-init >/dev/null 2>&1; then
  inf "cloud-init binary version: $(cloud-init --version 2>&1 | head -n 1)"
else
  ok "cloud-init is not installed on this host."
fi

WORLD_READABLE_CI=0
for p in /run/cloud-init/instance-data-sensitive.json /var/lib/cloud/instance/user-data.txt /var/lib/cloud/instance/user-data.txt.i; do
  if [ -e "$p" ]; then
    PERM="$(stat -c '%a' "$p" 2>/dev/null || stat -f '%Lp' "$p" 2>/dev/null || echo '')"
    if [ -n "$PERM" ] && [ "$((8#$PERM & 4))" -ne 0 ]; then
      bad "Sensitive cloud-init file is world-readable (mode ${PERM}): ${p}"
      WORLD_READABLE_CI=1
    else
      ok "Permissions restricted (mode ${PERM:-?}): ${p}"
    fi
  fi
done
if [ "$WORLD_READABLE_CI" -eq 0 ]; then
  ok "No world-readable sensitive cloud-init files detected in standard paths."
fi

# ---------------------------------------------------------------------------
# 4. IPv6 & Wildcard Socket Exposure + Firewall Checks
# ---------------------------------------------------------------------------
hdr "4. IPv6 & Wildcard Listening Sockets + Host Firewall"

if command -v ss >/dev/null 2>&1; then
  IPV6_COUNT="$(ss -tuln6 2>/dev/null | awk 'NR>1 && $5 !~ /^\[::1\]:/' | wc -l | tr -d ' ')"
  WILD4_COUNT="$(ss -tuln4 2>/dev/null | awk 'NR>1 && $5 ~ /^0\.0\.0\.0:/' | wc -l | tr -d ' ')"
  inf "Non-loopback IPv6 listeners: ${IPV6_COUNT} | Wildcard IPv4 (0.0.0.0) listeners: ${WILD4_COUNT}"
  if [ "${IPV6_COUNT:-0}" -gt 0 ]; then
    wrn "Review IPv6 listeners independently of IPv4 rules (CVE-2026-139281):"
    ss -tuln6 2>/dev/null | awk 'NR>1 && $5 !~ /^\[::1\]:/ {print "  - " $1 " " $5}' | head -n 15
  fi
else
  inf "ss command not available; skipping socket enumeration."
fi

if [ -r /etc/default/ufw ]; then
  if grep -q '^IPV6=yes' /etc/default/ufw; then
    ok "UFW has IPV6=yes enabled in /etc/default/ufw."
  else
    wrn "UFW exists, but IPV6=yes is NOT set in /etc/default/ufw."
  fi
fi

if command -v nft >/dev/null 2>&1; then
  inf "nftables is installed (run 'sudo nft list ruleset' as root to verify ip6/inet chains)."
fi

# ---------------------------------------------------------------------------
# 5. OpenSSH Hybrid Post-Quantum Key Exchange Readiness
# ---------------------------------------------------------------------------
hdr "5. OpenSSH Post-Quantum Key Exchange Readiness"

if command -v ssh >/dev/null 2>&1; then
  inf "OpenSSH client: $(ssh -V 2>&1)"
  KEX_LIST="$(ssh -Q kex 2>/dev/null || true)"
  if echo "$KEX_LIST" | grep -q 'mlkem768x25519-sha256'; then
    ok "OpenSSH supports NIST ML-KEM hybrid KEX (mlkem768x25519-sha256)."
  elif echo "$KEX_LIST" | grep -q 'sntrup761x25519-sha512'; then
    wrn "OpenSSH supports sntrup761x25519-sha512, but not mlkem768x25519-sha256 (consider OpenSSH 10.0+)."
  else
    bad "No post-quantum hybrid KEX algorithms found in 'ssh -Q kex'."
  fi
else
  inf "ssh client binary not found."
fi

printf "\nAudit complete (read-only). Full remediation guides & readiness checker:\n"
printf "  https://privatebyte.com/blog/linux-use-after-rebirth-cve-2026-143204-143466-kvm-isolation\n"
printf "  https://privatebyte.com/blog/cve-2026-137827-apache-http2-rce-patch-guide\n"
printf "  https://privatebyte.com/blog/cve-2026-143532-linux-tcp-port-hijacking-kvm-isolation\n"
printf "  https://privatebyte.com/blog/cve-2026-139281-linux-ipv6-firewall\n"
printf "  https://privatebyte.com/blog/cve-2026-122155-ubuntu-cloud-init-usn-9759-1\n"
printf "  https://privatebyte.com/post-quantum-checker\n"
