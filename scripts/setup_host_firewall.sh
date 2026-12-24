#!/usr/bin/env bash
# scripts/setup_host_firewall.sh
# ==============================================================================
# Host-Layer Defense-in-Depth for SCYTHE Sandbox Network
# ==============================================================================
# Usage:
#   sudo bash scripts/setup_host_firewall.sh --sandbox-subnet <cidr> [shared-subnet-cidr ...]
#   Example:
#     sudo bash scripts/setup_host_firewall.sh --sandbox-subnet 172.28.0.0/16 172.29.0.0/16
# ==============================================================================

set -euo pipefail

SANDBOX_SUBNETS=()
SHARED_SUBNETS=()

while [[ $# -gt 0 ]]; do
    case "$1" in
        --sandbox-subnet)
            if [[ $# -lt 2 ]]; then
                echo "[-] Error: --sandbox-subnet requires a CIDR argument."
                exit 1
            fi
            SANDBOX_SUBNETS+=("$2")
            shift 2
            ;;
        *)
            SHARED_SUBNETS+=("$1")
            shift
            ;;
    esac
done

if [[ ${#SANDBOX_SUBNETS[@]} -eq 0 && ${#SHARED_SUBNETS[@]} -eq 0 ]]; then
    echo "[-] Error: No subnet CIDRs specified."
    echo "Usage: sudo $0 [--sandbox-subnet <sandbox-cidr>] [shared-subnet-cidr ...]"
    echo "Example: sudo $0 --sandbox-subnet 172.28.0.0/16 172.29.0.0/16"
    exit 1
fi

apply_v4_rules() {
    local subnet="$1"
    local isolate_intra="$2"

    echo "[+] Configuring IPv4 DOCKER-USER iptables rules for ${subnet} (isolate_intra=${isolate_intra})"
    iptables -I DOCKER-USER -s "${subnet}" -m state --state ESTABLISHED,RELATED -j RETURN

    if [[ "${isolate_intra}" == "true" ]]; then
        iptables -A DOCKER-USER -s "${subnet}" -d "${subnet}" -j DROP
    else
        iptables -A DOCKER-USER -s "${subnet}" -d "${subnet}" -j RETURN
    fi

    # Cloud Metadata endpoints (AWS/GCP/Azure) & Link-Local
    iptables -A DOCKER-USER -s "${subnet}" -d 169.254.169.254/32 -j DROP
    iptables -A DOCKER-USER -s "${subnet}" -d 169.254.0.0/16 -j DROP

    # Host Loopback / Unspecified
    iptables -A DOCKER-USER -s "${subnet}" -d 127.0.0.0/8 -j DROP
    iptables -A DOCKER-USER -s "${subnet}" -d 0.0.0.0/8 -j DROP

    # RFC 1918 Private & RFC 6598 CGNAT
    iptables -A DOCKER-USER -s "${subnet}" -d 10.0.0.0/8 -j DROP
    iptables -A DOCKER-USER -s "${subnet}" -d 172.16.0.0/12 -j DROP
    iptables -A DOCKER-USER -s "${subnet}" -d 192.168.0.0/16 -j DROP
    iptables -A DOCKER-USER -s "${subnet}" -d 100.64.0.0/10 -j DROP

    iptables -L DOCKER-USER -n -v | grep "${subnet}" || true
}

apply_v6_rules() {
    local subnet="$1"
    local isolate_intra="$2"

    echo "[+] Configuring IPv6 DOCKER-USER ip6tables rules for ${subnet} (isolate_intra=${isolate_intra})"
    ip6tables -I DOCKER-USER -s "${subnet}" -m state --state ESTABLISHED,RELATED -j RETURN

    if [[ "${isolate_intra}" == "true" ]]; then
        ip6tables -A DOCKER-USER -s "${subnet}" -d "${subnet}" -j DROP
    else
        ip6tables -A DOCKER-USER -s "${subnet}" -d "${subnet}" -j RETURN
    fi

    ip6tables -A DOCKER-USER -s "${subnet}" -d ::1/128 -j DROP
    ip6tables -A DOCKER-USER -s "${subnet}" -d fe80::/10 -j DROP
    ip6tables -A DOCKER-USER -s "${subnet}" -d fc00::/7 -j DROP
    ip6tables -A DOCKER-USER -s "${subnet}" -d 64:ff9b::/96 -j DROP
    ip6tables -A DOCKER-USER -s "${subnet}" -d ::ffff:0:0/96 -j DROP

    ip6tables -L DOCKER-USER -n -v | grep "${subnet}" || true
}

iptables -N DOCKER-USER 2>/dev/null || true
if command -v ip6tables >/dev/null 2>&1; then
    ip6tables -N DOCKER-USER 2>/dev/null || true
    # Defense-in-depth default IPv6 private/metadata blocks across container traffic
    ip6tables -A DOCKER-USER -d fe80::/10 -j DROP 2>/dev/null || true
    ip6tables -A DOCKER-USER -d fc00::/7 -j DROP 2>/dev/null || true
    ip6tables -A DOCKER-USER -d ::1/128 -j DROP 2>/dev/null || true
    ip6tables -A DOCKER-USER -d ::ffff:0:0/96 -j DROP 2>/dev/null || true
fi

for SUBNET in "${SANDBOX_SUBNETS[@]}"; do
    if [[ "${SUBNET}" == *:* ]]; then
        apply_v6_rules "${SUBNET}" "true"
    else
        apply_v4_rules "${SUBNET}" "true"
    fi
done

for SUBNET in "${SHARED_SUBNETS[@]}"; do
    if [[ "${SUBNET}" == *:* ]]; then
        apply_v6_rules "${SUBNET}" "false"
    else
        apply_v4_rules "${SUBNET}" "false"
    fi
done

echo "[+] Host-layer IPv4/IPv6 firewall configuration applied successfully."
