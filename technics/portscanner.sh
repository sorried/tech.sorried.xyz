#!/bin/sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
    printf '%s\n' 'portscanner: запусти скрипт от root, например sudo ./portscanner.sh.' >&2
    exit 1
fi

if ! command -v nft >/dev/null 2>&1; then
    if command -v apt-get >/dev/null 2>&1; then
        export DEBIAN_FRONTEND=noninteractive
        apt-get update
        apt-get install -y nftables
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y nftables
    elif command -v yum >/dev/null 2>&1; then
        yum install -y nftables
    elif command -v apk >/dev/null 2>&1; then
        apk add --no-cache nftables
    elif command -v pacman >/dev/null 2>&1; then
        pacman --noconfirm -S nftables
    else
        printf '%s\n' 'portscanner: не удалось определить пакетный менеджер для установки nftables.' >&2
        exit 1
    fi
fi

if ! command -v nft >/dev/null 2>&1; then
    printf '%s\n' 'portscanner: nftables установился без команды nft.' >&2
    exit 1
fi

nft -f - <<'nft'
# Одна транзакция заменяет правила, сохраняя счётчики и действующие баны.
add table inet portscanner
flush table inet portscanner

add set inet portscanner seen4 { type ipv4_addr . inet_service; flags dynamic,timeout; timeout 30s; size 65536; }
add set inet portscanner seen6 { type ipv6_addr . inet_service; flags dynamic,timeout; timeout 30s; size 65536; }

add set inet portscanner rate4 { type ipv4_addr; flags dynamic,timeout; timeout 30s; size 65536; }
add set inet portscanner rate6 { type ipv6_addr; flags dynamic,timeout; timeout 30s; size 65536; }

add set inet portscanner banned4 { type ipv4_addr; flags dynamic,timeout; timeout 10m; size 65536; }
add set inet portscanner banned6 { type ipv6_addr; flags dynamic,timeout; timeout 10m; size 65536; }

# После conntrack и до DNAT, чтобы проверять исходный порт назначения.
add chain inet portscanner prerouting { type filter hook prerouting priority -110; policy accept; }
add chain inet portscanner guard
add chain inet portscanner scan

add rule inet portscanner prerouting iifname != "lo" fib daddr type local jump guard
add rule inet portscanner guard ip saddr @banned4 drop
add rule inet portscanner guard ip6 saddr @banned6 drop
add rule inet portscanner guard ct state new ct direction original meta l4proto { tcp, udp } jump scan

# Каждая пара адрес — порт учитывается один раз за 30 секунд.
add rule inet portscanner scan add @seen4 { ip saddr . th dport limit rate 1/minute burst 1 packets } update @rate4 { ip saddr limit rate over 1/second burst 10 packets } add @banned4 { ip saddr } drop
add rule inet portscanner scan add @seen6 { ip6 saddr . th dport limit rate 1/minute burst 1 packets } update @rate6 { ip6 saddr limit rate over 1/second burst 10 packets } add @banned6 { ip6 saddr } drop
nft
