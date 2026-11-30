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

if command -v sysctl >/dev/null 2>&1; then
    sysctl -w net.ipv4.tcp_syncookies=1 >/dev/null 2>&1 || true
    sysctl -w net.ipv4.tcp_rfc1337=1 >/dev/null 2>&1 || true
    sysctl -w net.ipv4.conf.all.rp_filter=1 >/dev/null 2>&1 || true
    sysctl -w net.ipv4.conf.default.rp_filter=1 >/dev/null 2>&1 || true
    sysctl -w net.ipv4.icmp_echo_ignore_broadcasts=1 >/dev/null 2>&1 || true
    sysctl -w net.ipv4.icmp_ignore_bogus_error_responses=1 >/dev/null 2>&1 || true
    sysctl -w net.ipv4.icmp_ratelimit=100 >/dev/null 2>&1 || true
    sysctl -w net.ipv4.icmp_ratemask=6168 >/dev/null 2>&1 || true
fi

nft -f - <<'nft'
add table inet portscanner
flush table inet portscanner

add set inet portscanner seen4 { type ipv4_addr . inet_proto . inet_service; flags dynamic,timeout; timeout 2m; size 131072; }
add set inet portscanner seen6 { type ipv6_addr . inet_proto . inet_service; flags dynamic,timeout; timeout 2m; size 131072; }

add set inet portscanner proto4 { type ipv4_addr . inet_proto; flags dynamic,timeout; timeout 2m; size 65536; }
add set inet portscanner proto6 { type ipv6_addr . inet_proto; flags dynamic,timeout; timeout 2m; size 65536; }

add set inet portscanner fast4 { type ipv4_addr; flags dynamic,timeout; timeout 30s; size 131072; }
add set inet portscanner fast6 { type ipv6_addr; flags dynamic,timeout; timeout 30s; size 131072; }

add set inet portscanner slow4 { type ipv4_addr; flags dynamic,timeout; timeout 15m; size 131072; }
add set inet portscanner slow6 { type ipv6_addr; flags dynamic,timeout; timeout 15m; size 131072; }

add set inet portscanner net4 { type ipv4_addr; flags dynamic,timeout; timeout 2m; size 65536; }

add set inet portscanner proto_rate4 { type ipv4_addr; flags dynamic,timeout; timeout 5m; size 65536; }
add set inet portscanner proto_rate6 { type ipv6_addr; flags dynamic,timeout; timeout 5m; size 65536; }

add set inet portscanner banned4 { type ipv4_addr; flags dynamic,timeout; timeout 30m; size 131072; }
add set inet portscanner banned6 { type ipv6_addr; flags dynamic,timeout; timeout 30m; size 131072; }
add set inet portscanner banned_net4 { type ipv4_addr; flags dynamic,timeout; timeout 15m; size 65536; }

add set inet portscanner icmp_out4 { type ipv4_addr; flags dynamic,timeout; timeout 30s; size 65536; }
add set inet portscanner icmp_out6 { type ipv6_addr; flags dynamic,timeout; timeout 30s; size 65536; }

add chain inet portscanner prerouting { type filter hook prerouting priority -110; policy accept; }
add chain inet portscanner output { type filter hook output priority 0; policy accept; }
add chain inet portscanner guard
add chain inet portscanner malformed
add chain inet portscanner ban_src
add chain inet portscanner scan
add chain inet portscanner track4
add chain inet portscanner track6
add chain inet portscanner proto_scan

add rule inet portscanner prerouting iifname != "lo" ip saddr { 127.0.0.0/8, 0.0.0.0/8 } drop
add rule inet portscanner prerouting iifname != "lo" ip6 saddr ::1 drop
add rule inet portscanner prerouting iifname != "lo" fib daddr type local jump guard

add rule inet portscanner guard ct state established,related accept
add rule inet portscanner guard ip saddr @banned4 update @banned4 { ip saddr timeout 30m } drop
add rule inet portscanner guard ip saddr and 255.255.255.0 @banned_net4 update @banned_net4 { ip saddr and 255.255.255.0 timeout 15m } drop
add rule inet portscanner guard ip6 saddr and ffff:ffff:ffff:ffff:: @banned6 update @banned6 { ip6 saddr and ffff:ffff:ffff:ffff:: timeout 30m } drop

add rule inet portscanner guard icmp type { timestamp-request, address-mask-request, info-request } drop
add rule inet portscanner guard icmp type echo-request limit rate over 2/second burst 4 packets drop
add rule inet portscanner guard icmpv6 type echo-request limit rate over 2/second burst 4 packets drop

add rule inet portscanner guard meta l4proto tcp jump malformed
add rule inet portscanner guard ct state invalid drop
add rule inet portscanner guard meta l4proto { tcp, udp, sctp, dccp } th dport 0 jump ban_src
add rule inet portscanner guard meta l4proto { tcp, udp, sctp, dccp } th sport 0 jump ban_src
add rule inet portscanner guard ct state new ct direction original meta l4proto { tcp, udp, sctp, dccp } jump scan
add rule inet portscanner guard ct state new ct direction original meta l4proto != { icmp, ipv6-icmp, igmp, esp, ah } jump proto_scan

add rule inet portscanner malformed tcp flags & (fin|syn|rst|psh|ack|urg) == 0 jump ban_src
add rule inet portscanner malformed tcp flags & (fin|psh|urg) == fin|psh|urg jump ban_src
add rule inet portscanner malformed tcp flags & (syn|fin) == syn|fin jump ban_src
add rule inet portscanner malformed tcp flags & (syn|rst) == syn|rst jump ban_src
add rule inet portscanner malformed tcp flags & (fin|rst) == fin|rst jump ban_src
add rule inet portscanner malformed tcp flags & (syn|psh) == syn|psh jump ban_src
add rule inet portscanner malformed tcp flags & (syn|urg) == syn|urg jump ban_src
add rule inet portscanner malformed tcp flags & (fin|ack) == fin jump ban_src
add rule inet portscanner malformed tcp flags & (urg|ack) == urg jump ban_src
add rule inet portscanner malformed tcp flags & (psh|ack) == psh jump ban_src
add rule inet portscanner malformed ct state new tcp flags & (fin|syn|rst|ack) != syn jump ban_src

add rule inet portscanner ban_src ip saddr != 0.0.0.0 update @banned4 { ip saddr timeout 30m } drop
add rule inet portscanner ban_src ip6 saddr != :: ip6 saddr != fe80::/10 update @banned6 { ip6 saddr and ffff:ffff:ffff:ffff:: timeout 30m } drop
add rule inet portscanner ban_src drop

add rule inet portscanner scan ip saddr != 0.0.0.0 add @seen4 { ip saddr . meta l4proto . th dport timeout 2m } jump track4
add rule inet portscanner scan ip6 saddr != :: ip6 saddr != fe80::/10 add @seen6 { ip6 saddr and ffff:ffff:ffff:ffff:: . meta l4proto . th dport timeout 2m } jump track6

add rule inet portscanner track4 update @fast4 { ip saddr limit rate over 1/second burst 6 packets } update @banned4 { ip saddr timeout 30m } drop
add rule inet portscanner track4 update @slow4 { ip saddr limit rate over 1/minute burst 12 packets } update @banned4 { ip saddr timeout 30m } drop
add rule inet portscanner track4 update @net4 { ip saddr and 255.255.255.0 limit rate over 2/second burst 25 packets } update @banned_net4 { ip saddr and 255.255.255.0 timeout 15m } drop

add rule inet portscanner track6 update @fast6 { ip6 saddr and ffff:ffff:ffff:ffff:: limit rate over 1/second burst 6 packets } update @banned6 { ip6 saddr and ffff:ffff:ffff:ffff:: timeout 30m } drop
add rule inet portscanner track6 update @slow6 { ip6 saddr and ffff:ffff:ffff:ffff:: limit rate over 1/minute burst 12 packets } update @banned6 { ip6 saddr and ffff:ffff:ffff:ffff:: timeout 30m } drop

add rule inet portscanner proto_scan ip saddr != 0.0.0.0 add @proto4 { ip saddr . meta l4proto timeout 2m } update @proto_rate4 { ip saddr limit rate over 1/minute burst 3 packets } update @banned4 { ip saddr timeout 30m } drop
add rule inet portscanner proto_scan ip6 saddr != :: ip6 saddr != fe80::/10 add @proto6 { ip6 saddr and ffff:ffff:ffff:ffff:: . meta l4proto timeout 2m } update @proto_rate6 { ip6 saddr and ffff:ffff:ffff:ffff:: limit rate over 1/minute burst 3 packets } update @banned6 { ip6 saddr and ffff:ffff:ffff:ffff:: timeout 30m } drop

add rule inet portscanner output icmp type destination-unreachable update @icmp_out4 { ip daddr limit rate over 1/second burst 3 packets } drop
add rule inet portscanner output icmpv6 type destination-unreachable update @icmp_out6 { ip6 daddr limit rate over 1/second burst 3 packets } drop
nft
