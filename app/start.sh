#!/bin/bash
# Builds the tunnel's network plumbing, then hands over to the web app.
#
#   IPv6 from clients: wg0 -> eth0 (NAT66), exits natively.
#   IPv4 from clients: wg0 -> clat (Tayga turns it into IPv6) -> eth0 -> public NAT64.
#   With an imported VPN selected, both go wg0 -> wgup instead (see app/vpn.py).
#
# Client IPv4 can never leave through eth0: it is policy-routed into clat, and
# the FORWARD chain has no wg0 -> eth0 rule for IPv4.
set -euo pipefail

WG_V4=10.66.0.1/24
# Deliberately not a ULA (fc00::/7). Operating systems rank ULA below IPv4 when
# choosing a source address, so a ULA here would send every dual-stack site over
# the slower NAT64 path. This range is never routed: it is masqueraded on exit.
WG_V6=2001:db8:66::1/64
CLAT_NET=fd66:7475:6e6c:c1a7::/64

mkdir -p /run/tayga /data
export TAYGA_CONF=/run/tayga.conf

# --- WireGuard ------------------------------------------------------------
ip link add wg0 type wireguard
ip addr add "$WG_V4" dev wg0
ip -6 addr add "$WG_V6" dev wg0 nodad
ip link set wg0 mtu 1420 up

# --- IPv4-to-IPv6 translator ----------------------------------------------
# The prefix is only a placeholder here; the app rewrites it before starting Tayga.
python3 /app/tayga_conf.py 2a00:1098:2b::1:0:0/96 > "$TAYGA_CONF"
tayga --mktun -c "$TAYGA_CONF"
ip link set clat mtu 1420 up
ip addr add 192.0.0.1/32 dev clat
ip route add 192.0.0.2/32 dev clat
ip -6 route add "$CLAT_NET" dev clat

ip rule add iif wg0 lookup 100
ip route add default dev clat table 100

# --- IPv4 firewall --------------------------------------------------------
iptables -P FORWARD DROP
iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
for net in 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 \
           172.16.0.0/12 192.0.0.0/24 192.168.0.0/16 198.18.0.0/15 \
           224.0.0.0/4 240.0.0.0/4; do
  iptables -A FORWARD -i wg0 -d "$net" -j REJECT --reject-with icmp-admin-prohibited
done
iptables -A FORWARD -i wg0 -o clat -j ACCEPT
iptables -t nat -A POSTROUTING -o clat -j MASQUERADE
# wgup is the optional upstream to an imported VPN; the app creates it on demand.
iptables -A FORWARD -i wg0 -o wgup -j ACCEPT
iptables -t nat -A POSTROUTING -o wgup -j MASQUERADE

# --- IPv6 firewall --------------------------------------------------------
ip6tables -P FORWARD DROP
ip6tables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
ip6tables -A FORWARD -i wg0 -d fc00::/7 -j REJECT
ip6tables -A FORWARD -i wg0 -d fe80::/10 -j REJECT
ip6tables -A FORWARD -i wg0 -o eth0 -j ACCEPT
ip6tables -A FORWARD -i clat -o eth0 -j ACCEPT
ip6tables -t nat -A POSTROUTING -o eth0 -j MASQUERADE
ip6tables -A FORWARD -i wg0 -o wgup -j ACCEPT
ip6tables -t nat -A POSTROUTING -o wgup -j MASQUERADE

# Clients may use the tunnel's DNS, and nothing else on this container.
for ipt in iptables ip6tables; do
  $ipt -A INPUT -i wg0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  $ipt -A INPUT -i wg0 -p udp --dport 53 -j ACCEPT
  $ipt -A INPUT -i wg0 -p tcp --dport 53 -j ACCEPT
  $ipt -A INPUT -i wg0 -j DROP
  $ipt -t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
done

exec python3 /app/app.py
