#!/bin/sh
set -eu

# Lock down INPUT and OUTPUT chains (fail closed on both directions).
iptables -F INPUT
iptables -P INPUT DROP
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

iptables -F OUTPUT
iptables -P OUTPUT DROP

# Allow loopback (t3 serve on 127.0.0.1:3773, host Tilori/GitHub proxy on 127.0.0.1:8181, sbox local proxy)
iptables -A OUTPUT -o lo -j ACCEPT
iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# Allow DNS ONLY to public resolvers (no host/LAN/Tailnet DNS)
for dns in 1.1.1.1 1.0.0.1 8.8.8.8 8.8.4.4; do
  iptables -A OUTPUT -p udp -d "$dns" --dport 53 -j ACCEPT
  iptables -A OUTPUT -p tcp -d "$dns" --dport 53 -j ACCEPT
done

# Reject all private, loopback, LAN, Tailnet (100.64.0.0/10), metadata, and reserved IPv4 ranges
for cidr in \
  0.0.0.0/8 \
  10.0.0.0/8 \
  100.64.0.0/10 \
  127.0.0.0/8 \
  169.254.0.0/16 \
  172.16.0.0/12 \
  192.0.0.0/24 \
  192.0.2.0/24 \
  192.168.0.0/16 \
  198.18.0.0/15 \
  198.51.100.0/24 \
  203.0.113.0/24 \
  224.0.0.0/4 \
  240.0.0.0/4; do
  iptables -A OUTPUT -d "$cidr" -j REJECT --reject-with icmp-admin-prohibited
done

# Allow public HTTPS and HTTP (ports 443 and 80)
iptables -A OUTPUT -p tcp --dport 443 -j ACCEPT
iptables -A OUTPUT -p tcp --dport 80 -j ACCEPT
iptables -A OUTPUT -j REJECT --reject-with icmp-admin-prohibited

# Lock down IPv6 identically; fail closed if IPv6 is enabled and ip6tables cannot be applied.
if ip6tables -L OUTPUT >/dev/null 2>&1; then
  ip6tables -F INPUT
  ip6tables -P INPUT DROP
  ip6tables -A INPUT -i lo -j ACCEPT
  ip6tables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

  ip6tables -F OUTPUT
  ip6tables -P OUTPUT DROP
  ip6tables -A OUTPUT -o lo -j ACCEPT
  ip6tables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  for cidr6 in \
    ::/96 \
    ::ffff:0:0/96 \
    ::ffff:0:0:0/96 \
    64:ff9b::/96 \
    64:ff9b:1::/48 \
    2001::/32 \
    2001:10::/28 \
    2001:20::/28 \
    2001:db8::/32 \
    2002::/16 \
    fc00::/7 \
    fe80::/10 \
    fec0::/10 \
    ff00::/8 \
    100::/64; do
    ip6tables -A OUTPUT -d "$cidr6" -j REJECT
  done
  ip6tables -A OUTPUT -p tcp --dport 443 -j ACCEPT
  ip6tables -A OUTPUT -p tcp --dport 80 -j ACCEPT
  ip6tables -A OUTPUT -j REJECT
else
  # Only allow proceeding without ip6tables if IPv6 is actually disabled in this netns.
  if [ "$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null || echo 0)" != "1" ]; then
    echo "error: ip6tables unavailable while IPv6 is enabled; refusing to fail open" >&2
    exit 1
  fi
fi

# Signal readiness and stay alive (no agent code ever runs in this container)
echo "net-firewall-ready"
exec sleep infinity
