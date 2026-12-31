#!/usr/bin/env bash
#
# Creates the nftables table GRT Sentry adds blocked addresses to.
#
#   sudo ./scripts/setup-nftables.sh
#
# It is an ordinary table with four empty sets and rules that drop traffic to
# whatever is in them; two of the sets let each address go after a day.
# GRT Sentry sends this same table with every block, so the script only makes
# it ahead of time. Running it again on an existing table only adds what is missing.
#
# To see what is blocked:  sudo nft list table inet grtsentry
# To unblock one address:  sudo nft delete element inet grtsentry blacklist '{ 1.2.3.4 }'
# To remove all of it:     sudo nft delete table inet grtsentry
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "This has to run as root: sudo $0" >&2
  exit 1
fi

if ! command -v nft >/dev/null 2>&1; then
  echo "nft is not installed. On Debian and Ubuntu: apt install nftables" >&2
  exit 1
fi

echo "Creating the inet grtsentry table…"

# Idempotent: 'add' on something that exists is not an error in nftables.
nft add table inet grtsentry

# Two sets, because an IPv4 set cannot hold an IPv6 address.
nft add set inet grtsentry blacklist  '{ type ipv4_addr; flags interval; comment "addresses blocked from GRT Sentry"; }'
nft add set inet grtsentry blacklist6 '{ type ipv6_addr; flags interval; comment "addresses blocked from GRT Sentry"; }'

# The output hook stops this machine reaching the address, and the input hook
# stops the address reaching this machine, which is what holds back someone
# trying passwords on SSH.
# The automatic response puts addresses here, and each one lifts after a day.
nft add set inet grtsentry autoblock  '{ type ipv4_addr; flags timeout; timeout 24h; comment "blocked for a day by GRT Sentry"; }'
nft add set inet grtsentry autoblock6 '{ type ipv6_addr; flags timeout; timeout 24h; comment "blocked for a day by GRT Sentry"; }'

nft add chain inet grtsentry output '{ type filter hook output priority 0; policy accept; }'
nft add chain inet grtsentry input '{ type filter hook input priority 0; policy accept; }'

# Added only if not already there, since 'add rule' would append a duplicate.
rule() {  # chain, family, direction, set
  if ! nft list chain inet grtsentry "$1" | grep -q "@$4 drop"; then
    nft add rule inet grtsentry "$1" "$2" "$3" "@$4" drop
  fi
}
for chain in output:daddr input:saddr; do
  rule "${chain%%:*}" ip "${chain#*:}" blacklist
  rule "${chain%%:*}" ip6 "${chain#*:}" blacklist6
  rule "${chain%%:*}" ip "${chain#*:}" autoblock
  rule "${chain%%:*}" ip6 "${chain#*:}" autoblock6
done

echo
nft list table inet grtsentry
echo
echo "Done. The sets are empty until you block something from the interface."
echo
echo "A restart empties nftables. The .deb and .rpm put the table and the blocks"
echo "back at startup; installed another way, the next scan offers to block again."
