# Migrating the media relay from legacy iptables to nftables

Status: proposal, not implemented. Target release: 4.2.0.

## Why

The relay uses libiptc, which only works with the legacy x_tables kernel
backend (`ip_tables`, `iptable_raw`, `iptable_nat`). That backend is on its way
out:

- since Linux 6.13 it can be left out of a kernel build
  (`CONFIG_IP_NF_IPTABLES_LEGACY`), and some distributions (RHEL 9/10, newer
  Ubuntu releases are expected to follow) do not ship it
- Debian and Ubuntu default to `iptables-nft`, so the relay's rules live in
  separate legacy tables that `iptables` and `nft list ruleset` do not show
  (`iptables` prints "iptables-legacy tables present")
- libiptc does not load the table modules itself, so the relay fails with
  "Could not initialize the iptables 'nat' table" whenever nothing else loaded
  them. 4.1.4 works around this with `ExecStartPre=modprobe` in the unit
- sylk-suite's installer reloads `nf_conntrack` with `enable_hooks=1`, which
  flushes all iptables rules, unloads netfilter modules and restarts docker,
  only so that the conntrack entries the relay creates are honoured

On kernels that still have legacy x_tables (Debian bookworm 6.1, trixie 6.12,
Ubuntu 24.04) the current code works, so this is not a blocker.

## What the relay uses the kernel for today

All in `mediaproxy/interfaces/system/_conntrack.c`.

1. Forwarding media: `ForwardingRule_init()` creates a conntrack entry with
   DNAT/SNAT (`ATTR_DNAT_*`, `ATTR_SNAT_*`, `ATTR_TIMEOUT`, `ATTR_MARK`) through
   libnetfilter_conntrack over netlink, and `ExpireWatcher` listens for its
   destruction. This does not involve iptables and stays as it is.

2. Inhibitor rules, legacy `raw` table: before creating the conntrack entry,
   `ForwardingRule_init()` appends two `PREROUTING` rules with target
   `NOTRACK`, one per direction (caller remote -> caller local, callee remote
   -> callee local, UDP, exact addresses and ports). They stop packets that
   arrive meanwhile from creating a competing conntrack entry. The existing
   entries for both tuples are destroyed, the NAT entry is created and the
   rules are removed again (`remove_inhibitor_rules()`, which deletes in a
   loop to also clean up rules left behind by a crash).

3. NAT table probe, legacy `nat` table: `PyInit__conntrack()` calls
   `iptc_init("nat")` and frees the handle. It fails the module import when
   NAT is not available. Indirectly it makes sure the NAT hooks are
   registered, which conntrack DNAT/SNAT entries need.

Only (2) and (3) depend on legacy iptables.

## Target design

The relay owns one nftables table and creates it at startup:

```
table inet mediaproxy {
    set inhibit {
        type ipv4_addr . inet_service . ipv4_addr . inet_service
    }
    chain raw {
        type filter hook prerouting priority raw; policy accept;
        ip saddr . udp sport . ip daddr . udp dport @inhibit notrack
    }
    chain nat {
        type nat hook prerouting priority dstnat; policy accept;
    }
}
```

- Inhibitor rules become set elements. `ForwardingRule_init()` adds the two
  tuples to `@inhibit` before touching conntrack and removes them afterwards,
  on success and on every error path. Adding and removing set elements is
  cheap and leaves the ruleset itself unchanged.
- Crash cleanup: the table is deleted and recreated at startup (`flush` is not
  enough if the definition changed between versions), so stale elements cannot
  survive a restart. The loop in `remove_inhibitor_rules()` goes away.
- The empty `nat` chain registers the NAT hooks for the conntrack entries and
  replaces the `iptc_init("nat")` probe. Creating it fails cleanly, with a
  clear message, on a kernel without nftables NAT support.
- Because a loaded ruleset now uses conntrack and NAT, the kernel registers
  the conntrack hooks by itself. This should make `nf_conntrack
  enable_hooks=1` unnecessary; verify it before removing the installer code
  (see Testing).
- The table is removed on clean shutdown. Leaving it behind after a crash is
  harmless: an empty set matches nothing.
- `inet` family covers IPv4 now and leaves room for IPv6 later; the relay is
  IPv4-only today, so the set and rule stay IPv4.

### Coexistence

- Other rulesets (docker, firewalld, nftables.service) are not touched: the
  relay only ever adds, changes or deletes its own `mediaproxy` table.
- `nft flush ruleset` (run by sylk-suite's installer and by
  `nftables.service` on restart) removes the table. The relay must notice and
  recreate it, either by checking before every `ForwardingRule_init()` or by
  recreating it when adding a set element fails.
- Docker using `iptables-nft` is fine. Hosts that still load legacy iptables
  modules for other software keep working; the relay no longer needs them.

## Implementation options

A. libnftables from C. Replace the libiptc code in `_conntrack.c` with
   `nft_ctx_new()` and `nft_run_cmd_from_buffer()` calls that run the
   commands above as text (`add element inet mediaproxy inhibit { ... }`).
   Smallest change, keeps everything in the extension, one more C library.

B. python3-nftables from Python. Keep `_conntrack.c` for conntrack only and
   manage the table and set from `mediaproxy/interfaces/system/` in Python
   (JSON API). Easier to read and debug. The inhibitor elements must then be
   added before, and removed after, the `ForwardingRule()` call, so the
   conntrack part of `ForwardingRule_init()` has to be callable on its own.

C. libnftnl/libmnl netlink directly. Most control, most code; no reason to
   prefer it here.

Option A is the least disruptive. Parsing text commands costs well under a
millisecond per call, which is negligible next to call setup.

## Packaging changes

- Build-Depends: replace `libiptc-dev` with `libnftables-dev` (option A) or add
  `python3-nftables` to Depends (option B). Keep `libnetfilter-conntrack-dev`.
- `setup.py`: link against `nftables` instead of `ip4tc` (option A).
- Depends: drop `iptables` from mediaproxy-common.
- `debian/mediaproxy-relay.service`: remove the `ExecStartPre=modprobe` line
  added in 4.1.4. The nftables modules are loaded on demand by the kernel.
- Document the `mediaproxy` table in README and the man page.

## sylk-suite follow-up

Once verified:

- remove `ensure_conntrack_hooks_enabled()`, `/etc/modprobe.d/nf_conntrack.conf`
  and the module reload / docker restart from `install.py`
- keep the sysctl file (`net.ipv4.ip_forward`, `net.netfilter.nf_conntrack_acct`),
  the relay still needs both
- drop `nftables` from the installer's dependencies if nothing else uses the
  `nft` command

## Testing

On Debian bookworm, Debian trixie and one Ubuntu LTS, each with:

1. A kernel that has legacy x_tables, and one built without them (or with
   `iptable_raw`, `iptable_nat`, `ip_tables` blacklisted), to prove the
   relay no longer needs them.
2. Without `enable_hooks=1`: confirm conntrack entries created by the relay
   are honoured and RTP flows both ways, including when docker is installed
   and when no other ruleset exists.
3. Call between two NATed clients through the relay: `discovered peer` in the
   log, non-zero byte and packet counters, audio both ways, session removed
   on BYE and on media timeout.
4. Relay restart and `kill -9` during a call: table recreated, no stale set
   elements, existing conntrack entries expire as before.
5. `nft flush ruleset` and `systemctl restart docker` while the relay runs:
   the next call still works.
6. `nft list table inet mediaproxy` shows the table, and set elements appear
   only during the short setup of each forwarding rule.

## Open questions

- Is `notrack` in a `priority raw` prerouting chain enough on all target
  kernels, or does the inhibitor also need an output-path rule for locally
  generated packets? Today's code only handles prerouting.
- Should the conntrack `mark` the relay sets be matched anywhere in the new
  table (e.g. for accounting), or stay as it is?
- Keep a fallback to libiptc for old kernels without nftables NAT (pre-4.x)?
  Probably not: every supported distribution has nftables.
