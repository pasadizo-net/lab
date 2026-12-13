# Pasadizo Lab

Pasadizo Lab puts [Pasadizo](https://github.com/pasadizo-net/pasadizo) behind an emulated Iranian line on one Linux machine and reports how each protocol fares. It builds three network namespaces (a client, a filter and a server), gives the line between them the delay, bursty loss and policer of a real Zi-tel line, runs a filter that acts as Iran's does (server-name blocking, the grey range, the REALITY-style mismatch cut, forged DNS, dropped or capped UDP, a shutdown allowlist), and measures a direct baseline and Pasadizo tunnels through it. Each run writes a Markdown report for a person and a JSON file for a machine, and `lab compare` shows what got better or worse between two runs.

The lab answers questions such as "does this protocol still connect when QUIC is dropped?", "how fast does a fallback group move to the next exit?", "does any traffic leave the tunnel?" and "did this change make the tunnel slower on a lossy line?", on a laptop, in a minute, without a server abroad.

## Safety

A run changes nothing on the host. The lab re-executes itself in new user, network, mount and PID namespaces and builds everything inside them:

- The default mode needs no privilege. The user namespace maps the caller to root inside the sandbox only; outside, the lab has the caller's rights and no more.
- Before it builds anything, the lab checks that its network namespace holds nothing but a loopback, and refuses to go on otherwise. The hidden agent commands refuse to run outside the sandbox.
- `/run` inside the sandbox is a private tmpfs. The run's certificates, ECH keys, passwords and Pasadizo configurations live there and vanish with the sandbox; only the reports are written to the output directory.
- The lab is PID 1 of its PID namespace, so every process it starts dies with it, also on a crash or a `kill -9`.
- The kernel may load modules on first use (`sch_netem`, `sch_tbf`, `act_police`, `cls_matchall`, `cls_u32`, `nft_queue`, `nfnetlink_queue`, `veth`). That loads code but changes no configuration of the host.

Keep runs short on a machine that carries other work: the built-in checks transfer at most 16 MiB down and 8 MiB up per scenario and stop after 8 seconds.

## Requirements

- Linux with unprivileged user namespaces allowed (`sysctl kernel.unprivileged_userns_clone` is 1, or the distribution's equivalent), or root for `--root`.
- `ip` (iproute2), `tc`, `nft`, `ethtool` and `sysctl` on `PATH`.
- A Pasadizo binary, `pasadizo` on `PATH` by default.
- Go 1.27 to build.

## How to run

```sh
just build                       # or: go build -o lab ./cmd/lab
./lab profiles                   # the built-in profiles
./lab scenarios                  # the scenarios
./lab run                        # zitel profile; direct, hy2-gecko and anytls-ech
./lab run -p zitel -p quic-blocked -s direct -s hy2-gecko -s group-failover
./lab run --profile-file my.toml -s anytls-ech
./lab compare runs/<before>/run.json runs/<after>/run.json
```

`lab run` prints the path of each report. The flags:

| Flag | Default | Meaning |
| --- | --- | --- |
| `--profile`, `-p` | `zitel` | A built-in profile; repeat it to run several in turn. |
| `--profile-file` | | A profile in a TOML file; it may extend a built-in profile. |
| `--scenario`, `-s` | `direct`, `hy2-gecko`, `anytls-ech` | A scenario; repeat it for several. |
| `--pasadizo` | `pasadizo` | The Pasadizo binary. |
| `--gost` | | The [gost](https://github.com/go-gost/gost) v3 binary, for the `gost-icmp` scenario. |
| `--out`, `-o` | `runs` | The directory for the reports. |
| `--house` | | The client configuration of a real Pasadizo client, for the `house` scenario. |
| `--house-outbound` | | Send the probe to this outbound or group of the house configuration instead of its route. |
| `--root` | off | Run as real root, without a user namespace. |
| `--verbose`, `-v` | off | Log every command the lab runs. |

`lab compare --fail` exits with code 2 when anything got worse, for use in CI on a self-hosted runner.

### What works without privilege

Verified on Linux 7.3 with unprivileged user namespaces: creating namespaces with `ip netns` (after the private tmpfs on `/run`), veth pairs, `netem` with the Gilbert-Elliott loss model, `tc` ingress and `clsact` with `police` (matchall and u32 filters), `tbf`, an nftables `inet` table with `queue` verdicts, NFQUEUE with a user-space program and fwmark verdicts, a raw socket to inject resets and forged answers, `sysctl net.ipv4.ip_forward` and `ethtool -K` in the namespaces. Every profile and scenario runs in the default mode.

`--root` exists for hosts that forbid unprivileged user namespaces. It skips the user namespace and keeps the others; it is not tested as often as the default mode.

## Topology

```text
client (10.79.1.2) ── c0 ═ fc ── filter ── fs ═ s0 ── server (10.79.2.2)
                       policer   NFQUEUE   delay and loss
```

The filter sits next to the client, as an ISP's filter does, so a forged DNS answer reaches the client in a few milliseconds while the real one crosses the long haul. The server namespace holds the "internet" on addresses of 198.18.0.0/15, the range RFC 2544 sets aside for benchmarks: eight exits (198.18.1.1 to .8), the web target (198.18.2.1), a "famous" site for the mismatch rule (198.18.3.1), the grey range (198.19.0.1) and the lab's resolver (198.18.2.53). Forged DNS answers point into 10.10.34.0/24, which the filter blackholes. The resolver answers the lab's names itself and acts as a recursive resolver for the zone `t.lab.example`: it forwards each query for that zone to UDP port 53 on the first exit, where a DNS-tunnel server listens, as a real resolver does after it follows the zone's delegation. Segmentation offloads are off on every veth, so the loss model drops real packets rather than 64 KiB super-packets.

## Profiles

A profile is a TOML document in `configs/profiles/`. One may extend another and change only what differs.

| Profile | What it emulates |
| --- | --- |
| `clean` | No delay, no loss, no filter: a check of the lab itself. |
| `zitel` | Zi-tel on a normal day: 83 ms to Europe, about 4 % loss in bursts, a 200 Mbit/s policer. No filter rules. |
| `zitel-evening` | A bad evening: 95 ms, about 6 % loss in longer bursts, an 80 Mbit/s policer. |
| `quic-blocked` | `zitel`, with UDP to any port but DNS dropped. |
| `udp-cut` | `quic-blocked` behind a home router: the filter translates the client's address and drops what its connection tracking finds invalid, as the house's MikroTik does. For carriers that move a datagram tunnel onto TCP, such as `hy2-faketcp`. |
| `quic-capped` | `zitel`, with each UDP flow's upload capped at 1.5 Mbit/s. |
| `sni-filter` | `zitel`, with a block list of server names and a grey range where any name outside an allowlist is cut after six packets. Names come from reassembled TCP hellos and decrypted QUIC Initials. |
| `reality-mismatch` | `zitel`, where a TLS connection with a famous server name to an address that is not that site's ends with an EOF 170 ms after its SYN. |
| `dns-forge` | `zitel`, where a plain DNS query for a filtered name is answered from 10.10.34.x within 2 ms. |
| `fully-encrypted` | `zitel`, with the fully-encrypted heuristic China's filter used in 2023 on the first TCP payload. Off in every other profile: Iran has not been shown to use it. |
| `shutdown-allowlist` | A shutdown: only DNS, and TLS on TCP 443 to an allowed name, pass. |
| `dns-only` | The harshest shutdown: only DNS to the lab's resolver passes, on UDP and TCP port 53. DNS to any other address is dropped too. |
| `dns-only-tci` | `dns-only`, with the base32 rule reported from TCI in November 2026 (see below). |
| `icmp-only` | `zitel` on a route that passes only ICMP, as reported in October 2026 ([net4people #676](https://github.com/net4people/bbs/issues/676)): each TCP or UDP flow but DNS is cut after six packets, both directions counted, other IP protocols are dropped, and ICMP towards the client is capped at 50,000 packets a second. |
| `zitel-filtered` | `zitel` with the server-name filter, the grey range, forged DNS and the mismatch rule together. |

A profile file has these tables; any key left out keeps the parent's value:

```toml
extends = "zitel"
description = "Zi-tel with QUIC dropped and a worse loss."

[line]
rtt = "90ms"

# Gilbert-Elliott: p and r move between the good and the bad state.
[line.loss]
p = 0.02
r = 0.25
bad_loss = 0.70
good_loss = 0.01

[line.policer]
up_mbit = 100
down_mbit = 100
burst_kb = 256

[udp]
mode = "drop"            # pass, drop or cap
allowed_ports = [53]

# A home router in front of the client: NAT, and a drop of what connection
# tracking finds invalid (a TCP segment outside the window it follows).
[router]
masquerade = true
drop_invalid = true
```

The report names the profile after the file, without its extension. `lab profiles` lists the built-in profiles, and the files in `configs/profiles/` show every table (`sni`, `mismatch`, `dns`, `fully_encrypted`, `allowlist`, `dns_only`, `icmp_only`).

The DNS tables of a profile:

```toml
[dns_only]
enabled = true
resolvers = ["198.18.2.53"]   # the only addresses DNS may reach

# The rule reported from TCI: a UDP flow of DNS queries is cut once more than
# `queries` of its last 2 × `queries` queries look like base32. 0 is off.
[dns.base32_cut]
queries = 16

# The lab's recursive resolver for the tunnel zone.
[resolver]
zone = "t.lab.example"
shuffle = true    # reorder A and AAAA records, as many resolvers do
timeout = "2s"    # then SERVFAIL
```

A query name looks like base32 when it has a label of 16 characters or more and every such label uses only a to z and 2 to 7, the alphabet of dnstt and its forks. A long label from an alphabet that holds 0, 1, 8 or 9 almost never passes the test. The rule counts over a window of 2 × `queries` queries, so a short label that misses those digits by chance, as a tunnel's poll query sometimes does, does not cut a flow on its own. Xray's pull request 7457 reports the rule on a TCI line: one UDP socket to 1.1.1.1 got about 16 answers to base32 names and then nothing.

The resolver forwards a query for the zone from a new socket, so with a new source port, and with a new ID. It keeps the question as the client wrote it, sends its own EDNS(0) size of 1232 bytes, keeps the order of the answer's records except within an A or AAAA set when `shuffle` is on, and truncates an answer larger than the client accepts. It answers SERVFAIL when the tunnel server does not answer within `timeout`. It serves UDP only.

## Scenarios

| Scenario | Kind | What runs |
| --- | --- | --- |
| `direct` | direct | No tunnel: the probe reaches the targets itself, so the filter sees every connection. The baseline. |
| `hy2-gecko` | tunnel | Hysteria 2 with Gecko obfuscation. |
| `hy2-salamander` | tunnel | Hysteria 2 with Salamander obfuscation. |
| `hy2` | tunnel | Hysteria 2 without obfuscation, so its QUIC Initial and server name are readable. |
| `hy2-faketcp` | tunnel | Hysteria 2 with Gecko over fake TCP (`fake_tcp`): each QUIC datagram is one segment of a TCP connection that the kernel opened. Needs a Pasadizo with `fake_tcp`. |
| `anytls-ech` | tunnel | AnyTLS with a Chrome uTLS hello and ECH. |
| `icmp-tunnel` | tunnel | Pasadizo's `icmp-tunnel` carrier over ICMP echo, with FEC on lossy lines. |
| `icmp-tunnel-nofec` | tunnel | `icmp-tunnel` with FEC off, so loss is repaired by retransmission only. |
| `gost-icmp` | tunnel | Pasadizo's `gost` outbound with the `icmp` transport (QUIC over ICMP echo) to a gost v3 service with TLS; needs `--gost`. The kernel's echo replies are off in the server namespace while it runs, as gost asks. |
| `group-failover` | group | A fallback group of `hy2-gecko` on exit 1 and `anytls-ech` on exit 2; exit 1 is cut during the run. |
| `house` | house | A real client configuration (`--house`) with its exits moved into the lab; its first exit is cut during the run. |
| `dnstunnel` | tunnel | Pasadizo's DNS tunnel through the lab's resolver to the first exit, with dnstt's base32 names and TXT answers. |
| `dnstunnel-alphabet` | tunnel | The DNS tunnel with the alphabet `v9u8t0s1rqponmlkjihgfedcba765432`, which holds 0, 1, 8 and 9, so its names do not look like base32. |

In a tunnel scenario, a Pasadizo server (or gost, for `gost-icmp`) runs in the server namespace and a Pasadizo client in the client namespace; the probe goes through the client's mixed inbound. The example configurations are in `configs/scenarios/`; the certificates, the ECH key pair and the passwords are made for each run.

In the two DNS-tunnel scenarios the Pasadizo client never talks to the exit: its only peer is the resolver at 198.18.2.53, which forwards the tunnel zone to the server on the first exit. The run makes a new Noise key pair for the server each time. A DNS tunnel carries tens of KB/s and its handshake takes seconds, so these scenarios download 512 KiB and upload 64 KiB instead of 16 and 8 MiB, and their checks wait up to 30 seconds (60 for a transfer) instead of 4 to 15. The rates are still measured over 8 seconds. While they run, the resolver counts as a tunnel endpoint, so their flows to it are not counted as leaving the tunnel.

```sh
./lab run -p dns-only -p dns-only-tci -s dnstunnel -s dnstunnel-alphabet
```

The `house` scenario reads the configuration at run time from the path given and never stores it. It points every Hysteria 2, AnyTLS, Trojan and Shadowsocks outbound at a lab exit, builds a matching server from the outbound's own password and TLS settings with a new certificate and new ECH keys, replaces outbounds it cannot stand up with a stub that always fails (so the groups that name them still load), drops rule sets and settings that need the real host (interfaces, bind addresses, `experimental`), and reports what it changed.

Each scenario runs these checks:

| Check | What it does |
| --- | --- |
| `echo` | 64 random bytes to a TCP echo server and back. |
| `https` | A GET of a small page over TLS. |
| `download` | A 16 MiB download, stopped after 8 seconds. |
| `upload` | An 8 MiB upload, stopped after 8 seconds. |
| `sni-blocked` | TLS with a blocked server name. |
| `sni-grey` | TLS to the grey range with a name outside its allowlist. |
| `sni-grey-allowed` | TLS to the grey range with an allowed name. |
| `sni-mismatch` | TLS with a famous name to another address, held open for a second. |
| `dns-forged` | A plain DNS query for a blocked name (direct only). |
| failover | In `group-failover` and `house`: a request every 250 ms for 16 seconds, with the first exit cut after 5. |

## Reading the report

`report.md` starts with the line and the filter rules, then a summary with one row per scenario:

- **Connect** is the time to the TCP connection, or to the proxy's answer to CONNECT in a tunnel. **HTTPS TTFB** is the time to the first byte of the answer.
- **Download** and **upload** are in Mbit/s, measured from the first byte; an outcome word (`timeout`, `reset`, `eof`, `error`) stands in for a rate that could not be measured.
- **Stalls** counts gaps of more than 500 ms in a transfer.
- **Checks as expected** compares each outcome with what the profile should do to it. Without a tunnel, a blocked name should time out (or reset, if the profile resets), a grey name should be cut, a mismatched one should end in `eof` and a forged DNS answer should be `forged`. Through a tunnel every check should succeed: the filter should see nothing it can act on.
- **Left the tunnel** counts new flows from the client to any address but the exits (and the resolver, in a DNS-tunnel scenario) while a tunnel ran. Anything above zero means traffic went `direct`.
- **Failover** is the time from the cut to the start of the first request that succeeded after the last failure, or `never` when the group did not recover before the watch ended.

Each scenario's section also gives the packets that the filter's connection tracking found invalid while it ran; a profile with the router's `drop_invalid` dropped them. A carrier that fakes TCP must keep this at zero.

Then each scenario has a table of its checks, with the error of every check that failed, and the filter's section lists what it saw: the TLS and QUIC hellos with their server name and JA4, and every rule it applied. The last section prints the commands that built the topology, so the run can be repeated by hand.

`run.json` holds the same data, including every failover sample. `lab compare` reads two of them and reports, scenario by scenario, rates that fell and times that rose by more than 20 %, outcomes that changed and flows that left the tunnel.

## Limits

- IPv4 only.
- The probe speaks HTTP/1.1 over TCP; there is no HTTP/3 target. QUIC is exercised by the Hysteria 2 tunnels, not by the probe.
- Jitter is zero in the built-in profiles, because netem reorders packets when it adds jitter, which a real line does far less.
- The namespaces use the kernel's default TCP congestion control, which the report does not record yet.
- The filter is a model of what is known about Iran's filter, not a copy of it. The fully-encrypted rule follows the published description of the 2023 Chinese heuristic and is deterministic for a given payload.
- The house rewrite cannot stand up VLESS with REALITY, WireGuard endpoints, or outbounds bound to the host's interfaces; they become stubs. Rule sets and geo rules are dropped, so the route follows the configuration's groups and its final outbound only.
- One run uses one machine's CPU for both ends and the filter; on a slow machine the line rate, not the protocol, can be the limit.
- The unit tests run in CI; the end-to-end runs need namespaces and a Pasadizo binary and run by hand (`just smoke`).

## Development

```sh
just test    # unit tests with the race detector
just lint    # golangci-lint
just smoke   # a short run of the zitel profile with direct and hy2-gecko
```

The pure logic (packet, TLS and QUIC parsing, the filter's decisions, profiles, scenarios, reports) is in `internal/domain` and is tested with fixtures, among them a split TLS hello and a real QUIC Initial. The namespaces, the queue, the processes and the probe are in `internal/infra`.

## License

GPL-3.0; see `LICENSE`.

Not affiliated with sing-box.
