# DEVLOG.md — synprobe Engineering Journal

## 2026-11-26 — Day 1: Bootstrap PoC & RFC 1071 Wire Primitives

### Design Notes
- Initialized repository for Month 1, Project 3 (`synprobe`) at `d:\agent 009\synprobe`.
- Informed by architectural survey of 13 GitHub probing/monitoring repositories (`masscan`, `zmap`, `naabu`, `RustScan`, `sx`, `nmap`, `tcping`, `trippy`, `gping`, `hping`, `tcpprobe`), targeting half-open raw `SYN` latency plus `TTL`/`RST`/jitter anomaly telemetry rather than bulk port discovery or L7 `connect()` polling.
- Implemented minimal zero-dependency Day 1 PoC in `poc.py`:
  - `ones_complement_checksum`, `ipv4_header_checksum`, `tcp_ipv4_checksum` (handles odd-length payloads/options via zero padding).
  - `build_ipv4_tcp_syn` packing 20-byte IPv4 (`DF=0x4000`) + 20-byte TCP `SYN` (plus optional 4-byte aligned TCP options such as MSS).
  - `unwrap_ethernet_ipv4` peeling Ethernet II and 802.1Q/802.1ad VLAN tags.
  - `parse_ipv4_tcp` validating IPv4 IHL, TCP protocol, fragment offset (`frag_offset == 0`), and TCP data offset.
  - `correlate_probe_reply` matching `(src_ip, dst_ip, src_port, dst_port)` and verifying `ack == (seq + 1) & 0xFFFFFFFF` for `SYN/ACK` (`syn_reply`) or `RST` (`syn_rst`).
  - Dual transport: `--mode raw` (`AF_INET`, `SOCK_RAW`, `IP_HDRINCL`) on Linux/WSL2 and `--mode connect` unprivileged fallback on Windows (where Winsock blocks raw TCP `SYN` injection).
- Emits normalized JSONL events matching `neighwatch` and `dnswatch` (`ts`, `tool`, `event`, `severity`, `src`, `dst`, `detail`).

### Bug Discovery & Platform Quirks
- **Windows timer granularity:** `time.monotonic()` on Windows has ~15.6 ms tick granularity, rounding loopback RTTs to `0.0`. Switched RTT timing to `time.perf_counter()` for microsecond resolution (`0.172`–`0.503` ms on loopback).
- **Windows loopback RST delay:** Unprivileged non-blocking `connect_ex()` on Windows `127.0.0.1` against a closed port takes ~1007 ms before raising `WSAECONNREFUSED` (`10061`), causing short `0.5s` timeouts to report `syn_timeout` instead of `syn_connect_rst`.
- **Non-blocking `getsockname()`:** Reading `getsockname()` immediately after `WSAEWOULDBLOCK` returns `0.0.0.0` before connection completion; resolved local source IP explicitly via `resolve_source_ip()` as fallback.

### Verification
- `ruff check poc.py`: passed (`0` errors).
- `python poc.py --test`: passed (`self-test passed: rfc1071 checksums, ipv4/tcp syn, 802.1q unwrap, and correlation verified`).
- Loopback probe (`127.0.0.1`): open listener emitted `syn_connect_ok` (`0.503` ms, `0.172` ms); closed port emitted `syn_connect_rst` (`1007.707` ms, `errno: 10061`); `--mode raw` on Windows exited `2` with Winsock diagnostic.
- WSL2 Ubuntu check: `python3 poc.py --test` passed; `--mode raw` exited `2` with `CAP_NET_RAW` diagnostic as expected without privileges.

### Remote Bootstrap
- Published repository to GitHub: `netequator/synprobe` (commit `6a69b2a`).
- Configured topics: `tcp`, `network-security`, `packet-analysis`, `python3`, `rfc1071`, `latency`.
- Filed tracking Issue #1: `extract synprobe package layout and add deterministic pytest suite` (https://github.com/netequator/synprobe/issues/1).

### Next Steps (Day 2)
- Extract modular package (`synprobe/checksum.py`, `synprobe/wire.py`, `synprobe/stats.py`, `synprobe/cli.py`, `pyproject.toml`) while keeping `poc.py` as a backward-compatible shim.
- Build deterministic `pytest` suite covering RFC 1071 odd-length vectors, malformed/fragmented headers, and correlation edge cases.
- Implement stateless ISN sequence cookies, RFC 3550 jitter, and `p50`/`p95`/`p99` latency quantiles.
