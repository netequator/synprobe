# synprobe

## OVERVIEW

Minimal Day 1 Proof of Concept for half-open TCP `SYN -> SYN/ACK` (or `RST`) latency probing, manual RFC 1071 checksum calculation, and normalized JSONL telemetry.

Part of the `netequator` network security micro-tool portfolio (`neighwatch`, `dnswatch`, `synprobe` -> `flowbaseline`).

## USAGE

Run the deterministic offline self-test (verifies RFC 1071 checksums, IPv4/TCP `SYN` framing, 802.1Q VLAN unwrapping, and reply correlation):

```bash
python poc.py --test
```

Probe an explicit lab or loopback target (`--mode connect` runs unprivileged; `--mode raw` sends raw `IP_HDRINCL` `SYN` segments on Linux/WSL2 with `CAP_NET_RAW`):

```bash
python poc.py --target 127.0.0.1 --port 8080 --count 4 --mode connect
```

On Linux / WSL2 with `CAP_NET_RAW`:

```bash
python3 poc.py --target 127.0.0.1 --port 8080 --count 4 --mode raw
```

## LIMITATIONS

- Single-file Day 1 PoC (`poc.py`); package layout, `pytest` suite, and quantile/jitter statistics are queued for Iteration 2+.
- Windows Winsock restricts raw `SOCK_RAW` TCP packet crafting; `--mode auto` selects `connect` on Windows hosts, and `--mode raw` targets Linux `AF_INET`/`IP_HDRINCL` until Npcap L2 injection is added.
- IPv4 only in Day 1; IPv6 and offline `.pcap` replay are not yet implemented.

## TODO

- Extract modular `synprobe/` package (`wire.py`, `checksum.py`, `stats.py`, `cli.py`) and `pytest` suite.
- Add stateless ISN sequence cookies, RFC 3550 jitter, and rolling `p50`/`p95`/`p99` quantiles.
- Add incoming IP `TTL` drift detection and `RST` anomaly fingerprinting.
- Add Windows Npcap L2 injection and deterministic `.pcap` replay.
