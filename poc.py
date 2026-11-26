"""synprobe Day 1 PoC: raw IPv4/TCP SYN wire builder, RFC 1071 checksums, and RTT probe."""

from __future__ import annotations

import argparse
import errno
import json
import os
import random
import select
import socket
import struct
import sys
import time
from datetime import UTC, datetime

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_VLAN_8021Q = 0x8100
ETHERTYPE_VLAN_8021AD = 0x88A8

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10


def format_utc_ts(epoch_sec: float | None = None) -> str:
    """Format an epoch timestamp as an ISO-8601 UTC string."""
    ts = time.time() if epoch_sec is None else epoch_sec
    return datetime.fromtimestamp(ts, tz=UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def ones_complement_checksum(data: bytes) -> int:
    """Compute the RFC 1071 16-bit one's-complement checksum."""
    if len(data) % 2 == 1:
        data = data + b"\x00"
    total = 0
    for idx in range(0, len(data), 2):
        total += (data[idx] << 8) | data[idx + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ipv4_header_checksum(header: bytes) -> int:
    """Compute the IPv4 header checksum over an unpacked header slice."""
    return ones_complement_checksum(header)


def tcp_ipv4_checksum(src_ip: str, dst_ip: str, tcp_segment: bytes) -> int:
    """Compute the TCP checksum using the IPv4 pseudo-header and segment bytes."""
    pseudo_header = (
        socket.inet_aton(src_ip)
        + socket.inet_aton(dst_ip)
        + struct.pack("!BBH", 0, socket.IPPROTO_TCP, len(tcp_segment))
    )
    return ones_complement_checksum(pseudo_header + tcp_segment)


def build_ipv4_tcp_syn(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    seq: int,
    ttl: int = 64,
    window: int = 64240,
    ip_id: int | None = None,
    options: bytes = b"",
) -> bytes:
    """Build a raw IPv4 + TCP SYN packet with verified RFC 1071 checksums."""
    if len(options) % 4 != 0:
        options = options + b"\x00" * (4 - (len(options) % 4))
    data_offset_words = (20 + len(options)) // 4
    if data_offset_words > 15:
        raise ValueError("tcp options exceed maximum header length")

    tcp_header_zero = struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        seq & 0xFFFFFFFF,
        0,
        (data_offset_words << 4),
        TCP_SYN,
        window,
        0,
        0,
    )
    tcp_checksum = tcp_ipv4_checksum(src_ip, dst_ip, tcp_header_zero + options)
    tcp_segment = (
        struct.pack(
            "!HHIIBBHHH",
            src_port,
            dst_port,
            seq & 0xFFFFFFFF,
            0,
            (data_offset_words << 4),
            TCP_SYN,
            window,
            tcp_checksum,
            0,
        )
        + options
    )

    pkt_ip_id = random.randint(1, 0xFFFF) if ip_id is None else (ip_id & 0xFFFF)
    total_len = 20 + len(tcp_segment)
    # Use DF (0x4000) so middleboxes return ICMP fragmentation-needed instead of silent splits.
    ip_header_zero = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        pkt_ip_id,
        0x4000,
        ttl & 0xFF,
        socket.IPPROTO_TCP,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    ip_check = ipv4_header_checksum(ip_header_zero)
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        pkt_ip_id,
        0x4000,
        ttl & 0xFF,
        socket.IPPROTO_TCP,
        ip_check,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    return ip_header + tcp_segment


def unwrap_ethernet_ipv4(frame: bytes) -> bytes | None:
    """Strip Ethernet II and optional 802.1Q/802.1ad VLAN tags if EtherType is IPv4."""
    if len(frame) < 14:
        return None
    ethertype = struct.unpack_from("!H", frame, 12)[0]
    offset = 14
    while ethertype in (ETHERTYPE_VLAN_8021Q, ETHERTYPE_VLAN_8021AD):
        if len(frame) < offset + 4:
            return None
        ethertype = struct.unpack_from("!H", frame, offset + 2)[0]
        offset += 4
    if ethertype != ETHERTYPE_IPV4:
        return None
    return frame[offset:]


def parse_ipv4_tcp(buf: bytes) -> dict[str, object] | None:
    """Decode a raw IPv4 + TCP packet buffer into normalized header fields."""
    if len(buf) < 40:
        return None
    ver_ihl, _, total_len, ip_id, flags_frag, ttl, proto, _, src_raw, dst_raw = (
        struct.unpack_from("!BBHHHBBH4s4s", buf, 0)
    )
    if (ver_ihl >> 4) != 4:
        return None
    ihl = (ver_ihl & 0x0F) * 4
    if ihl < 20 or total_len < ihl + 20 or len(buf) < ihl + 20:
        return None
    if proto != socket.IPPROTO_TCP:
        return None
    # Non-initial IP fragments lack the TCP port/seq/flags header.
    if (flags_frag & 0x1FFF) != 0:
        return None

    src_port, dst_port, seq, ack, offset_res, flags, window, checksum, _ = (
        struct.unpack_from("!HHIIBBHHH", buf, ihl)
    )
    tcp_header_len = (offset_res >> 4) * 4
    if tcp_header_len < 20 or len(buf) < ihl + tcp_header_len:
        return None

    return {
        "src_ip": socket.inet_ntoa(src_raw),
        "dst_ip": socket.inet_ntoa(dst_raw),
        "ttl": ttl,
        "ip_id": ip_id,
        "src_port": src_port,
        "dst_port": dst_port,
        "seq": seq,
        "ack": ack,
        "flags": flags,
        "syn_ack": (flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK),
        "rst": bool(flags & TCP_RST),
        "window": window,
        "checksum": checksum,
    }


def correlate_probe_reply(
    reply: dict[str, object],
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    seq: int,
) -> str | None:
    """Match an inbound IPv4/TCP reply against an outbound SYN probe tuple."""
    if (
        reply["src_ip"] != dst_ip
        or reply["dst_ip"] != src_ip
        or reply["src_port"] != dst_port
        or reply["dst_port"] != src_port
    ):
        return None

    expected_ack = (seq + 1) & 0xFFFFFFFF
    if reply["syn_ack"] and reply["ack"] == expected_ack:
        return "syn_reply"
    if reply["rst"] and reply["ack"] in (expected_ack, 0):
        return "syn_rst"
    return None


def make_event(
    event: str,
    severity: str,
    src: dict[str, object],
    dst: dict[str, object],
    detail: dict[str, object],
    ts_epoch: float | None = None,
) -> dict[str, object]:
    """Build a normalized JSONL event matching the NetSec portfolio schema."""
    return {
        "ts": format_utc_ts(ts_epoch),
        "tool": "synprobe",
        "event": event,
        "severity": severity,
        "src": src,
        "dst": dst,
        "detail": detail,
    }


def resolve_source_ip(target_ip: str) -> str:
    """Determine the local IPv4 source address selected by OS routing for target_ip."""
    if target_ip.startswith("127."):
        return "127.0.0.1"
    probe_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe_sock.connect((target_ip, 80))
        return str(probe_sock.getsockname()[0])
    finally:
        probe_sock.close()


def probe_once_raw(
    target_ip: str,
    dst_port: int,
    timeout: float,
    ttl: int,
) -> dict[str, object]:
    """Send a single raw IPv4 TCP SYN and measure SYN/ACK or RST latency."""
    src_ip = resolve_source_ip(target_ip)
    src_port = random.randint(40000, 60999)
    seq = random.randint(1, 0xFFFFFFFF)
    pkt = build_ipv4_tcp_syn(src_ip, target_ip, src_port, dst_port, seq, ttl=ttl)

    tx_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    rx_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    try:
        tx_sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        rx_sock.setblocking(False)
        t0 = time.perf_counter()
        tx_sock.sendto(pkt, (target_ip, 0))
        deadline = t0 + timeout

        while True:
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                return make_event(
                    "syn_timeout",
                    "warn",
                    {"ip": src_ip, "port": src_port},
                    {"ip": target_ip, "port": dst_port},
                    {"mode": "raw", "seq": seq, "timeout_ms": round(timeout * 1000.0, 3)},
                )
            ready, _, _ = select.select([rx_sock], [], [], remaining)
            if not ready:
                continue
            buf, _ = rx_sock.recvfrom(65535)
            t1 = time.perf_counter()
            reply = parse_ipv4_tcp(buf)
            if reply is None:
                continue
            match_kind = correlate_probe_reply(
                reply, src_ip, target_ip, src_port, dst_port, seq
            )
            if match_kind is None:
                continue
            rtt_ms = round((t1 - t0) * 1000.0, 3)
            severity = "info" if match_kind == "syn_reply" else "warn"
            return make_event(
                match_kind,
                severity,
                {"ip": src_ip, "port": src_port},
                {"ip": target_ip, "port": dst_port},
                {
                    "mode": "raw",
                    "rtt_ms": rtt_ms,
                    "ttl": reply["ttl"],
                    "window": reply["window"],
                    "ip_id": reply["ip_id"],
                    "seq": seq,
                    "ack": reply["ack"],
                },
            )
    finally:
        tx_sock.close()
        rx_sock.close()


def probe_once_connect(
    target_ip: str,
    dst_port: int,
    timeout: float,
) -> dict[str, object]:
    """Measure non-blocking TCP handshake completion or RST without sending L7 bytes."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setblocking(False)
    src_ip = resolve_source_ip(target_ip)
    src_port = 0
    try:
        t0 = time.perf_counter()
        err = sock.connect_ex((target_ip, dst_port))
        bound_ip, src_port = sock.getsockname()[:2]
        if bound_ip != "0.0.0.0":
            src_ip = bound_ip
        if err == 0:
            rtt_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            return make_event(
                "syn_connect_ok",
                "info",
                {"ip": src_ip, "port": src_port},
                {"ip": target_ip, "port": dst_port},
                {"mode": "connect", "rtt_ms": rtt_ms},
            )

        in_progress = {errno.EINPROGRESS, errno.EALREADY, errno.EWOULDBLOCK, 10035, 10036}
        if err not in in_progress:
            rtt_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            return make_event(
                "syn_connect_rst",
                "warn",
                {"ip": src_ip, "port": src_port},
                {"ip": target_ip, "port": dst_port},
                {"mode": "connect", "rtt_ms": rtt_ms, "errno": err},
            )

        _, writable, exceptional = select.select([], [sock], [sock], timeout)
        t1 = time.perf_counter()
        rtt_ms = round((t1 - t0) * 1000.0, 3)
        if not writable and not exceptional:
            return make_event(
                "syn_timeout",
                "warn",
                {"ip": src_ip, "port": src_port},
                {"ip": target_ip, "port": dst_port},
                {"mode": "connect", "timeout_ms": round(timeout * 1000.0, 3)},
            )

        so_error = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
        if so_error == 0:
            return make_event(
                "syn_connect_ok",
                "info",
                {"ip": src_ip, "port": src_port},
                {"ip": target_ip, "port": dst_port},
                {"mode": "connect", "rtt_ms": rtt_ms},
            )
        return make_event(
            "syn_connect_rst",
            "warn",
            {"ip": src_ip, "port": src_port},
            {"ip": target_ip, "port": dst_port},
            {"mode": "connect", "rtt_ms": rtt_ms, "errno": so_error},
        )
    finally:
        sock.close()


def run_self_test() -> None:
    """Verify RFC 1071 checksums, IPv4/TCP serialization, VLAN unwrap, and correlation."""
    # RFC 1071 Section 3 canonical even-byte vector (0x0001 + 0xf203 + 0xf4f5 + 0xf6f7 -> 0x220d).
    rfc_vec = bytes.fromhex("0001f203f4f5f6f7")
    assert ones_complement_checksum(rfc_vec) == 0x220D

    # Odd-length byte sequence exercises zero-padding invariant.
    odd_vec = bytes.fromhex("0001f203f4f5f6")
    assert ones_complement_checksum(odd_vec) == ones_complement_checksum(odd_vec + b"\x00")

    src_ip, dst_ip = "192.0.2.10", "198.51.100.20"
    src_port, dst_port, seq = 51234, 443, 0x11223344
    mss_opt = b"\x02\x04\x05\xb4"
    pkt = build_ipv4_tcp_syn(
        src_ip, dst_ip, src_port, dst_port, seq, ttl=64, ip_id=0x1234, options=mss_opt
    )
    assert len(pkt) == 44
    assert ipv4_header_checksum(pkt[:20]) == 0
    assert tcp_ipv4_checksum(src_ip, dst_ip, pkt[20:]) == 0

    parsed_syn = parse_ipv4_tcp(pkt)
    assert parsed_syn is not None
    assert parsed_syn["src_ip"] == src_ip
    assert parsed_syn["dst_ip"] == dst_ip
    assert parsed_syn["src_port"] == src_port
    assert parsed_syn["dst_port"] == dst_port
    assert parsed_syn["seq"] == seq
    assert parsed_syn["flags"] == TCP_SYN
    assert parsed_syn["ttl"] == 64

    # Construct 802.1Q-tagged Ethernet frame carrying a SYN/ACK reply.
    tcp_reply = struct.pack(
        "!HHIIBBHHH",
        dst_port,
        src_port,
        0xAABBCCDD,
        (seq + 1) & 0xFFFFFFFF,
        (5 << 4),
        TCP_SYN | TCP_ACK,
        65535,
        0,
        0,
    )
    ip_reply = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        40,
        0x5566,
        0x4000,
        57,
        socket.IPPROTO_TCP,
        0,
        socket.inet_aton(dst_ip),
        socket.inet_aton(src_ip),
    )
    eth_vlan = (
        b"\x00\x00\x5e\x00\x53\x01\x00\x00\x5e\x00\x53\x02"
        + struct.pack("!HHH", ETHERTYPE_VLAN_8021Q, 100, ETHERTYPE_IPV4)
        + ip_reply
        + tcp_reply
    )
    unwrapped = unwrap_ethernet_ipv4(eth_vlan)
    assert unwrapped is not None
    parsed_reply = parse_ipv4_tcp(unwrapped)
    assert parsed_reply is not None
    assert correlate_probe_reply(parsed_reply, src_ip, dst_ip, src_port, dst_port, seq) == "syn_reply"

    # Wrong ack must not match as a valid SYN/ACK reply.
    bad_reply = dict(parsed_reply, ack=seq)
    assert correlate_probe_reply(bad_reply, src_ip, dst_ip, src_port, dst_port, seq) is None

    # RST reply correlation must match syn_rst.
    rst_reply = dict(parsed_reply, flags=TCP_RST | TCP_ACK, syn_ack=False, rst=True)
    assert correlate_probe_reply(rst_reply, src_ip, dst_ip, src_port, dst_port, seq) == "syn_rst"

    ev = make_event(
        "syn_reply",
        "info",
        {"ip": src_ip, "port": src_port},
        {"ip": dst_ip, "port": dst_port},
        {"rtt_ms": 1.25, "ttl": 57},
        ts_epoch=1700000000.0,
    )
    encoded = json.dumps(ev)
    assert '"tool": "synprobe"' in encoded
    assert '"event": "syn_reply"' in encoded

    print("self-test passed: rfc1071 checksums, ipv4/tcp syn, 802.1q unwrap, and correlation verified")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments for the Day 1 synprobe PoC."""
    parser = argparse.ArgumentParser(
        prog="synprobe",
        description="Minimal Day 1 raw SYN/ACK handshake latency & RST probe PoC.",
    )
    parser.add_argument("--test", action="store_true", help="Run deterministic offline self-test.")
    parser.add_argument("--target", help="Target IPv4 address (lab/loopback only).")
    parser.add_argument("--port", type=int, default=80, help="Target TCP port (default: 80).")
    parser.add_argument("--count", type=int, default=4, help="Number of probes to send (default: 4).")
    parser.add_argument("--interval", type=float, default=0.5, help="Seconds between probes (default: 0.5).")
    parser.add_argument("--timeout", type=float, default=2.0, help="Reply timeout in seconds (default: 2.0).")
    parser.add_argument("--ttl", type=int, default=64, help="Outbound IPv4 TTL in raw mode (default: 64).")
    parser.add_argument(
        "--mode",
        choices=("auto", "raw", "connect"),
        default="auto",
        help="Probe transport mode (default: auto).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Run the synprobe Day 1 PoC CLI."""
    args = parse_args(argv)
    if args.test:
        run_self_test()
        return 0

    if not args.target:
        print("error: --target <ipv4> or --test is required", file=sys.stderr)
        return 2
    if not (1 <= args.port <= 65535):
        print("error: --port must be between 1 and 65535", file=sys.stderr)
        return 2
    if args.count < 1 or args.interval < 0 or args.timeout <= 0:
        print("error: invalid count, interval, or timeout", file=sys.stderr)
        return 2

    try:
        target_ip = socket.gethostbyname(args.target)
    except OSError as exc:
        print(f"error: failed to resolve target '{args.target}': {exc}", file=sys.stderr)
        return 2

    mode = args.mode
    if mode == "auto":
        if os.name == "nt":
            print(
                "notice: windows winsock blocks raw TCP SYN injection; using --mode connect",
                file=sys.stderr,
            )
            mode = "connect"
        else:
            mode = "raw"

    if mode == "raw" and os.name == "nt":
        print(
            "error: raw IPPROTO_RAW TCP SYN sockets are blocked on Windows Winsock; run in WSL2 or use --mode connect",
            file=sys.stderr,
        )
        return 2

    for idx in range(args.count):
        try:
            if mode == "raw":
                event = probe_once_raw(target_ip, args.port, args.timeout, args.ttl)
            else:
                event = probe_once_connect(target_ip, args.port, args.timeout)
        except PermissionError:
            print(
                "error: raw TCP probing requires CAP_NET_RAW or root privileges",
                file=sys.stderr,
            )
            return 2
        print(json.dumps(event), flush=True)
        if idx + 1 < args.count and args.interval > 0:
            time.sleep(args.interval)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
