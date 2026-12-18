#!/usr/bin/env python3
"""
How Traceroute Works — a small, readable traceroute implementation.

It sends probes with an increasing IP Time To Live (TTL):
  TTL=1  -> first router drops the packet, replies ICMP Time Exceeded
  TTL=2  -> second router replies, and so on...
  ...until the destination itself replies, which means we found the path.

Modes:
  udp   UDP probes to a high, unused port (Linux/macOS default).
        Destination replies ICMP Destination Unreachable (Port Unreachable).
  icmp  ICMP Echo Request probes, like ping (Windows tracert default).
        Destination replies ICMP Echo Reply.
  tcp   TCP connect probes to a chosen port (e.g. 443).
        Helps when firewalls block UDP/ICMP but allow TCP.
        Note: this uses a normal TCP connect with a TTL limit, so it is
        an approximation of a raw SYN traceroute (which needs root).

Receiving ICMP replies needs a raw socket, which usually needs root/admin:
    sudo python3 traceroute.py example.com
    sudo python3 traceroute.py --mode icmp example.com
    python3 traceroute.py --mode tcp --port 443 example.com
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import struct
import sys
import time
from dataclasses import dataclass

ICMP_ECHO_REPLY = 0
ICMP_DEST_UNREACHABLE = 3
ICMP_ECHO_REQUEST = 8
ICMP_TIME_EXCEEDED = 11


@dataclass
class Hop:
    ttl: int
    address: str | None
    rtts_ms: list[float | None]
    reached_destination: bool = False

    def to_dict(self) -> dict:
        return {
            "hop": self.ttl,
            "address": self.address,
            "rtts_ms": [round(r, 3) if r is not None else None for r in self.rtts_ms],
            "reached_destination": self.reached_destination,
        }

    def format(self) -> str:
        times = "  ".join(
            f"{rtt:7.3f} ms" if rtt is not None else "      *   "
            for rtt in self.rtts_ms
        )
        host = self.address or "*"
        return f"{self.ttl:2d}  {host:<18} {times}"


def checksum(data: bytes) -> int:
    """Standard Internet checksum (RFC 1071), used for ICMP packets."""
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_icmp_echo(identifier: int, sequence: int) -> bytes:
    header = struct.pack("!BBHHH", ICMP_ECHO_REQUEST, 0, 0, identifier, sequence)
    payload = b"how-traceroute-works"
    check = checksum(header + payload)
    header = struct.pack("!BBHHH", ICMP_ECHO_REQUEST, 0, check, identifier, sequence)
    return header + payload


def parse_icmp_reply(packet: bytes) -> tuple[int, int] | None:
    """Return (icmp_type, icmp_code) from a raw IPv4 packet, or None."""
    if len(packet) < 28:
        return None
    ip_header_len = (packet[0] & 0x0F) * 4
    if len(packet) < ip_header_len + 8:
        return None
    icmp_type, icmp_code = packet[ip_header_len], packet[ip_header_len + 1]
    return icmp_type, icmp_code


def resolve(host: str) -> str:
    return socket.gethostbyname(host)


def open_icmp_receiver(timeout: float) -> socket.socket:
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    except PermissionError:
        sys.exit(
            "Raw ICMP socket needs root/admin privileges.\n"
            "Try:  sudo python3 traceroute.py <host>\n"
            "Or use TCP mode, which does not need root:\n"
            "      python3 traceroute.py --mode tcp --port 443 <host>"
        )
    sock.settimeout(timeout)
    return sock


def probe_udp_or_icmp(
    mode: str, dest_ip: str, ttl: int, port: int, timeout: float, seq: int
) -> tuple[str | None, float | None, bool]:
    """Send one probe. Return (responder_ip, rtt_ms, reached_destination)."""
    receiver = open_icmp_receiver(timeout)
    if mode == "udp":
        sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    else:
        sender = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    sender.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)

    start = time.perf_counter()
    try:
        if mode == "udp":
            sender.sendto(b"", (dest_ip, port + seq))
        else:
            sender.sendto(build_icmp_echo(os.getpid() & 0xFFFF, seq), (dest_ip, 0))
        while True:
            packet, addr = receiver.recvfrom(2048)
            parsed = parse_icmp_reply(packet)
            if parsed is None:
                continue
            icmp_type, _code = parsed
            rtt = (time.perf_counter() - start) * 1000
            if icmp_type == ICMP_TIME_EXCEEDED:
                return addr[0], rtt, False          # a router on the path
            if icmp_type in (ICMP_DEST_UNREACHABLE, ICMP_ECHO_REPLY):
                return addr[0], rtt, True           # the destination itself
            # Ignore unrelated ICMP messages and keep waiting.
    except socket.timeout:
        return None, None, False
    finally:
        sender.close()
        receiver.close()


def probe_tcp(
    dest_ip: str, ttl: int, port: int, timeout: float
) -> tuple[str | None, float | None, bool]:
    """
    TCP connect with a TTL limit. If TTL expires on the way, the connect
    times out or errors; only the destination can complete/refuse it.
    Intermediate router addresses are not visible without raw sockets,
    so hops before the destination show as '*'.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
    sock.settimeout(timeout)
    start = time.perf_counter()
    try:
        result = sock.connect_ex((dest_ip, port))
        rtt = (time.perf_counter() - start) * 1000
        if result == 0:
            return dest_ip, rtt, True               # port open (SYN/ACK)
        if result in (111, 61):                     # ECONNREFUSED (Linux/macOS)
            return dest_ip, rtt, True               # port closed (RST) = reached
        return None, None, False
    except (socket.timeout, OSError):
        return None, None, False
    finally:
        sock.close()


def traceroute(
    host: str,
    mode: str = "udp",
    max_hops: int = 30,
    probes: int = 3,
    timeout: float = 2.0,
    port: int = 33434,
    first_ttl: int = 1,
    json_output: bool = False,
) -> list[Hop]:
    dest_ip = resolve(host)
    if not json_output:
        print(f"traceroute to {host} ({dest_ip}), {max_hops} hops max, {mode.upper()} probes")
    hops: list[Hop] = []
    seq = 0
    for ttl in range(first_ttl, max_hops + 1):
        address: str | None = None
        rtts: list[float | None] = []
        reached = False
        for _ in range(probes):
            seq += 1
            if mode == "tcp":
                addr, rtt, done = probe_tcp(dest_ip, ttl, port, timeout)
            else:
                addr, rtt, done = probe_udp_or_icmp(mode, dest_ip, ttl, port, timeout, seq)
            address = address or addr
            rtts.append(rtt)
            reached = reached or done
        hop = Hop(ttl=ttl, address=address, rtts_ms=rtts, reached_destination=reached)
        hops.append(hop)
        if not json_output:
            print(hop.format())
        if reached:
            break
    if json_output:
        print(json.dumps({
            "host": host,
            "destination_ip": dest_ip,
            "mode": mode,
            "hops": [h.to_dict() for h in hops],
        }, indent=2))
    return hops


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="How traceroute works — TTL probe demo")
    parser.add_argument("host", help="destination hostname or IP, e.g. example.com")
    parser.add_argument("--mode", choices=["udp", "icmp", "tcp"], default="udp",
                        help="probe type (default: udp, like Linux)")
    parser.add_argument("-m", "--max-hops", type=int, default=30)
    parser.add_argument("-q", "--probes", type=int, default=3,
                        help="probes per hop (default: 3, to measure RTT consistency)")
    parser.add_argument("-w", "--timeout", type=float, default=2.0)
    parser.add_argument("-p", "--port", type=int, default=33434,
                        help="UDP base port (default 33434) or TCP port (try 443)")
    parser.add_argument("-f", "--first-ttl", type=int, default=1)
    parser.add_argument("--json", action="store_true", help="output results as JSON")
    args = parser.parse_args(argv)

    try:
        traceroute(args.host, args.mode, args.max_hops, args.probes,
                   args.timeout, args.port, args.first_ttl, args.json)
    except socket.gaierror:
        print(f"Cannot resolve host: {args.host}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nStopped.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
