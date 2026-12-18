import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from traceroute import (
    Hop,
    build_icmp_echo,
    checksum,
    parse_icmp_reply,
)


def fake_ipv4_packet(icmp_type: int, icmp_code: int = 0) -> bytes:
    """Minimal IPv4 header (20 bytes) + ICMP header (8 bytes)."""
    ip_header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28, 1, 0, 64, 1, 0,
                            b"\xc0\xa8\x01\x01", b"\xc0\xa8\x01\x02")
    icmp_header = struct.pack("!BBHHH", icmp_type, icmp_code, 0, 1, 1)
    return ip_header + icmp_header


class TestChecksum(unittest.TestCase):
    def test_known_value(self):
        # RFC 1071 example: checksum of 0001 f203 f4f5 f6f7 is 220d.
        data = bytes.fromhex("0001f203f4f5f6f7")
        self.assertEqual(checksum(data), 0x220D)

    def test_echo_packet_checksum_validates_to_zero(self):
        packet = build_icmp_echo(1234, 1)
        self.assertEqual(checksum(packet), 0)


class TestParseIcmpReply(unittest.TestCase):
    def test_time_exceeded(self):
        self.assertEqual(parse_icmp_reply(fake_ipv4_packet(11)), (11, 0))

    def test_destination_unreachable(self):
        self.assertEqual(parse_icmp_reply(fake_ipv4_packet(3, 3)), (3, 3))

    def test_echo_reply(self):
        self.assertEqual(parse_icmp_reply(fake_ipv4_packet(0)), (0, 0))

    def test_too_short(self):
        self.assertIsNone(parse_icmp_reply(b"\x45\x00\x00"))


class TestHopFormat(unittest.TestCase):
    def test_format_with_rtts(self):
        hop = Hop(ttl=1, address="192.168.1.1", rtts_ms=[1.2, 1.1, None])
        line = hop.format()
        self.assertIn("192.168.1.1", line)
        self.assertIn("1.200 ms", line)
        self.assertIn("*", line)

    def test_format_no_reply(self):
        hop = Hop(ttl=3, address=None, rtts_ms=[None, None, None])
        self.assertTrue(hop.format().strip().startswith("3"))


if __name__ == "__main__":
    unittest.main()


class TestHopDict(unittest.TestCase):
    def test_to_dict(self):
        hop = Hop(ttl=2, address="10.0.0.1", rtts_ms=[8.4312, None, 8.4],
                  reached_destination=False)
        d = hop.to_dict()
        self.assertEqual(d["hop"], 2)
        self.assertEqual(d["address"], "10.0.0.1")
        self.assertEqual(d["rtts_ms"], [8.431, None, 8.4])
        self.assertFalse(d["reached_destination"])
