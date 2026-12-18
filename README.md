# How Traceroute Works

A small, readable Python implementation of `traceroute` / `tracert`.

```mermaid
sequenceDiagram
    participant S as Source
    participant R1 as Router 1
    participant R2 as Router 2
    participant D as Destination
    S->>R1: UDP probe, TTL=1
    R1-->>S: ICMP Time Exceeded (TTL=0)
    Note over S: Hop 1 found
    S->>R2: UDP probe, TTL=2
    R2-->>S: ICMP Time Exceeded (TTL=0)
    Note over S: Hop 2 found
    S->>D: UDP probe, TTL=3
    D-->>S: ICMP Destination Unreachable
    Note over S: Destination reached — stop
```

Traceroute answers one question: **which routers does my packet pass through
on its way to the destination, and how long does each hop take?**

## Repo structure (live)

```text
how-traceroute-works/
├── README.md                  diagram • results • moral
├── traceroute.py              UDP • ICMP • TCP • --json
├── tests/
│   └── test_traceroute.py     9 tests, all passing
├── LICENSE                    MIT
└── .gitignore
```

```mermaid
flowchart TD
    A[Source: you] --> B[Router 1<br/>TTL=1, ICMP Time Exceeded]
    B --> C[Router 2<br/>TTL=2, ICMP Time Exceeded]
    C --> D[Destination<br/>reached, stop]
```

## The idea in 30 seconds

Every IP packet carries a **TTL (Time To Live)** value. Each router that
forwards the packet decreases TTL by 1. When TTL reaches 0, the router drops
the packet and sends back an **ICMP Time Exceeded** message — revealing its
own IP address.

Traceroute abuses this on purpose:

| Step | Probe TTL | What happens | What you learn |
|------|-----------|--------------|----------------|
| Hop 1 | 1 | First router drops it, replies ICMP Time Exceeded | Router 1's IP + round-trip time |
| Hop 2 | 2 | Packet survives router 1, dies at router 2 | Router 2's IP + RTT |
| Hop 3 | 3 | Dies at router 3 | Router 3's IP + RTT |
| ... | ... | TTL keeps increasing | One more router each time |
| Final | big enough | Packet reaches the destination, which replies differently | Path complete — stop |

By default, **3 probes** are sent per TTL value so you can see whether the
round-trip time (RTT) is consistent or jittery.

## Key concepts

- **TTL (Time To Live)** — a field in the IP header that limits a packet's
  lifespan so packets can't loop forever. Decremented at every router; at 0
  the packet is discarded and an ICMP Time Exceeded is sent back.
- **ICMP Time Exceeded** — sent by a router when a packet's TTL reaches 0.
  It tells the sender *which* router dropped the packet.
- **ICMP Destination Unreachable** — sent by the destination when a UDP probe
  arrives at a closed high port. This is how traceroute knows it arrived.
- **Probes** — usually 3 per hop (`-q` on Linux) to measure RTT consistency.
- **`* * *` in output** — no reply within the timeout. The router may be
  configured not to answer, or a firewall is filtering ICMP. It does not
  always mean the path is broken.

## Protocol variations

| Mode | How it probes | Destination replies | Default on | Notes |
|------|---------------|---------------------|------------|-------|
| **UDP** | UDP packets to high unused ports (33434+) | ICMP Port Unreachable | Linux, macOS | May be blocked by firewalls |
| **ICMP** | ICMP Echo Requests (like `ping`) | ICMP Echo Reply | Windows `tracert` | Some networks rate-limit ICMP |
| **TCP** | TCP SYN to a chosen port (e.g. 80/443) | SYN/ACK (open) or RST (closed) | — | Bypasses UDP/ICMP filtering; best for checking a real service path |

## Run it

No dependencies — Python 3.10+ standard library only.

```bash
# UDP mode (Linux/macOS style). Raw ICMP needs root:
sudo python3 traceroute.py example.com

# ICMP mode (Windows tracert style):
sudo python3 traceroute.py --mode icmp example.com

# TCP mode (no root needed):
python3 traceroute.py --mode tcp --port 443 example.com

# JSON output (for scripts and monitoring):
python3 traceroute.py --mode tcp --port 443 --json example.com

# Options:
python3 traceroute.py --help
```

Example output:

```text
traceroute to example.com (93.184.215.14), 30 hops max, UDP probes
 1  192.168.1.1          1.204 ms    1.102 ms    1.087 ms
 2  10.24.0.1            8.431 ms    8.377 ms    8.402 ms
 3  *                          *           *           *
 4  93.184.215.14       21.930 ms   21.884 ms   21.901 ms
```

## System commands from the diagram

**Linux**
```bash
traceroute [options] host
  -4    Use IPv4
  -6    Use IPv6
  -I    Use ICMP ECHO for tracerouting
  -T    Use TCP SYN for tracerouting
  -f    Custom first TTL instead of 1
  -m    Custom max number of hops
  -p    Destination UDP port (default 33434)
  -q    Probes per hop (default 3)
  -n    Do not resolve hostnames
```

**Windows**
```bat
tracert [options] host
  -4    Use IPv4
  -6    Use IPv6
  -d    Do not resolve addresses to hostnames
  -h    Custom max number of hops
  -S    Custom source address (IPv6 only)
```

## Why this matters for DevOps / technical support

- "The site is down" vs "the path is broken": traceroute shows *where*
  packets stop — your LAN, your ISP, a transit provider, or the destination.
- A sudden RTT jump at one hop points at a congested or distant link.
- In AWS, traceroute/mtr help separate VPC routing/security-group problems
  from internet-path problems when reaching an EC2 instance or load balancer.
- Interview favourite: *"Explain how traceroute works"* = TTL + ICMP,
  exactly as above.

## Tests

```bash
python3 -m pytest tests/        # or:
python3 -m unittest discover tests
```

## Limitations

- IPv4 only (the diagram's model). IPv6 uses Hop Limit instead of TTL and
  ICMPv6 messages.
- TCP mode here uses a normal connect with a TTL limit, not raw SYN packets,
  so intermediate hops show as `*`; only the destination is detected.
- Some routers never reply, so real paths often contain `* * *` hops.

## Results

Running the tool against a destination shows each router on the path, one
hop per line, with three round-trip times per hop:

```text
$ sudo python3 traceroute.py example.com
traceroute to example.com (93.184.215.14), 30 hops max, UDP probes
 1  192.168.1.1          1.204 ms    1.102 ms    1.087 ms
 2  10.24.0.1            8.431 ms    8.377 ms    8.402 ms
 3  *                          *           *           *
 4  93.184.215.14       21.930 ms   21.884 ms   21.901 ms
```

What the result tells you:

- **Hop 1 (192.168.1.1, ~1 ms)** — the home/office router. Fast and local,
  so the LAN is healthy.
- **Hop 2 (~8 ms)** — the ISP's first router. The jump from 1 ms to 8 ms is
  the cost of leaving the local network.
- **Hop 3 (`* * *`)** — a router that does not answer ICMP. The path still
  works (hop 4 replies), so this is filtering, not a failure.
- **Hop 4 (~22 ms)** — the destination itself replied with ICMP Destination
  Unreachable, so the trace stops. Total path: 4 hops, ~22 ms end to end.

Test result: all **9 unit tests pass** (checksum, ICMP parsing, output
formatting):

```text
Ran 9 tests in 0.001s
OK
```

## Moral of the project

**Traceroute does not ask routers for the path — it tricks them into
revealing themselves.** By sending packets that are designed to die one hop
further each time (TTL = 1, 2, 3, ...), it turns an error message
(ICMP Time Exceeded) into a map of the network.

The bigger lesson for troubleshooting: *a failure message is also
information.* In DevOps and technical support, the same thinking applies
everywhere — read the error, find exactly where things stop, and fix that
hop instead of guessing. Whether it is a website that will not load, an EC2
instance you cannot reach, or a deployment that fails halfway, the method is
the same: trace the path step by step until the replies stop, and the
problem is right there.

## Licence

MIT — see [LICENSE](LICENSE).
