# Ethernet Frame Analyzer & Network Diagnostics Tool

A modular C-based network packet analysis tool that reads offline PCAP captures, parses Ethernet and network-layer protocols, filters packets, collects protocol statistics, and identifies selected packet anomalies.

## Features

- **PCAP processing:** Reads offline packet captures using libpcap.
- **Ethernet II parsing:** Extracts source MAC, destination MAC and EtherType.
- **IPv4 parsing:** Extracts IPv4 header information and identifies transport protocols.
- **ARP parsing:** Extracts sender and target hardware and protocol addresses.
- **TCP analysis:** Extracts ports, sequence numbers, acknowledgement numbers and TCP flags.
- **UDP analysis:** Extracts ports, datagram length and checksum.
- **Packet filtering:** Supports filtering by TCP, UDP, ARP and IPv4.
- **Protocol statistics:** Counts packets by protocol.
- **Network diagnostics:** Identifies selected malformed, truncated and suspicious TCP packets.
- **CSV reporting:** Exports packet-level information and protocol statistics.
- **Automated tests:** Includes tests for selected malformed and suspicious packet cases.

## Technology Stack

- Language: C
- Packet capture library: libpcap
- Compiler: GCC
- Build system: GNU Make
- Testing: C assertions
- Development environment: Linux / WSL

## Project Structure

```text
ethernet-analyzer/
├── include/          # Header files
├── src/              # C source files
├── tests/            # Packet validation tests
├── data/             # Local PCAP test captures
├── output/           # Generated reports
├── Makefile
├── .gitignore
└── README.md
```

## Requirements

- GCC
- GNU Make
- libpcap development package

On Ubuntu or WSL, install dependencies:

```bash
sudo apt update
sudo apt install build-essential libpcap-dev
```

## Build

Clone the repository:

```bash
git clone http://github.com/adityaagarwal-26/Ethernet-Analyzer
cd ethernet-analyzer
```

Compile:

```bash
make
```

## Run

Analyze a PCAP file:

```bash
./ethernet_analyzer data/sample.pcap
```

Supported filters:

```bash
./ethernet_analyzer data/sample.pcap --all
./ethernet_analyzer data/sample.pcap --tcp
./ethernet_analyzer data/sample.pcap --udp
./ethernet_analyzer data/sample.pcap --arp
./ethernet_analyzer data/sample.pcap --ipv4
```

The analyzer expects Ethernet-based PCAP captures.

## Run Tests

```bash
make test
```

The current test suite checks selected cases, including:

- Truncated Ethernet headers
- Truncated IPv4 headers
- Invalid IPv4 versions
- Truncated IPv4 packets
- Invalid TCP data offsets
- Suspicious TCP SYN+FIN flags

## Generated Reports

The `output/` directory contains:

| File | Description |
|---|---|
| `packets.csv` | Packet-level analysis |
| `protocol_stats.csv` | Protocol packet counts and percentages |
| `packet_summary.txt` | Overall capture summary |
| `diagnostics.txt` | Detected packet issues and diagnostic findings |

## Design

The project uses a modular architecture, separating packet parsing, filtering, statistics, diagnostics and report generation into individual source modules.

This makes the code easier to maintain, test and extend.

## Scope and Limitations

- Processes offline PCAP captures; it does not perform live packet capture.
- Supports Ethernet II, IPv4, ARP, TCP and UDP analysis.
- IPv6 and VLAN parsing are not fully implemented.
- Diagnostic rules are heuristic checks, not a production intrusion detection system.
- The current automated tests cover selected diagnostic cases rather than every parser and protocol combination.

## Future Improvements

- IPv6 and VLAN parsing
- Live packet capture
- More comprehensive malformed-packet tests
- Additional TCP and UDP traffic diagnostics
- Improved protocol and traffic visualization

## Author

Developed as a C and computer networking project to explore Ethernet frame structures, packet parsing, transport protocols and network diagnostics.
