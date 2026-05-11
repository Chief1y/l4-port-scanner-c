# Changelog

## [1.0.0] - 2026-04-05

### Added

- CLI argument parsing (-i, -t, -u, -w, HOST) with full validation
- IPv4/IPv6 hostname resolution via getaddrinfo with address deduplication
- TCP SYN scanner with libpcap (open/closed/filtered states)
- UDP scanner with ICMP/ICMPv6 response capture
- Network interface listing via pcap_findalldevs
- SIGINT/SIGTERM signal handling for graceful interruption
- Validation that at least one of -t or -u must be specified
- Shared utility module (utils.c) for common functions
- Automated test suite with 33 tests covering CLI, TCP, UDP, IPv4, IPv6 (tests/test.sh)
- Modular project structure: cli, resolve, tcp_scan, udp_scan, utils

### Fixed

- TCP checksum computation using native uint16_t reads per RFC 1071
- Raw socket sendto port set to 0 for correct kernel handling
- pcap poll interval set to fixed 100ms to prevent missed fast responses
- Resolved address deduplication to avoid duplicate scan output

### Changed

- Split TCP packet construction into separate IPv4/IPv6 functions
- Split TCP/UDP response parsing into separate IPv4/IPv6 functions
- Extracted scan orchestration from main into run_scan and scan_address
- Extracted send_udp_probe from udp_scan_port
- Extracted common fill_tcp_header helper
- Moved scanner_config_t from stack to static storage
- Added -pedantic flag to Makefile for strict C17 compliance

### Known Limitations

- UDP ICMP payload port verification is not implemented; in rare cases with concurrent UDP traffic, a port may be incorrectly classified
- IPv6 scanning of external hosts requires a global IPv6 address on the interface
- Raw scanning requires root privileges or CAP_NET_RAW capability
- TCP scanning on WSL2 to external hosts may show filtered due to NAT limitations
