# IPK Project 1 — OMEGA: L4 Scanner

> **Academic project** from the IPK course (Computer Communications and Networks)
> at the Faculty of Information Technology, Brno University of Technology,
> academic year 2025/2026. Originally developed under faculty login `xpodol07`
> in late March / early April 2026.
>
> Published here for portfolio purposes. The full assignment brief is hosted
> on the faculty's internal Gitea and is not publicly accessible.

**Author:** Yelysei Podolskyi
**GitHub:** [@chief1y](https://github.com/chief1y)
**Course:** IPK 2025/2026 (Computer Communications and Networks)
**Faculty:** FIT VUT Brno

---

## Description

A TCP and UDP L4 port scanner implemented in C (C17). The application scans specified ports on a target host (resolved to one or more IPv4/IPv6 addresses) and reports each port as `open`, `closed`, or `filtered`.

Output format (one line per scanned port):

```cli
IP PORT PROTOCOL STATE
```

The implementation is Linux-only and uses raw sockets with libpcap for packet capture.

## Assignment context

The assignment required implementing an L4 network port scanner in C using
raw sockets and libpcap. Key requirements:

- Single executable supporting TCP SYN scan and UDP scan
- IPv4 and IPv6 support, including IPv6 link-local addresses
- Hostname resolution via DNS
- Output format: `IP PORT PROTOCOL STATE` (one line per port)
- Port specification: single port, ranges, or comma-separated lists
- Interface listing mode (when `-i` is given without a value)
- Clean signal handling (SIGINT, SIGTERM)
- Strict CLI validation with non-zero exit on invalid invocation

The assignment placed nmap-level features (OS detection, service fingerprinting,
version scanning) out of scope.

---

## Project Structure

```txt
IPK_proj_1/
├── src/
│   ├── ipk-L4-scan.c        main entry, mode dispatch, scan orchestration
│   ├── cli.c / cli.h        CLI argument parsing and validation
│   ├── resolve.c / resolve.h  hostname resolution (IPv4/IPv6)
│   ├── tcp_scan.c / tcp_scan.h  TCP SYN scanner
│   ├── udp_scan.c / udp_scan.h  UDP scanner
│   └── utils.c / utils.h    shared utilities (timing, L2 offset)
├── tests/
│   └── test.sh              automated test script (33 tests)
├── Makefile
├── README.md
├── LICENSE
└── CHANGELOG.md
```

## Build

```sh
make NixDevShellName   # prints: c
make                   # builds ipk-L4-scan
```

Required Nix devShell: `c`

## Usage

```sh
sudo ./ipk-L4-scan -i INTERFACE [-t PORTS] [-u PORTS] [-w TIMEOUT] HOST
./ipk-L4-scan -i
./ipk-L4-scan -h | --help
```

All arguments can appear in any order. At least one of `-t` or `-u` must be specified for scanning.

| Flag | Description |
| ---- | ----------- |
| `-i INTERFACE` | Network interface (required for scan) |
| `-t PORTS` | TCP ports: `22`, `1-1024`, `22,23,24` |
| `-u PORTS` | UDP ports: same format as `-t` |
| `-w TIMEOUT` | Timeout in milliseconds (default: 1000) |
| `HOST` | Hostname or IPv4/IPv6 address |
| `-h`, `--help` | Print usage and exit |

If `-i` is specified alone without other arguments, all available network interfaces are listed.

## Examples

```sh
sudo ./ipk-L4-scan -i eth0 -t 80,443 www.vutbr.cz
sudo ./ipk-L4-scan -i lo -u 53 127.0.0.1
sudo ./ipk-L4-scan -i lo -t 22 -u 11111 ::1
sudo ./ipk-L4-scan -i eth0 -t 20-25 192.168.1.1
```

## Implemented Features

- CLI argument parsing with full validation, duplicate detection, and error reporting
- Interface listing mode (`-i` without value)
- Host resolution via `getaddrinfo` with deduplication of returned addresses
- TCP SYN scan (half-open):
  - SYN+ACK response marks port as `open`, RST is sent immediately to avoid completing the handshake
  - RST response marks port as `closed`
  - No response after two SYN attempts marks port as `filtered`
- UDP scan:
  - ICMP type 3 code 3 (IPv4) or ICMPv6 type 1 code 4 (IPv6) marks port as `closed`
  - No ICMP response within timeout marks port as `open`
- SIGINT/SIGTERM handling for graceful scan loop interruption
- Validation that at least one of `-t` or `-u` must be specified

## Design Decisions

1. **Modular structure** - each concern (CLI parsing, DNS resolution, TCP scanning, UDP scanning, utilities) is in a separate compilation unit with a clear public interface defined in the corresponding header file.

2. **Address family split in packet handlers** - TCP and UDP packet construction and response parsing are split into separate IPv4 and IPv6 functions. This avoids deeply nested if/else blocks and makes each function easier to test and maintain.

3. **pcap opened before sendto** - the pcap capture handle is activated before sending probe packets. This prevents a race condition where a fast response (such as RST or ICMP port unreachable) could arrive before the capture is ready.

4. **Fixed pcap poll interval** - `pcap_set_timeout` is set to a fixed 100ms regardless of the scan timeout (`-w`). The scan timeout controls how long the polling loop runs. Using the scan timeout as the pcap buffer timeout caused missed responses when both values were equal (pcap would buffer packets for the entire timeout duration, and the polling loop would exit before receiving them).

5. **Two SYN attempts before filtered** - if no response is received after the first SYN, a second SYN is sent with an incremented sequence number. Only after the second attempt times out is the port declared `filtered`. This follows the behavior described in RFC 793 for unreachable hosts.

6. **RFC 1071 checksum with native reads** - the internet checksum is computed by reading uint16_t values in native byte order, matching the RFC 1071 algorithm. An earlier implementation using manual big-endian byte reads produced incorrect checksums on little-endian (x86) systems.

7. **Static scanner_config_t** - the configuration structure (approximately 256 KB due to port arrays) is declared as `static` in main to avoid stack overflow on systems with limited stack size.

8. **Undecided behavior documented** - when behavior is not defined by the assignment (such as missing `-t`/`-u` flags), the chosen behavior is to report an error and exit with code 1.

## Testing

### How to run

```sh
make test
```

The test suite requires root privileges for scanning tests (uses `sudo` automatically if not running as root).

### Environment

- OS: Linux x86_64 (reference Nix devShell VM and WSL2 Ubuntu)
- Compiler: gcc 14.3.0
- libpcap: 1.10.5

### Test categories and results

The automated test suite contains 33 tests organized into the following categories:

**CLI: Help and usage (2 tests)** - verifies that `-h` and `--help` print usage text and exit with code 0. These flags are required by the assignment specification.

**CLI: Missing required arguments (3 tests)** - verifies that missing `-i`, missing HOST, and missing `-t`/`-u` all produce exit code 1. Tests error handling for incomplete invocations.

**CLI: Invalid values (7 tests)** - covers invalid port values (over 65535, zero, negative, non-numeric string), invalid timeout values (zero, non-numeric), reversed port range, and unknown options. Tests input validation robustness.

**CLI: Duplicate options (4 tests)** - verifies that specifying `-t`, `-u`, `-i`, or `-w` more than once produces exit code 1. Tests argument parsing correctness.

**CLI: Interface listing (1 test)** - verifies that `-i` alone lists interfaces with non-empty output and exit code 0.

**CLI: Argument order (2 tests)** - verifies that HOST can appear before options and that options can appear in any order, as required by the specification.

**TCP IPv4 scanning (5 tests)** - tests closed port (no listener), open port (with nc listener), multiple ports via comma-separated list, port range, and output format validation against the pattern `IP PORT tcp STATE`.

**TCP IPv6 scanning (2 tests)** - tests closed and open ports on `::1` loopback to verify IPv6 TCP scanning works correctly.

**UDP IPv4 scanning (2 tests)** - tests closed port (expects ICMP port unreachable) and open port (with nc -u listener).

**UDP IPv6 scanning (2 tests)** - tests closed and open UDP ports on `::1` loopback to verify IPv6 UDP scanning with ICMPv6 handling.

**Combined scanning (2 tests)** - tests TCP and UDP flags used together (`-t 11111 -u 11112`) and DNS resolution of `localhost` producing results for resolved addresses.

**Result: 33/33 tests passed** (on both reference VM and WSL2)

### Manual verification

In addition to automated tests, the following scenarios were manually verified on the reference VM:

| Scenario | Command | Result |
| -------- | ------- | ------ |
| TCP open on SSH | `sudo ./ipk-L4-scan -i lo -t 22 127.0.0.1` | `127.0.0.1 22 tcp open` |
| TCP open IPv6 SSH | `sudo ./ipk-L4-scan -i lo -t 22 ::1` | `::1 22 tcp open` |
| TCP external host | `sudo ./ipk-L4-scan -i enp0s2 -t 80,443 www.vutbr.cz` | `147.229.2.90 80 tcp open`, `147.229.2.90 443 tcp open` |
| UDP external DNS | `sudo ./ipk-L4-scan -i enp0s2 -u 53 8.8.8.8` | `8.8.8.8 53 udp open` |
| Port range scan | `sudo ./ipk-L4-scan -i lo -t 20-25 127.0.0.1` | 6 lines, port 22 open, rest closed |
| DNS multi-address | `sudo ./ipk-L4-scan -i lo -t 22 localhost` | `::1 22 tcp open`, `127.0.0.1 22 tcp open` |

### Comparison with nmap

The scanner was compared against `nmap -sS` (TCP SYN scan) and `nmap -sU` (UDP scan) on the reference VM. For TCP, both tools agree on open/closed/filtered states for tested ports. The scanner implements a subset of nmap functionality: SYN scan and UDP probe only, without OS detection, service fingerprinting, or version scanning.

## Known Limitations

- UDP ICMP payload port verification is not implemented. The scanner checks that an ICMP port unreachable message came from the target host, but does not verify that the embedded UDP header matches the probed port. In rare cases with concurrent UDP traffic to the same host, a port could be incorrectly classified as closed.
- IPv6 scanning of external hosts requires a global (non-link-local) IPv6 address on the scanning interface. Without it, source address derivation fails and the scan is skipped for that address.
- Raw scanning requires root privileges or `CAP_NET_RAW` capability.
- TCP scanning from WSL2 to external hosts may report `filtered` due to WSL2 NAT dropping raw packets with IP_HDRINCL.

## References

[1] POSTEL, J. *RFC 793: Transmission Control Protocol* [online]. IETF, 1981 [cited 2026-04-05]. Available at: ```https://www.rfc-editor.org/rfc/rfc793```

[2] POSTEL, J. *RFC 768: User Datagram Protocol* [online]. IETF, 1980 [cited 2026-04-05]. Available at: ```https://www.rfc-editor.org/rfc/rfc768```

[3] POSTEL, J. *RFC 791: Internet Protocol* [online]. IETF, 1981 [cited 2026-04-05]. Available at: ```https://www.rfc-editor.org/rfc/rfc791```

[4] DEERING, S. and HINDEN, R. *RFC 8200: Internet Protocol, Version 6 (IPv6) Specification* [online]. IETF, 2017 [cited 2026-04-05]. Available at: ```https://www.rfc-editor.org/rfc/rfc8200```

[5] BRADEN, R. *RFC 1071: Computing the Internet Checksum* [online]. IETF, 1988 [cited 2026-04-05]. Available at: ```https://www.rfc-editor.org/rfc/rfc1071```

[6] *TCP SYN (Stealth) Scan (-sS)* [online]. Nmap Network Scanning [cited 2026-04-05]. Available at: ```https://nmap.org/book/synscan.html```

[7] *Port scanner* [online]. Wikipedia, 2024 [cited 2026-04-05]. Available at: ```https://en.wikipedia.org/wiki/Port_scanner```

---

## Development history

This project was developed over approximately one week (late March – early
April 2026) on the faculty's private Gitea instance. The commit history below
is preserved from the original repository as a record of the development
process.

<details>
<summary><strong>Show commit log</strong></summary>

&nbsp;

```text
2026-03-28  Initial commit
2026-03-28  chore: add MIT license
2026-03-29  chore: fix MIT license header format
2026-03-29  feat(cli): add scanner config and argument parsing
2026-03-29  feat: add base main entry point and Makefile
2026-03-29  chore: update .gitignore for project binary and fix comments in cli
2026-03-29  feat(resolve): add hostname resolution module
2026-03-29  feat: integrate resolve into main scan flow
2026-03-29  feat(tcp): implement TCP SYN scanner with pcap
2026-03-29  chore: fix Makefile targets and update to C17
2026-03-29  docs: add CHANGELOG with current implementation status
2026-03-29  feat(udp): implement UDP port scanner with ICMP response capture
2026-03-29  feat: integrate TCP and UDP scanners into main scan loop
2026-03-29  docs(changelog): synchronize unreleased entries with current implementation
2026-03-29  feat: add SIGINT/SIGTERM signal handling
2026-03-29  feat: implement interface listing and signal handling
2026-03-29  docs: update CHANGELOG with completed features
2026-03-29  feat(tests): add basic automated test suite with make test target
2026-03-29  docs: finalize README and CHANGELOG for dry-run submission
2026-03-29  refactor: move source files to src/ directory
2026-03-29  docs: generated README with full testing section, updated changelog
2026-04-04  fix: use native uint16_t reads in checksum, zero port in raw sendto
2026-04-04  fix: use fixed pcap poll interval, remove unused timeout_ms params
2026-04-04  fix: deduplicate resolved addresses in resolve_host
2026-04-04  fix: -u and -t must-have check
2026-04-04  fix: move scanner_config_t off stack to avoid overflow
2026-04-04  refactor: extract now_ms and l2_offset into utils module
2026-04-04  refactor: split TCP packet send and response parsing by address family
2026-04-04  refactor: split ICMP parsing by family, extract send_udp_probe
2026-04-04  refactor: extract run_scan and scan_address from main
2026-04-04  build: add -pedantic flag for strict C17 compliance
2026-04-04  fix: OS-specific test fixes
2026-04-04  test: expand test suite to 33 tests covering CLI, TCP, UDP, IPv4, IPv6
2026-04-05  docs: update README, CHANGELOG, minor comments fix
```

</details>

### Development milestones

The development followed an iterative approach with two main phases:

1. **Initial implementation** (Mar 28 – Mar 29): set up project skeleton,
  implemented CLI parsing, hostname resolution, TCP SYN scanner with libpcap,
  UDP scanner with ICMP response handling, signal handling, interface listing,
  and a basic test suite. Submitted for dry-run evaluation at the end of
  day Mar 29.

2. **Refinement based on dry-run feedback** (Apr 4 – Apr 5): fixed several
  critical bugs discovered during evaluation — RFC 1071 checksum endianness
  on x86, pcap polling interval (fixed 100ms regardless of scan timeout),
  `sin6_port = 0` requirement for IPv6 raw sockets, address deduplication,
  and stack overflow from the 256 KB scanner_config_t structure. Refactored
  address-family-specific code into separate functions for readability.
  Expanded the test suite from initial coverage to 33 tests across all
  modules and address families.
