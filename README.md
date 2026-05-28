# Raw Network Packet Sniffer + AI Analyzer

A high-performance, cross-platform CLI network packet sniffer featuring a custom x86-64 assembly parsing engine (`parser.asm`), double-buffered thread processing, raw socket HTTP client architecture, and batched local (Ollama) or cloud (Claude) semantic AI analysis.

> [!WARNING]
> **Legal Disclaimer:** This tool is designed strictly for network security auditing and Channel State Information (CSI) extraction research on operator-owned personal hardware and networks. For use on networks you own or have explicit permission to monitor.

---

## Technical Stack & Architecture

- **Packet Ingestion:** Direct frame capture from the Network Interface Card (NIC) in monitor or promiscuous mode using `libpcap` handles.
- **Protocol Dissection (x86-64 Assembly):** `parser.asm` implements high-performance headers decoding:
  - **Ethernet / 802.1Q VLAN Tags:** Extracts source and destination MACs, handles VLAN nested fields, and skips unsupported protocols (e.g. IPv6) safely.
  - **IPv4 Headers:** Checks Version/IHL values, extracts length, and routes protocols (TCP, UDP).
  - **TCP Dissection:** Decodes port values, TCP flags, and option length offsets.
  - **UDP Dissection:** Decodes port values and packet length.
  - **HTTP URL Extraction:** Scans payloads case-insensitively for HTTP methods (`GET`, `POST`, `PUT`, `DELETE`, `HEAD`) and parses URL metadata.
  - **DNS Parsing:** Decodes dotted domain names from queries, processing DNS compression pointers (`0xC0`) recursively up to a depth of 5 to protect against infinite loops.
  - **String Telemetry:** Extracts printable ASCII sequences of length $\ge 6$ as potential form data, API keys, or credentials.
  - **Checksum computation:** Computes RFC 1071 internet checksums.
- **Batching & Double-Buffering:** Swaps active memory pages thread-safely via mutex/condition variables. Packet capture never blocks while the AI analyzer is waiting on network REST inference APIs.
- **Serialization:** A custom, token-aware JSON builder (`json.c`) that limits serialized text sizes to ~28KB to prevent exceeding AI model context windows.
- **HTTP client:** Built natively using raw TCP sockets (`http_client.c`) to minimize dynamic linkage requirements.
- **Local Dashboard:** Serves the last 10 packet batches and findings over a custom POSIX HTTP socket on `127.0.0.1:8080`.

---

## Directory Structure

```
sniffer/
├── Makefile          # Local dynamic/static compilation build rules
├── Dockerfile        # Multistage static musl-based Alpine container builder
├── sniffer.h         # Global structures and shared assembly declarations
├── main.c            # CLI parser, banner warnings, thread execution flow
├── capture.c         # libpcap packet acquisition loop & callbacks
├── monitor.c         # Monitor mode setter (netlink setup & iw fallbacks)
├── batch.c           # Double-buffering queues and timer synchronization
├── ai.c              # Claude/Ollama POST payload builders
├── json.c            # Hand-rolled JSON serializer with escaping
├── http_client.c     # Raw TCP POSIX socket HTTP/1.1 client
├── output.c          # Terminal logging engine with ANSI / Monochrome toggles
├── server.c          # Background dashboard HTTP server
├── parser.asm        # Pure assembly protocol parsers (SysV ABI)
└── smoke_test.py     # Local Mock Ollama REST server for testing
```

---

## Build Instructions

### Compilation Requirements
- **Linux / WSL2:** `gcc`, `make`, `nasm` (Netwide Assembler), `libpcap-dev`.
- **Windows Portability Note:** Running natively on Windows requires WSL2 (with passthrough for wireless NICs) or cross-compilation targeting Linux since assembly registers follow the **SysV AMD64 Calling Convention** rather than Microsoft x64 ABI calling conventions.

### Standard Build (Dynamic Link)
To compile and strip the sniffer binary:
```bash
make
```

### Static Build (musl Alpine Container)
To build a completely static binary with zero external library dependencies, you can compile it using the provided Dockerfile:
```bash
# Build the Docker image
docker build -t static-sniffer .

# Extract the static binary from the container
docker create --name temp-container static-sniffer
docker cp temp-container:/sniffer ./sniffer
docker rm temp-container
```

---

## Usage Guide

```
Usage: ./sniffer [OPTIONS]

Options:
  -i <interface>    Network interface (default: empty, must be specified)
  -b <seconds>      Batch interval in seconds (default: 4)
  -k <api_key>      Claude API key (or set ANTHROPIC_API_KEY env var)
  -o                Use Ollama local inference (http://localhost:11434)
  -v                Verbose: print all parsed packets, not just AI findings
  -n                No AI: print raw parsed data only
  -p <port>         Local dashboard port (default: 8080)
  -h                Help
```

### Examples

**1. Run with Local Ollama (Unencrypted/Offline Network Audit):**
Ensure Ollama is running and has `llama3` installed (`ollama run llama3`).
```bash
sudo ./sniffer -i wlp2s0 -b 4 -o
```

**2. Run with Claude Cloud API (Verbose telemetry output):**
```bash
export ANTHROPIC_API_KEY="your-key-here"
sudo ./sniffer -i wlp2s0 -b 5 -v
```

---

## Local Validation / Smoke Test

To verify everything end-to-end without touching physical wireless adapters or sending payloads to paid APIs:
1. Spin up the mock Ollama API:
   ```bash
   python3 smoke_test.py
   ```
2. Compile and run the sniffer against any virtual or active interface in mock mode:
   ```bash
   make
   sudo ./sniffer -i lo -o -b 4
   ```
3. Open a browser and view the telemetry API: `http://localhost:8080`.
