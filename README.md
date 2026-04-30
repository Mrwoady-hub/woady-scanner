# Woady Scanner 🔎

Python-based port scanner with protocol-aware detection (HTTP/HTTPS), TLS certificate parsing, JSON output, and rate control.

## Features
- TCP port scanning with threading
- HTTP banner parsing (HEAD request)
- HTTPS/TLS detection (certificate subject/issuer)
- Structured JSON output (`--json`)
- JSON Lines logging (`--log-file`)
- Rate limiting (`--rate`) and delay (`--delay`)
- Ethical guard (`--authorized`)
- Clean output (open ports by default; `--show-closed` optional)

## ⚠️ Legal Notice
This tool is intended for educational purposes and authorized security testing only. Do not scan systems without explicit permission.

## Requirements
- Python 3.10+
- Linux/macOS (tested on Ubuntu)

## Usage

### Basic
```bash
python3 woady_scanner.py scanme.nmap.org -p 20-100 --authorized
```

### Banner detection
```bash
python3 woady_scanner.py example.com -p 80,443 --banner --authorized
```

### JSON output
```bash
python3 woady_scanner.py example.com -p 443 --banner --authorized --json
```

### Logging
```bash
python3 woady_scanner.py example.com -p 443 --authorized --log-file scans.jsonl
```
