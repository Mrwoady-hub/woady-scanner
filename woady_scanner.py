#!/usr/bin/env python3
"""
Simple TCP port scanner.

Use only on hosts you own or have permission to test.
"""

from __future__ import annotations

import argparse
import json
import re
import socket
import ssl
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

MAX_TIMEOUT_SECONDS = 10.0
MAX_BANNER_BYTES = 256
HTTP_BANNER_PORTS = {80, 8000, 8080}
HTTPS_BANNER_PORTS = {443, 8443}
HTTP_HEAD_MAX_BYTES = 1024
COMMON_RISK_PORTS = {
    22: "SSH is commonly targeted; restrict access and require strong authentication.",
    80: "HTTP is exposed; verify it is intended and redirects or serves only expected content.",
    443: "HTTPS is exposed; verify TLS configuration and exposed web content.",
}


@dataclass(frozen=True)
class ScanResult:
    port: int
    state: str
    service: str = ""
    detected_service: str = ""
    product: str = ""
    version: str = ""
    banner: str = ""
    tls_subject: str = ""
    tls_issuer: str = ""
    error: str | None = None


def parse_ports(value: str) -> list[int]:
    ports: set[int] = set()

    for part in value.split(","):
        part = part.strip()
        if not part:
            continue

        if "-" in part:
            start_text, end_text = part.split("-", 1)
            start = int(start_text)
            end = int(end_text)
            if start > end:
                raise argparse.ArgumentTypeError(f"invalid port range: {part}")
            ports.update(range(start, end + 1))
        else:
            ports.add(int(part))

    bad_ports = [port for port in ports if port < 1 or port > 65535]
    if bad_ports:
        raise argparse.ArgumentTypeError("ports must be between 1 and 65535")

    if not ports:
        raise argparse.ArgumentTypeError("at least one port is required")

    return sorted(ports)


def parse_banner(banner: str) -> dict[str, str]:
    parsed = {
        "detected_service": "",
        "product": "",
        "version": "",
    }

    if not banner:
        return parsed

    patterns = [
        (
            "ssh",
            re.compile(r"^SSH-\d+(?:\.\d+)?-(?P<product>[^\s_/-]+)[_-]?(?P<version>[^\s]+)?", re.I),
        ),
        (
            "ftp",
            re.compile(r"(?P<product>vsftpd|proftpd|filezilla|pure-ftpd)[\s/]*(?P<version>[\w.-]+)?", re.I),
        ),
        (
            "smtp",
            re.compile(r"\b(?:ESMTP|SMTP)\b.*?(?P<product>postfix|exim|sendmail|opensmtpd)?[\s/]*(?P<version>[\w.-]+)?", re.I),
        ),
        (
            "http",
            re.compile(r"\bServer:\s*(?P<product>[^\s/;]+)[/ ]?(?P<version>[\w.-]+)?", re.I),
        ),
        (
            "pop3",
            re.compile(r"\+OK\s+(?P<product>dovecot|courier|cyrus)?[\s/]*(?P<version>[\w.-]+)?", re.I),
        ),
        (
            "imap",
            re.compile(r"\* OK.*?(?P<product>dovecot|courier|cyrus)?[\s/]*(?P<version>[\w.-]+)?", re.I),
        ),
    ]

    for service, pattern in patterns:
        match = pattern.search(banner)
        if not match:
            continue
        groups = match.groupdict()
        parsed["detected_service"] = service
        parsed["product"] = groups.get("product") or ""
        parsed["version"] = groups.get("version") or ""
        return parsed

    lowered = banner.lower()
    keyword_services = {
        "ssh": "ssh",
        "ftp": "ftp",
        "smtp": "smtp",
        "esmtp": "smtp",
        "imap": "imap",
        "pop3": "pop3",
        "http": "http",
    }
    for keyword, service in keyword_services.items():
        if keyword in lowered:
            parsed["detected_service"] = service
            break

    return parsed


def get_service_label(port: int, detected_service: str) -> str:
    if port in HTTPS_BANNER_PORTS and detected_service == "http":
        return "https"
    return detected_service


def clean_banner(value: bytes) -> str:
    text = value.decode("utf-8", errors="replace")
    text = " ".join(text.replace("\r", " ").replace("\n", " ").split())
    return text[:120]


def format_cert_name(parts: tuple[tuple[tuple[str, str], ...], ...]) -> str:
    values = []
    for group in parts:
        for key, value in group:
            values.append(f"{key}={value}")
    return ", ".join(values)


def decode_peer_cert(der_cert: bytes | None) -> dict[str, str]:
    if not der_cert:
        return {"subject": "", "issuer": ""}

    pem_cert = ssl.DER_cert_to_PEM_cert(der_cert)
    try:
        with tempfile.NamedTemporaryFile("w", encoding="ascii", delete=True) as file:
            file.write(pem_cert)
            file.flush()
            decoded = ssl._ssl._test_decode_cert(file.name)
    except (OSError, ssl.SSLError, ValueError):
        return {"subject": "", "issuer": ""}

    return {
        "subject": format_cert_name(decoded.get("subject", ())),
        "issuer": format_cert_name(decoded.get("issuer", ())),
    }


def grab_banner(sock: socket.socket, timeout: float) -> str:
    sock.settimeout(timeout)
    try:
        return clean_banner(sock.recv(MAX_BANNER_BYTES))
    except socket.timeout:
        return ""
    except OSError:
        return ""


def build_head_request(host: str) -> bytes:
    request = (
        f"HEAD / HTTP/1.0\r\n"
        f"Host: {host}\r\n"
        "User-Agent: woady-scanner/1.0\r\n"
        "Connection: close\r\n"
        "\r\n"
    )
    return request.encode("ascii")


def grab_http_head_banner(sock: socket.socket, host: str, timeout: float) -> str:
    sock.settimeout(timeout)
    try:
        sock.sendall(build_head_request(host))
        return clean_banner(sock.recv(HTTP_HEAD_MAX_BYTES))
    except socket.timeout:
        return ""
    except OSError:
        return ""


def grab_https_head_details(
    sock: socket.socket,
    host: str,
    timeout: float,
) -> tuple[str, str, str]:
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    sock.settimeout(timeout)

    try:
        with context.wrap_socket(sock, server_hostname=host) as tls_sock:
            tls_sock.settimeout(timeout)
            cert_info = decode_peer_cert(tls_sock.getpeercert(binary_form=True))
            tls_sock.sendall(build_head_request(host))
            banner = clean_banner(tls_sock.recv(HTTP_HEAD_MAX_BYTES))
            return banner, cert_info["subject"], cert_info["issuer"]
    except (OSError, ssl.SSLError):
        return "", "", ""


def scan_port(host: str, port: int, timeout: float, grab_banners: bool) -> ScanResult:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            tls_subject = ""
            tls_issuer = ""
            if grab_banners and port in HTTPS_BANNER_PORTS:
                banner, tls_subject, tls_issuer = grab_https_head_details(
                    sock,
                    host,
                    timeout,
                )
            elif grab_banners and port in HTTP_BANNER_PORTS:
                banner = grab_http_head_banner(sock, host, timeout)
            elif grab_banners:
                banner = grab_banner(sock, timeout)
            else:
                banner = ""
            parsed_banner = parse_banner(banner)
            return ScanResult(
                port=port,
                state="open",
                service=get_service_label(port, parsed_banner["detected_service"]),
                detected_service=parsed_banner["detected_service"],
                product=parsed_banner["product"],
                version=parsed_banner["version"],
                banner=banner,
                tls_subject=tls_subject,
                tls_issuer=tls_issuer,
            )
    except OSError as exc:
        return ScanResult(
            port=port,
            state="closed",
            error=str(exc),
        )


def scan_host(
    host: str,
    ports: list[int],
    timeout: float,
    workers: int,
    grab_banners: bool,
    scan_delay: float,
    rate_limit: float | None,
) -> list[ScanResult]:
    results: list[ScanResult] = []
    worker_count = min(workers, len(ports))
    rate_delay = 1.0 / rate_limit if rate_limit else 0.0
    submit_delay = max(scan_delay, rate_delay)

    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        futures = {}
        for port in ports:
            futures[executor.submit(scan_port, host, port, timeout, grab_banners)] = port
            if submit_delay:
                time.sleep(submit_delay)

        for future in as_completed(futures):
            results.append(future.result())

    return sorted(results, key=lambda result: result.port)


def format_port_range(ports: list[int]) -> str:
    if len(ports) == 1:
        return str(ports[0])
    if ports == list(range(ports[0], ports[-1] + 1)):
        return f"{ports[0]}-{ports[-1]}"
    return ", ".join(str(port) for port in ports)


def get_open_ports(results: list[ScanResult]) -> list[int]:
    return [result.port for result in results if result.state == "open"]


def get_risk_notes(open_ports: list[int]) -> list[str]:
    return [
        f"Port {port}: {COMMON_RISK_PORTS[port]}"
        for port in sorted(open_ports)
        if port in COMMON_RISK_PORTS
    ]


def print_results(results: list[ScanResult], show_closed: bool, show_banners: bool) -> None:
    visible_results = [
        result for result in results if show_closed or result.state == "open"
    ]

    if not visible_results:
        print("\nNo open ports found.")
        return

    if show_banners:
        print("\nPORT      STATE    SERVICE   DETECTED  PRODUCT/VERSION      BANNER")
        print("--------  -------  --------  --------  -------------------  ------")
    else:
        print("\nPORT      STATE    SERVICE   DETECTED")
        print("--------  -------  --------  --------")

    for result in visible_results:
        service = result.service or "-"
        detected_service = result.detected_service or "-"
        if show_banners:
            banner = result.banner or "-"
            product = " ".join(
                value for value in [result.product, result.version] if value
            )
            print(
                f"{result.port:<8}  {result.state:<7}  {service:<8}  "
                f"{detected_service:<8}  {product or '-':<19}  {banner}"
            )
            if result.tls_subject:
                print(f"{'':<30}TLS subject: {result.tls_subject}")
            if result.tls_issuer:
                print(f"{'':<30}TLS issuer:  {result.tls_issuer}")
        else:
            print(
                f"{result.port:<8}  {result.state:<7}  "
                f"{service:<8}  {detected_service}"
            )


def print_summary(results: list[ScanResult], elapsed: float) -> None:
    open_ports = get_open_ports(results)
    open_text = ", ".join(str(port) for port in open_ports) if open_ports else "none"

    print(f"\nOpen ports: {open_text}")
    for note in get_risk_notes(open_ports):
        print(f"Risk note: {note}")
    print(f"Scanned {len(results)} ports in {elapsed:.2f}s.")


def build_scan_report(
    host: str,
    target_ip: str,
    ports: list[int],
    timeout: float,
    worker_count: int,
    banner_enabled: bool,
    scan_delay: float,
    rate_limit: float | None,
    elapsed: float,
    results: list[ScanResult],
    show_closed: bool,
) -> dict[str, object]:
    open_ports = get_open_ports(results)
    visible_results = [
        result for result in results if show_closed or result.state == "open"
    ]
    return {
        "timestamp": datetime.now(UTC).isoformat(),
        "target": {
            "host": host,
            "ip": target_ip,
        },
        "scan": {
            "ports": ports,
            "port_range": format_port_range(ports),
            "timeout_seconds": timeout,
            "threads": worker_count,
            "banner_enabled": banner_enabled,
            "scan_delay_seconds": scan_delay,
            "rate_limit_per_second": rate_limit,
            "elapsed_seconds": round(elapsed, 4),
            "total_ports": len(results),
            "open_ports": len(open_ports),
            "open_port_numbers": open_ports,
            "risk_notes": get_risk_notes(open_ports),
            "closed_ports": len(results) - len(open_ports),
            "reported_ports": len(visible_results),
            "show_closed": show_closed,
        },
        "results": [asdict(result) for result in visible_results],
    }


def write_log(path: str, report: dict[str, object]) -> None:
    log_path = Path(path).expanduser()
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("a", encoding="utf-8") as file:
        file.write(json.dumps(report, sort_keys=True))
        file.write("\n")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Scan TCP ports on a host.")
    parser.add_argument("host", help="Host or IP address to scan")
    parser.add_argument(
        "-p",
        "--ports",
        type=parse_ports,
        default=parse_ports("1-1024"),
        help="Ports to scan, e.g. 22,80,443 or 1-1024. Default: 1-1024",
    )
    parser.add_argument(
        "-t",
        "--timeout",
        type=float,
        default=0.5,
        help="Connection timeout in seconds. Default: 0.5",
    )
    parser.add_argument(
        "-w",
        "--workers",
        type=int,
        default=100,
        help="Maximum concurrent connection attempts. Default: 100",
    )
    parser.add_argument(
        "--show-closed",
        action="store_true",
        help="Include closed ports in the output table.",
    )
    parser.add_argument(
        "--banner",
        action="store_true",
        help="Passively read up to 256 bytes from open ports for banner text.",
    )
    parser.add_argument(
        "--authorized",
        action="store_true",
        help="Confirm you have permission to scan the target.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print scan results as JSON instead of a table.",
    )
    parser.add_argument(
        "--log-file",
        help="Append scan results to this file as JSON Lines.",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.0,
        help="Delay in seconds between starting connection attempts. Default: 0.",
    )
    parser.add_argument(
        "--rate",
        type=float,
        help="Maximum connection attempts to start per second.",
    )
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    if args.timeout <= 0:
        parser.error("--timeout must be greater than 0")
    if args.timeout > MAX_TIMEOUT_SECONDS:
        parser.error(f"--timeout must be {MAX_TIMEOUT_SECONDS:.0f}s or less")
    if args.workers < 1:
        parser.error("--workers must be at least 1")
    if args.delay < 0:
        parser.error("--delay must be 0 or greater")
    if args.rate is not None and args.rate <= 0:
        parser.error("--rate must be greater than 0")
    if not args.authorized:
        parser.error("scan blocked: rerun with --authorized only for targets you may test")

    try:
        target_ip = socket.gethostbyname(args.host)
    except socket.gaierror as exc:
        parser.error(f"could not resolve host {args.host!r}: {exc}")

    started_at = time.perf_counter()
    worker_count = min(args.workers, len(args.ports))

    if not args.json:
        print(f"Target:  {args.host} ({target_ip})")
        print(f"Ports:   {format_port_range(args.ports)} ({len(args.ports)} total)")
        print(f"Threads: {worker_count}")
        print(f"Timeout: {args.timeout:.2f}s")
        print(f"Banner:  {'enabled' if args.banner else 'disabled'}")
        print(f"Delay:   {args.delay:.2f}s")
        print(f"Rate:    {args.rate:g}/s" if args.rate else "Rate:    unlimited")

    results = scan_host(
        args.host,
        args.ports,
        args.timeout,
        args.workers,
        args.banner,
        args.delay,
        args.rate,
    )
    elapsed = time.perf_counter() - started_at
    report = build_scan_report(
        host=args.host,
        target_ip=target_ip,
        ports=args.ports,
        timeout=args.timeout,
        worker_count=worker_count,
        banner_enabled=args.banner,
        scan_delay=args.delay,
        rate_limit=args.rate,
        elapsed=elapsed,
        results=results,
        show_closed=args.show_closed,
    )

    if args.log_file:
        write_log(args.log_file, report)

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print_results(results, args.show_closed, args.banner)
        if args.log_file:
            print(f"\nLogged results to {Path(args.log_file).expanduser()}")
        print_summary(results, elapsed)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
