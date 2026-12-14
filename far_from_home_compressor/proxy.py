"""Home-hosted WireGuard web compressor and phone profile manager."""

import argparse
import asyncio
import fcntl
import gzip
import io
import ipaddress
import json
import logging
import os
import re
import signal
import socket
import subprocess
import tempfile
import urllib.request
import zlib
from functools import cache
from pathlib import Path

import brotli
import mitmproxy_rs
import qrcode
from mitmproxy import dns, http, options
from mitmproxy.addons.dns_resolver import DnsResolver, GetaddrinfoFallbackResolver
from mitmproxy.tools.dump import DumpMaster
from PIL import Image, ImageOps

SERVICE = "far-from-home-compressor.service"
STATE = Path("/var/lib/far-from-home-compressor")
LOCK = Path("/run/lock/far-from-home-compressor.lock")
MAX_BODY = 8 * 1024 * 1024
MAX_PIXELS = 16_000_000
IMAGE_FORMATS = {"image/jpeg", "image/png"}
TEXT_FORMATS = {
    "application/javascript", "application/json", "application/xml", "image/svg+xml",
}
INTEGRITY_HEADERS = {
    "content-digest", "content-md5", "digest", "repr-digest", "signature", "signature-input",
}
BLOCKLIST = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt"
MAX_BLOCKLIST = 8 * 1024 * 1024
STARTUP_BLOCKLIST = frozenset({"doubleclick.net", "googlesyndication.com", "adnxs.com", "adsrvr.org"})


def accepted(header, coding):
    weights = {}
    for item in header.lower().split(","):
        name, *parameters = item.split(";")
        weight = "1"
        for parameter in parameters:
            key, _, value = parameter.strip().partition("=")
            if key == "q":
                weight = value
        try:
            weights[name.strip()] = 0 < float(weight) <= 1
        except ValueError:
            continue
    return weights.get(coding, False)


def replace_body(response, body, encoding=None, image_type=None):
    response.raw_content = body
    response.headers["content-length"] = str(len(body))
    response.headers.pop("etag", None)
    response.headers.pop("content-encoding", None)
    vary = {value.lower().strip() for value in response.headers.get("vary", "").split(",")}
    field = "Accept" if image_type else "Accept-Encoding"
    if "*" not in vary and field.lower() not in vary:
        current = response.headers.get("vary")
        response.headers["vary"] = f"{current}, {field}" if current else field
    if image_type:
        response.headers["content-type"] = image_type
    if encoding:
        response.headers["content-encoding"] = encoding


def optimize_image(request, response, body):
    accept = request.headers.get("accept", "")
    formats = [
        (mime, fmt)
        for mime, fmt in [("image/avif", "AVIF"), ("image/webp", "WEBP")]
        if accepted(accept, mime)
    ]
    if not formats:
        return
    with Image.open(io.BytesIO(body)) as source:
        if source.width * source.height > MAX_PIXELS or getattr(source, "is_animated", False):
            return
        image = ImageOps.exif_transpose(source)
        for mime, fmt in formats:
            output = io.BytesIO()
            # Encoder settings adapted from p2r3/Arachnidium. See LICENSE.Arachnidium.
            settings = {"quality": 60, "speed": 8} if fmt == "AVIF" else {
                "quality": 60, "method": 6,
            }
            try:
                image.save(output, fmt, icc_profile=image.info.get("icc_profile"), **settings)
            except OSError:
                continue
            if output.tell() < len(response.raw_content):
                replace_body(response, output.getvalue(), image_type=mime)
                break


def decodable_text(raw, encoding):
    if encoding == "identity":
        return raw
    if encoding != "gzip":
        return None
    decoder = zlib.decompressobj(wbits=31)
    try:
        data = decoder.decompress(raw, MAX_BODY + 1)
    except zlib.error:
        return None
    if decoder.eof and not decoder.unused_data and len(data) <= MAX_BODY:
        return data
    return None


class Compressor:
    def response(self, flow: http.HTTPFlow):
        request, response = flow.request, flow.response
        raw = response.raw_content
        if request.method != "GET" or response.status_code != 200 or not raw or len(raw) > MAX_BODY:
            return
        if "range" in request.headers or "content-range" in response.headers:
            return
        if "authorization" in request.headers or "set-cookie" in response.headers:
            return
        if any(name in response.headers for name in INTEGRITY_HEADERS):
            return
        cache = {
            item.split("=", 1)[0].strip().lower()
            for item in response.headers.get("cache-control", "").split(",")
        }
        if {"no-transform", "no-store", "private"}.intersection(cache):
            return

        mime = response.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        if mime in IMAGE_FORMATS:
            try:
                optimize_image(request, response, raw)
            except (ValueError, OSError, Image.DecompressionBombError):
                pass
        elif (mime.startswith("text/") or mime in TEXT_FORMATS) and "public" in cache:
            # Preserve the decoded bytes and only try new encodings on public responses.
            if "cookie" in request.headers:
                return
            accept = request.headers.get("accept-encoding", "")
            original = decodable_text(raw, response.headers.get("content-encoding", "identity").lower())
            if original is None:
                return
            if accepted(accept, "br"):
                body, encoding = brotli.compress(original, quality=4), "br"
            elif accepted(accept, "gzip"):
                body, encoding = gzip.compress(original, compresslevel=5, mtime=0), "gzip"
            else:
                return
            if len(body) < len(raw):
                replace_body(response, body, encoding=encoding)


def matches_domain(name, domains):
    while name:
        if name in domains:
            return True
        name = name.partition(".")[2]
    return False


class TunnelPolicy:
    def __init__(self, peers, blocked=(), allowed=(), ipv6=True):
        self.browser = {
            name: frozenset(peer.get("browser", ["*"])) for name, peer in peers.items()
        }
        self.blocked = frozenset(blocked)
        self.allowed = frozenset(allowed)
        self.ipv6 = ipv6

    def tls_clienthello(self, data):
        name = Path(data.context.client.proxy_mode.data).stem
        domains = self.browser.get(name, ())
        hostname = (data.client_hello.sni or "").rstrip(".").lower()
        if not hostname or ("*" not in domains and not matches_domain(hostname, domains)):
            data.ignore_connection = True

    def dns_request(self, flow):
        if flow.server_conn.address != ("10.0.0.53", 53) or not flow.request.query:
            return
        for question in flow.request.questions:
            name = question.name.rstrip(".").lower()
            if matches_domain(name, self.blocked) and not matches_domain(name, self.allowed):
                flow.response = flow.request.fail(dns.response_codes.NXDOMAIN)
                return
        question = flow.request.question
        if not self.ipv6 and question and question.type == dns.types.AAAA:
            flow.response = flow.request.succeed([])


class SystemDnsResolver(DnsResolver):
    @cache
    def resolver(self):
        # Follow the guest's resolver configuration, including Supervisor DNS
        # and hosts entries, for address lookups.
        return GetaddrinfoFallbackResolver()


def domain_lines(text):
    return frozenset(
        line.strip().rstrip(".").lower()
        for line in text.splitlines()
        if re.fullmatch(r"[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)+\.?", line.strip())
    )


def read_domains(path):
    return domain_lines(path.read_text()) if path.exists() else frozenset()


def fetch_blocklist():
    request = urllib.request.Request(BLOCKLIST, headers={"User-Agent": "Far-From-Home-Compressor"})
    with urllib.request.urlopen(request, timeout=8) as response:
        data = response.read(MAX_BLOCKLIST + 1)
    if len(data) > MAX_BLOCKLIST:
        raise ValueError("DNS blocklist exceeds its size limit")
    domains = domain_lines(data.decode("utf-8"))
    if not domains:
        raise ValueError("DNS blocklist is empty")
    return domains


async def update_blocklist(policy, local):
    while True:
        try:
            policy.blocked = local | await asyncio.to_thread(fetch_blocklist)
            print(f"DNS filter loaded {len(policy.blocked)} domains.", flush=True)
        except (OSError, ValueError):
            print("DNS list refresh failed. The previous and local rules remain active.", flush=True)
        await asyncio.sleep(12 * 60 * 60)


def has_ipv6_route():
    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
        try:
            # A UDP connect checks the routing table without transmitting a packet.
            sock.connect(("2606:4700:4700::1111", 53))
        except OSError:
            return False
    return True


class Readiness:
    def __init__(self, master, ports):
        self.master = master
        self.ports = ports

    def running(self):
        server = self.master.addons.get("proxyserver")
        if {address[1] for address in server.listen_addrs()} != self.ports:
            raise RuntimeError("A configured WireGuard UDP listener failed to start.")
        notify = os.environ.get("NOTIFY_SOCKET")
        if notify:
            address = "\0" + notify[1:] if notify.startswith("@") else notify
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
                sock.sendto(b"READY=1", address)
        print(f"Ready with {len(self.ports)} WireGuard listener(s).", flush=True)


def peer_files(state):
    return sorted((state / "peers").glob("*.json"))


async def serve(state, block_ads=True, allowed=()):
    files = peer_files(state)
    peers = {file.stem: json.loads(file.read_text()) for file in files}
    modes = [
        f"wireguard:{file}@{peers[file.stem]['port']}" for file in files
    ]
    ports = {peer["port"] for peer in peers.values()}
    # mitmproxy's WireGuard INFO log includes the client private key.
    logging.disable(logging.INFO)
    opts = options.Options(
        confdir=str(state / "ca"), mode=modes or ["wireguard"], server=bool(modes),
        http3=True, ssl_insecure=False,
    )
    master = DumpMaster(opts, with_termlog=False, with_dumper=False)
    # Serve the certificate onboarding page without opening an origin connection.
    opts.update(connection_strategy="lazy", stream_large_bodies="8m", strip_ech=False)
    local = read_domains(state / "blocklist.txt")
    if block_ads:
        local |= STARTUP_BLOCKLIST
    policy = TunnelPolicy(
        peers, local, read_domains(state / "allowlist.txt") | set(allowed), has_ipv6_route(),
    )
    master.addons.remove(master.addons.get("dnsresolver"))
    master.addons.add(policy, SystemDnsResolver(), Compressor(), Readiness(master, ports))
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, master.shutdown)
    refresh = asyncio.create_task(update_blocklist(policy, local)) if block_ads else None
    try:
        await master.run()
    finally:
        if refresh is not None:
            refresh.cancel()
        servers = master.addons.get("proxyserver").servers
        # Keep the Rust listener handles alive until their sockets have closed.
        listeners = [
            listener for instance in servers for listener in instance._servers
            if isinstance(listener, mitmproxy_rs.wireguard.WireGuardServer)
        ]
        await servers.update(())
        await asyncio.gather(*(listener.wait_closed() for listener in listeners))


def phone_name(value):
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", value):
        raise argparse.ArgumentTypeError("Use up to 32 lowercase letters, digits and hyphens.")
    return value


def endpoint_name(value):
    try:
        return str(ipaddress.ip_address(value.strip("[]")))
    except ValueError:
        pass
    labels = value.rstrip(".").split(".")
    if len(value) <= 253 and all(
        re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
        for label in labels
    ):
        return value.lower()
    raise argparse.ArgumentTypeError("Enter an IP address or a DNS name without a port.")


def browser_domain(value):
    if value == "*":
        return value
    value = value.rstrip(".").lower()
    if value not in domain_lines(value):
        raise argparse.ArgumentTypeError("Enter a domain name or '*' for every site.")
    return value


def udp_port(value):
    port = int(value)
    if not 1024 <= port <= 65535:
        raise argparse.ArgumentTypeError("Choose a UDP port from 1024 to 65535.")
    return port


def store_peer(path, peer, owner=0):
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", delete=False) as temp:
        temp_path = Path(temp.name)
        try:
            json.dump(peer, temp)
            temp.write("\n")
            temp.flush()
            if owner is not None:
                os.fchown(temp.fileno(), owner, path.parent.stat().st_gid)
                os.fchmod(temp.fileno(), 0o640)
            os.replace(temp_path, path)
        finally:
            temp_path.unlink(missing_ok=True)


def restart():
    subprocess.run(["systemctl", "restart", SERVICE], check=True)


def apply_peer_change(path, new_peer, old_peer):
    if new_peer is None:
        path.unlink()
    else:
        store_peer(path, new_peer)
    try:
        restart()
    except subprocess.CalledProcessError:
        if old_peer is None:
            path.unlink()
        else:
            store_peer(path, old_peer)
        restart()
        raise SystemExit("The service could not activate this change. Restored its prior configuration.")


def profile(peer):
    public_key = mitmproxy_rs.wireguard.pubkey(peer["server_key"])
    endpoint = peer["endpoint"]
    if ":" in endpoint:
        endpoint = f"[{endpoint}]"
    return f"""[Interface]
PrivateKey = {peer['client_key']}
Address = 10.0.0.1/32, fd78:6672:686f::1/128
DNS = 10.0.0.53

[Peer]
PublicKey = {public_key}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = {endpoint}:{peer.get('endpoint_port', peer['port'])}
PersistentKeepalive = 25
"""


def manage(args):
    if os.geteuid() != 0:
        raise SystemExit("Run this command with sudo.")
    with LOCK.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if args.action == "list":
            for file in peer_files(STATE):
                peer = json.loads(file.read_text())
                print(f"{file.stem}\t{peer['endpoint']}:{peer['port']}/udp")
            return
        path = STATE / "peers" / f"{args.name}.json"
        existing = json.loads(path.read_text()) if path.exists() else None
        if args.action == "add":
            for other in peer_files(STATE):
                if other != path and json.loads(other.read_text())["port"] == args.port:
                    raise SystemExit(f"UDP port {args.port} is already assigned to {other.stem}.")
            new_peer = dict(existing or {})
            if not existing:
                new_peer.update(
                    server_key=mitmproxy_rs.wireguard.genkey(),
                    client_key=mitmproxy_rs.wireguard.genkey(),
                    browser=[],
                )
            new_peer.update(port=args.port, endpoint=args.endpoint)
            if args.endpoint_port is not None:
                new_peer["endpoint_port"] = args.endpoint_port
            if new_peer != existing:
                apply_peer_change(path, new_peer, existing)
            print(f"{args.name} is ready on UDP {args.port}.")
        elif not existing:
            raise SystemExit(f"No profile named {args.name}.")
        elif args.action == "revoke":
            apply_peer_change(path, None, existing)
            print(f"Revoked {args.name}.")
        elif args.action == "browser":
            updated = dict(existing, browser=args.domains)
            if updated != existing:
                apply_peer_change(path, updated, existing)
            print(f"Updated HTTPS compression settings for {args.name}.")
        elif args.qr:
            if not os.isatty(1):
                raise SystemExit("Display the private QR code in a trusted terminal.")
            code = qrcode.QRCode(border=2)
            code.add_data(profile(existing))
            code.print_ascii(tty=True)
        else:
            print(profile(existing), end="")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    run = commands.add_parser("serve", help=argparse.SUPPRESS)
    run.add_argument("--state", type=Path, default=STATE)
    run.add_argument("--no-block-ads", action="store_true")
    add = commands.add_parser("add", help="Add or update a phone without rotating its keys.")
    add.add_argument("name", type=phone_name)
    add.add_argument("endpoint", type=endpoint_name)
    add.add_argument("port", type=udp_port)
    add.add_argument("--endpoint-port", type=udp_port)
    commands.add_parser("list", help="List phone names and endpoints.")
    revoke = commands.add_parser("revoke", help="Remove one phone's keys and listener.")
    revoke.add_argument("name", type=phone_name)
    browser = commands.add_parser("browser", help="Enable HTTPS compression for the listed domains.")
    browser.add_argument("name", type=phone_name)
    browser.add_argument("domains", nargs="*", type=browser_domain)
    export = commands.add_parser("profile", help="Export one private WireGuard client profile.")
    export.add_argument("name", type=phone_name)
    export.add_argument("--qr", action="store_true")
    args = parser.parse_args()
    if args.action == "serve":
        asyncio.run(serve(args.state, not args.no_block_ads))
    else:
        manage(args)


if __name__ == "__main__":
    main()
