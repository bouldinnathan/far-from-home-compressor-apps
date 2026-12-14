"""Home Assistant App configuration and private profile downloads."""

import argparse
import asyncio
import html
import io
import json
import os
import re
import stat
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import mitmproxy_rs
import qrcode

from .proxy import browser_domain, endpoint_name, peer_files, phone_name, profile, serve, store_peer

SUPERVISOR = "172.30.32.2"
PORTS = range(51820, 51824)
APP_UID = 10001


def domains(value):
    return [browser_domain(domain) for domain in (value or "").replace(",", " ").split()]


def configured_phones(config):
    phones = config.get("phones", [])
    endpoint = endpoint_name(config["endpoint"]) if phones else ""
    devices = {}
    ports = set()
    for phone in phones:
        name = phone_name(phone["name"])
        port = phone["port"]
        if name in devices:
            raise ValueError("Each phone needs a unique name.")
        if port not in PORTS or port in ports:
            raise ValueError("Assign a different port from 51820 through 51823 to each phone.")
        ports.add(port)
        devices[name] = {
            "endpoint": endpoint,
            "port": port,
            "browser": domains(phone.get("compression_sites", "")),
        }
    return devices


def sync_peers(state, devices):
    active = {}
    for name, settings in devices.items():
        path = state / "peers" / f"{name}.json"
        if path.exists():
            existing = json.loads(path.read_text())
        else:
            existing = {
                "server_key": mitmproxy_rs.wireguard.genkey(),
                "client_key": mitmproxy_rs.wireguard.genkey(),
            }
        current = dict(existing, **settings)
        if current != existing:
            store_peer(path, current, owner=None)
        active[name] = current
    for path in peer_files(state):
        if path.stem not in active:
            path.unlink()
    return active


def relay_config(state, config, devices):
    token = config.get("relay_token", "")
    if not token or not devices:
        return None
    if not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", token):
        raise ValueError("The relay token must contain 32 to 128 letters, numbers, hyphens, or underscores.")
    host = next(iter(devices.values()))["endpoint"]
    port = int(config.get("relay_control_port", 7000))
    if port < 1 or port > 65535:
        raise ValueError("The relay control port is invalid.")
    sections = [
        f"serverAddr = {json.dumps(host)}",
        f"serverPort = {port}",
        "loginFailExit = false",
        'auth.method = "token"',
        f"auth.token = {json.dumps(token)}",
        'auth.additionalScopes = ["HeartBeats", "NewWorkConns"]',
        "transport.tls.enable = true",
        f"transport.tls.serverName = {json.dumps(host)}",
    ]
    if config.get("relay_ca"):
        certificate = state / "relay-ca.pem"
        certificate.write_text(config["relay_ca"])
        sections.append(f"transport.tls.trustedCaFile = {json.dumps(str(certificate))}")
    else:
        sections.append("transport.tls.useSystemCa = true")
    for phone in devices.values():
        port = phone["port"]
        sections.extend((
            "",
            "[[proxies]]",
            f'name = "far-from-home-{port}"',
            'type = "udp"',
            'localIP = "127.0.0.1"',
            f"localPort = {port}",
            f"remotePort = {port}",
        ))
    path = state / "frpc.toml"
    path.write_text("\n".join(sections) + "\n")
    return path


def page(peers):
    rows = []
    for name, peer in peers.items():
        mode = "HTTPS compression enabled" if peer["browser"] else "DNS filtering and VPN"
        certificate = ""
        if peer["browser"]:
            certificate = '<p>After connecting, open <a href="http://mitm.it">mitm.it</a> on this phone to approve its HTTPS certificate.</p>'
        rows.append(
            f'<li><h2>{html.escape(name)}</h2><p>{mode}</p>'
            f'<p><a href="phone/{name}/qr.png">Show QR code</a> · '
            f'<a href="phone/{name}/wireguard.conf">Download WireGuard profile</a></p>'
            f"{certificate}</li>"
        )
    body = "".join(rows) or "<li>Set the endpoint and add a phone under the App’s Configuration tab.</li>"
    return (
        '<!doctype html><html lang="en"><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<title>Far From Home Compressor</title>'
        '<style>body{font:16px system-ui;max-width:44rem;margin:3rem auto;padding:0 1rem}'
        'ul{list-style:none;padding:0}li{border-top:1px solid #aaa;padding:.75rem 0}'
        'h2{margin:.25rem 0;font-size:1.15rem}a{color:#176caa}</style>'
        '<h1>Far From Home Compressor</h1>'
        '<p>Open WireGuard on the phone, scan its QR code, then approve the VPN connection.</p>'
        f"<ul>{body}</ul></html>"
    ).encode()


def ingress_handler(peers):
    class IngressHandler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def send_payload(self, kind, body, filename=None):
            self.send_response(200)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'self'")
            if filename:
                self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.client_address[0] != SUPERVISOR:
                self.send_error(403)
                return
            if self.path == "/":
                self.send_payload("text/html; charset=utf-8", page(peers))
                return
            resource = re.fullmatch(r"/phone/([a-z0-9-]+)/(qr\.png|wireguard\.conf)", self.path)
            if not resource or resource[1] not in peers:
                self.send_error(404)
                return
            name, kind = resource.groups()
            config = profile(peers[name])
            if kind == "wireguard.conf":
                self.send_payload("application/octet-stream", config.encode(), f"{name}.conf")
            else:
                output = io.BytesIO()
                qrcode.make(config).save(output, format="PNG")
                self.send_payload("image/png", output.getvalue())

    return IngressHandler


async def run_app(state, config, devices):
    peers = sync_peers(state, devices)
    relay = relay_config(state, config, devices)
    worker = None
    if relay:
        worker = subprocess.Popen(["/usr/local/bin/frpc", "-c", str(relay)])
    with ThreadingHTTPServer(("0.0.0.0", 8099), ingress_handler(peers)) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            await serve(state, config.get("block_ads", True), domains(config.get("allow_domains", "")))
        finally:
            server.shutdown()
            if worker is not None:
                worker.terminate()
                worker.wait(timeout=10)


def prepare_state(data):
    state = data / "state"
    state.mkdir(mode=0o700, exist_ok=True)
    folders = (state, state / "ca", state / "peers")
    for folder in folders:
        folder.mkdir(mode=0o700, exist_ok=True)
    if os.geteuid() == 0:
        mode = stat.S_IMODE(data.stat().st_mode)
        if not mode & stat.S_IXOTH:
            # The Supervisor owns /data. Give the App's group search access
            # to its state subdirectory if the mount is private to root.
            os.chown(data, -1, APP_UID)
            os.chmod(data, mode | stat.S_IXGRP)
        for folder in folders:
            os.chown(folder, APP_UID, APP_UID)
        os.setgroups([])
        os.setgid(APP_UID)
        os.setuid(APP_UID)
    return state


def main():
    os.umask(0o077)
    data = Path("/data")
    config = json.loads((data / "options.json").read_text())
    try:
        devices = configured_phones(config)
        state = prepare_state(data)
        asyncio.run(run_app(state, config, devices))
    except (ValueError, KeyError, argparse.ArgumentTypeError) as error:
        raise SystemExit(f"Check Far From Home Compressor configuration: {error}") from None


if __name__ == "__main__":
    main()
