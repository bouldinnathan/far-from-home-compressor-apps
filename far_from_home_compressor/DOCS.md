# Far From Home Compressor

## Getting started

1. In **Configuration**, enter your home IPv4 address or DNS name under **VPN endpoint**. Use the Home Assistant host LAN address for a home Wi-Fi test. For cellular use a reachable public address. If you use a relay, enter the relay address instead.
2. Add a phone with a name and a free UDP port from **51820–51823**. Save and start or restart the App.
3. Open the App’s **Web UI** on a computer. Show the QR code for the phone. In WireGuard on Android, iPhone, or GrapheneOS, scan it and approve the VPN connection.

For direct cellular access, forward the used UDP ports to the Home Assistant host on your router. Use the companion relay if the home ISP uses carrier-grade NAT. The QR code works with the official WireGuard app in either case.

## Optional HTTPS compression

The default routes traffic and filters ads and trackers through DNS. HTTPS retains its normal certificate checks. To also compress web images and text, enter a comma-separated list of **HTTPS compression sites** on the phone entry, then restart the App. Allow only sites you want optimized. Each domain includes its subdomains. Use `*` to cover every site, including sites whose native apps may reject this mode.

On that phone, connect the existing WireGuard profile and open **http://mitm.it** in the browser. Follow the platform steps to download and trust the guest’s certificate. On iPhone, open **Settings → General → About → Certificate Trust Settings** and enable trust for it. On GrapheneOS, install the certificate in the same Android user profile as the browser and WireGuard. Clearing the compression sites restores regular TLS connections for that phone without a new QR code.

## Relay and phone management

The companion relay installer runs on a reachable Linux server. Paste its token and public certificate into the App’s relay fields. The App makes an outbound TLS connection and relays the phones’ WireGuard UDP packets back home. Phone setup is the same QR import.

Remove a phone from Configuration and restart the App to revoke it. A later enrollment under that name generates fresh keys. Protect any App backup that contains its VPN keys or HTTPS certificate key.
