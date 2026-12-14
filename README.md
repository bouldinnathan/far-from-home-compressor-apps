# Far From Home Compressor

Install this repository from **Settings → Apps → Install app → Repositories** in Home Assistant OS. Select **Far From Home Compressor** and choose **Install**.

[![Add the Far From Home Compressor App repository](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2Fbouldinnathan%2Ffar-from-home-compressor-apps)

If My Home Assistant opens the wrong address, use the **Terminal & SSH** App on your Home Assistant OS instance:

```sh
ha store add https://github.com/bouldinnathan/far-from-home-compressor-apps &&
ha apps install cdbec7f5_far_from_home_compressor
```

If the repository is already listed, run only the `ha apps install` line.

Set your VPN endpoint and add one entry per phone under **Configuration**. Start the App and open its **Web UI** on your computer to display the WireGuard QR codes.

[App documentation](far_from_home_compressor/DOCS.md)
