# netmon-pi

A line and home-network dashboard for a Raspberry Pi sitting next to a FRITZ!Box on an FTTC (VDSL2) line.
It was written to gather evidence for an intermittent line fault, and grew into a small network monitor.

It reads the CSV logs written by the `fritzdump` line monitor (`~/fritzdump`), and adds:

- **Line**: sync rate, noise margin, attenuation, drops per day and by hour, errors per hour
- **Events**: every drop, reconnect, rate change and data-path change
- **Devices**: everything the FRITZ!Box knows about, with alerts for new devices and watched devices going offline
- **Speed tests**: scheduled and on demand, charted against the sync rate
- **Spectrum**: hourly per-frequency snapshots (quiet line noise, SNR, bit loading, Hlog) using [go-dsl](https://github.com/janh/go-dsl), plus one after each drop. Any two can be overlaid with the difference shown, and a chosen frequency band is tracked over time alongside the drops
- **Alerts**: phone notifications through [ntfy](https://ntfy.sh) (and optionally e-mail) for drops, daily summaries, slow speed tests and device changes

It uses only Python's standard library, so it runs comfortably on a Pi 3B+.

## Install or upgrade

On the Pi, as the normal user (not with sudo):

```
curl -fsSLo ~/netmon-install.sh https://raw.githubusercontent.com/stu-multitask/netmon-pi/main/netmon-install.sh && bash ~/netmon-install.sh
```

Running it again upgrades the program and keeps your settings and data. It:

- unpacks everything to `~/netmon`
- creates `~/netmon/config.ini` on first install (reading the FRITZ!Box user from `~/fritzdump-resync.sh` and generating a private ntfy topic)
- installs `speedtest-cli`
- sets up and starts the `netmon` systemd service

Then open `http://<pi-name>.local:8080/` on the home network.

## Settings

Edit `~/netmon/config.ini`, then run `sudo systemctl restart netmon`. The template in
[`netmon/config.ini.template`](netmon/config.ini.template) explains each option.

| What | Command |
|---|---|
| Status | `systemctl status netmon` |
| Log | `journalctl -u netmon -n 50` |
| Stop and remove | `sudo systemctl disable --now netmon; rm -rf ~/netmon` |

## Notes

- **FRITZ!OS 07.57** on the 7530 has a memory leak that repeated go-dsl snapshots can trigger. The installer warns if it finds that version; update the FRITZ!Box or set `enabled = no` under `[spectrum]`.
- go-dsl's notes say the FRITZ!Box web interface may need to be set to German for its data to be read.
- The dashboard has no login of its own. Keep it on the home network, or put it behind something like a Cloudflare Access policy.

## Building

`netmon-install.sh` is a self-extracting archive of the `netmon/` folder plus the go-dsl binary.
To rebuild it after changing the code:

```
tools/build-go-dsl.sh       # needs Go; builds netmon/bin/dsl for the Pi
tools/build-installer.sh    # writes netmon-install.sh
```

## Third-party software

- [go-dsl](https://github.com/janh/go-dsl) by Jan Hoffmann, Mozilla Public License 2.0, bundled as a binary built unmodified from the commit named in `tools/build-go-dsl.sh`. Licences are in `netmon/licences/`.
- [Chart.js](https://www.chartjs.org/) 4.4.1, MIT licence, in `netmon/static/`.
