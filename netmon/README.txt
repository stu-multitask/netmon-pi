netmon - line and network dashboard for the Pi

Web page:   http://pi-smoke.local:8080/   (or http://<Pi's IP>:8080/)
Settings:   ~/netmon/config.ini, then: sudo systemctl restart netmon
Status:     systemctl status netmon        Log: journalctl -u netmon -n 50
Stop/remove: sudo systemctl disable --now netmon ; rm -rf ~/netmon
Data kept:  ~/netmon/data (devices.json, speedtests.csv, alerts.csv)
It only reads ~/fritzdump; the fritzdump monitor and uploads are unchanged.
Chart.js (MIT licence) is bundled in static/.

Spectrum tab: snapshots of the line's per-frequency data (QLN, SNR, bit loading, Hlog)
taken with go-dsl (bin/dsl). Settings in the [spectrum] section of config.ini.
Snapshots are kept in data/spectrum for 60 days. Licences in licences/.
