#!/usr/bin/env python3
"""netmon - line and home-network dashboard for the Pi.

Reads the CSV logs written by fritzdump-resync.sh (events-*, linestats-*,
dslerrors-*), keeps a list of devices on the network from the FRITZ!Box,
runs scheduled speed tests and sends alerts (ntfy and/or e-mail).
Serves a dashboard on http://<pi>:8080/ .  Standard library only.

    python3 netmon.py [config.ini]
"""
import base64, configparser, csv, glob, io, json, os, re, smtplib, subprocess, sys, threading, time
import urllib.error, urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
CFG_PATH = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "config.ini")

# ----------------------------------------------------------------- config
cfg = configparser.ConfigParser(interpolation=None)
cfg.read_dict({
    "general": {"port": "8080", "data_dir": "~/fritzdump", "state_dir": os.path.join(HERE, "data"), "password": ""},
    "fritzbox": {"host": "192.168.178.1", "user": "", "password_file": "~/.fritzdump-pass"},
    "exclude": {},
    "devices": {"enabled": "yes", "scan_minutes": "5", "offline_alert_minutes": "10", "new_device_alerts": "yes"},
    "speedtest": {"enabled": "yes", "times": "03:30, 12:30, 20:30", "command": "speedtest-cli --json --secure",
                  "alert_below_pct": "50", "timeout": "150"},
    "spectrum": {"enabled": "yes", "binary": os.path.join(HERE, "bin", "dsl"), "times": "", "every_minutes": "60",
                 "offset_minutes": "5", "watch_band_mhz": "0.9-1.4",
                 "after_drop": "yes", "min_gap_minutes": "10", "keep_days": "60", "load_support_data": "1", "timeout": "240"},
    "alerts": {"ntfy_url": "", "ntfy_token": "", "email_to": "", "email_from": "", "smtp_host": "", "smtp_port": "587",
               "smtp_user": "", "smtp_password": "", "drop_alerts": "yes", "batch_minutes": "30",
               "data_path_alerts": "yes", "daily_summary": "09:00"},
})
cfg.read(CFG_PATH)
G = cfg["general"]
DATA_DIR = os.path.expanduser(G["data_dir"])
STATE_DIR = os.path.expanduser(G["state_dir"])
os.makedirs(STATE_DIR, exist_ok=True)


def yes(section, key):
    return cfg[section].get(key, "no").strip().lower() in ("yes", "true", "1", "on")


def log(*a):
    print(datetime.now().strftime("%F %T"), *a, flush=True)


def ts_of(s):
    try:
        return datetime.fromisoformat(s.strip()).timestamp()
    except ValueError:
        return None


def num(x):
    try:
        return float(x)
    except (TypeError, ValueError):
        return None


def fmt_t(t, f="%a %d %b %H:%M"):
    return datetime.fromtimestamp(t).strftime(f)


def fmt_dur(s):
    s = int(round(s or 0))
    if s < 120:
        return f"{s} s"
    if s < 7200:
        return f"{s // 60} min"
    return f"{s / 3600:.1f} h"


# Windows not counted as drops (router swaps, engineer work): "start | end | label"
EXCLUDE = []
for _k, _v in cfg["exclude"].items():
    p = [x.strip() for x in _v.split("|")]
    if len(p) >= 2 and ts_of(p[0]) and ts_of(p[1]):
        EXCLUDE.append((ts_of(p[0]), ts_of(p[1]), p[2] if len(p) > 2 else "Excluded"))


# ----------------------------------------------------------------- CSV logs
class Logs:
    """Parses the weekly CSV files once and re-reads only files that changed."""

    def __init__(self):
        self.cache = {}
        self.lock = threading.Lock()

    def _parse(self, kind, path):
        with open(path, "rb") as f:
            data = f.read().replace(b"\0", b"").decode("utf-8", "replace").replace("\r", "")
        out = []
        for r in csv.reader(io.StringIO(data)):
            if not r or not r[0][:2] == "20":
                continue
            t = ts_of(r[0])
            if t is None:
                continue
            if kind == "events":
                if len(r) < 3:
                    continue
                out.append((t, r[1], r[2]) + tuple(num(x) for x in (r[3:9] + [""] * 6)[:6]))
            elif kind == "linestats":
                r = (r + [""] * 9)[:9]
                out.append((t, r[1], num(r[2]), num(r[3]), num(r[4]), num(r[5]), num(r[6]), num(r[7]), r[8]))
            else:
                r = (r + [""] * 7)[:7]
                out.append((t,) + tuple(num(x) or 0 for x in r[1:7]))
        return out

    def rows(self, kind):
        with self.lock:
            rows = []
            for p in sorted(glob.glob(os.path.join(DATA_DIR, f"{kind}-*.csv"))):
                try:
                    st = os.stat(p)
                except OSError:
                    continue
                key = (st.st_mtime_ns, st.st_size)
                c = self.cache.get(p)
                if not c or c[0] != key:
                    try:
                        c = (key, self._parse(kind, p))
                    except OSError:
                        continue
                    self.cache[p] = c
                rows.extend(c[1])
        if kind == "events":
            seen, out = set(), []
            for r in sorted(rows, key=lambda r: r[0]):
                k = r[:3]
                if k not in seen:
                    seen.add(k)
                    out.append(r)
            return out
        rows.sort(key=lambda r: r[0])
        return rows


LOGS = Logs()


def classify(ev):
    """Returns (kind, note). kind is DROP, UP, RATE, PATH, MONITOR, EXCLUDED or the raw type."""
    t, typ, det = ev[0], ev[1], ev[2]
    if typ in ("RESYNC", "LINE_UP"):
        for a, b, lab in EXCLUDE:
            if a <= t < b:
                return "EXCLUDED", lab
    if typ == "RESYNC":
        if "not answering" in det or "capture stream dropped" in det:
            return "MONITOR", ""
        return "DROP", ""
    return {"LINE_UP": "UP", "RATE_CHANGE": "RATE", "DATA_PATH": "PATH"}.get(typ, typ), ""


def drops_with_outage(events):
    """List of (drop_time, outage_seconds or None, reconnect_kbit or None)."""
    out, pending = [], None
    for ev in events:
        k, _ = classify(ev)
        if k == "DROP":
            if pending is not None:
                out.append((pending, None, None))
            pending = ev[0]
        elif k == "UP" and pending is not None:
            out.append((pending, ev[0] - pending, ev[3]))
            pending = None
    if pending is not None:
        out.append((pending, None, None))
    return out


def window_of(hour):
    if hour < 7:
        return "night"
    if hour < 17:
        return "day"
    return "evening"


# ----------------------------------------------------------------- FRITZ!Box TR-064
def fritz_password():
    try:
        with open(os.path.expanduser(cfg["fritzbox"]["password_file"])) as f:
            return f.read().strip()
    except OSError:
        return ""


def tr064(control, service, action, args=None, timeout=10):
    host = cfg["fritzbox"]["host"]
    url = f"http://{host}:49000/upnp/control/{control}"
    st = f"urn:dslforum-org:service:{service}"
    a = "".join(f"<{k}>{v}</{k}>" for k, v in (args or {}).items())
    body = ('<?xml version="1.0" encoding="utf-8"?><s:Envelope s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/" '
            'xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>'
            f'<u:{action} xmlns:u="{st}">{a}</u:{action}></s:Body></s:Envelope>').encode()
    pm = urllib.request.HTTPPasswordMgrWithDefaultRealm()
    pm.add_password(None, f"http://{host}:49000/", cfg["fritzbox"]["user"], fritz_password())
    op = urllib.request.build_opener(urllib.request.HTTPDigestAuthHandler(pm))
    req = urllib.request.Request(url, data=body, headers={"Content-Type": 'text/xml; charset="utf-8"',
                                                          "SOAPACTION": f"{st}#{action}"})
    x = op.open(req, timeout=timeout).read().decode("utf-8", "replace")
    return {m.group(1): m.group(2) for m in re.finditer(r"<(New[\w-]+)>([^<]*)</\1>", x)}


_live = {"t": 0, "v": None}


def live_dsl():
    """Current sync/attainable from the FRITZ!Box, cached for a minute."""
    if time.time() - _live["t"] < 60:
        return _live["v"]
    _live["t"] = time.time()
    try:
        r = tr064("wandslifconfig1", "WANDSLInterfaceConfig:1", "GetInfo", timeout=4)
        _live["v"] = {"down_kbit": num(r.get("NewDownstreamCurrRate")), "up_kbit": num(r.get("NewUpstreamCurrRate")),
                      "down_max": num(r.get("NewDownstreamMaxRate")), "up_max": num(r.get("NewUpstreamMaxRate")),
                      "status": r.get("NewStatus")}
    except Exception as e:
        _live["v"] = {"error": str(e)[:120]}
    return _live["v"]


def fritz_hosts():
    """All hosts the FRITZ!Box knows: list of dicts with mac, ip, name, active, iface."""
    hosts = []
    try:
        r = tr064("hosts", "Hosts:1", "X_AVM-DE_GetHostListPath")
        path = r.get("NewX_AVM-DE_HostListPath")
        if path:
            pm = urllib.request.HTTPPasswordMgrWithDefaultRealm()
            host = cfg["fritzbox"]["host"]
            pm.add_password(None, f"http://{host}:49000/", cfg["fritzbox"]["user"], fritz_password())
            op = urllib.request.build_opener(urllib.request.HTTPDigestAuthHandler(pm))
            root = ET.fromstring(op.open(f"http://{host}:49000{path}", timeout=15).read())
            for it in root.iter("Item"):
                g = lambda tag: (it.findtext(tag) or "").strip()
                hosts.append({"mac": g("MACAddress").upper(), "ip": g("IPAddress"), "name": g("HostName"),
                              "active": g("Active") == "1", "iface": g("InterfaceType"),
                              "speed": g("X_AVM-DE_Speed")})
            return [h for h in hosts if h["mac"]]
    except Exception as e:
        log("host list path failed, trying one by one:", e)
    n = int(tr064("hosts", "Hosts:1", "GetHostNumberOfEntries").get("NewHostNumberOfEntries", 0))
    for i in range(n):
        r = tr064("hosts", "Hosts:1", "GetGenericHostEntry", {"NewIndex": i})
        hosts.append({"mac": r.get("NewMACAddress", "").upper(), "ip": r.get("NewIPAddress", ""),
                      "name": r.get("NewHostName", ""), "active": r.get("NewActive") == "1",
                      "iface": r.get("NewInterfaceType", ""), "speed": ""})
    return [h for h in hosts if h["mac"]]


# ----------------------------------------------------------------- small state files
def load_json(name, default):
    try:
        with open(os.path.join(STATE_DIR, name)) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def save_json(name, data):
    p = os.path.join(STATE_DIR, name)
    with open(p + ".tmp", "w") as f:
        json.dump(data, f, indent=1)
    os.replace(p + ".tmp", p)


def append_csv(name, header, row):
    p = os.path.join(STATE_DIR, name)
    new = not os.path.exists(p)
    with open(p, "a", newline="") as f:
        w = csv.writer(f)
        if new:
            w.writerow(header)
        w.writerow(row)


def read_csv(name):
    try:
        with open(os.path.join(STATE_DIR, name), newline="") as f:
            return list(csv.DictReader(f))
    except OSError:
        return []


# ----------------------------------------------------------------- alerts
class Alerter:
    def __init__(self):
        self.q = []          # unsent messages (title, body, priority, tags)
        self.lock = threading.Lock()

    def channels(self):
        a = cfg["alerts"]
        ch = []
        if a["ntfy_url"].strip():
            ch.append("ntfy")
        if a["email_to"].strip() and a["smtp_host"].strip():
            ch.append("email")
        return ch

    def send(self, title, body, priority="default", tags=""):
        with self.lock:
            self.q.append((time.time(), title, body, priority, tags))
            self.q = self.q[-50:]
        log("alert:", title, "|", body.replace("\n", " / "))
        threading.Thread(target=self.flush, daemon=True).start()

    def flush(self):
        with self.lock:
            pending, self.q = self.q, []
        failed = []
        for item in pending:
            t, title, body, prio, tags = item
            ok, errs = True, []
            if not self.channels():
                ok, errs = False, ["no alert channel set up in config.ini"]
            for ch in self.channels():
                try:
                    (self._ntfy if ch == "ntfy" else self._email)(title, body, prio, tags)
                except Exception as e:
                    ok = False
                    errs.append(f"{ch}: {e}")
            status = "sent" if ok else "failed: " + "; ".join(errs)[:200]
            append_csv("alerts.csv", ["time", "title", "message", "status"],
                       [datetime.fromtimestamp(t).strftime("%F %T"), title, body, status])
            if not ok and self.channels() and time.time() - t < 6 * 3600:
                failed.append(item)
        if failed:
            with self.lock:
                self.q = failed + self.q

    def _ntfy(self, title, body, prio, tags):
        a = cfg["alerts"]
        h = {"Title": title.encode("ascii", "replace").decode(), "Priority": prio}
        if tags:
            h["Tags"] = tags
        if a["ntfy_token"].strip():
            h["Authorization"] = "Bearer " + a["ntfy_token"].strip()
        req = urllib.request.Request(a["ntfy_url"].strip(), data=body.encode(), headers=h)
        urllib.request.urlopen(req, timeout=15).read()

    def _email(self, title, body, prio, tags):
        a = cfg["alerts"]
        m = EmailMessage()
        m["Subject"] = "[netmon] " + title
        m["From"] = a["email_from"].strip() or a["smtp_user"].strip()
        m["To"] = a["email_to"].strip()
        m.set_content(body)
        with smtplib.SMTP(a["smtp_host"].strip(), int(a["smtp_port"]), timeout=20) as s:
            s.starttls()
            if a["smtp_user"].strip():
                s.login(a["smtp_user"].strip(), a["smtp_password"])
            s.send_message(m)


ALERT = Alerter()


def line_watcher():
    """Turns new monitor events into alerts, batching bursts of drops."""
    st = load_json("alert_state.json", {})
    last_t = st.get("last_event_t") or time.time()
    batch_s = int(cfg["alerts"]["batch_minutes"]) * 60
    last_sent = 0.0
    held = []           # drops waiting to be summarised
    pending_drop = None
    while True:
        try:
            evs = [e for e in LOGS.rows("events") if e[0] > last_t]
            for ev in evs:
                k, _ = classify(ev)
                if k == "DROP":
                    pending_drop = ev[0]
                elif k == "UP" and pending_drop is not None:
                    held.append((pending_drop, ev[0] - pending_drop, ev[3]))
                    if yes("spectrum", "after_drop"):
                        SPEC_STATE["after_drop_at"] = ev[0] + 180
                    pending_drop = None
                elif k == "PATH" and yes("alerts", "data_path_alerts"):
                    ALERT.send("Line data path changed", f"{fmt_t(ev[0])}: {ev[2]}", "default", "gear")
                last_t = max(last_t, ev[0])
            if evs:
                save_json("alert_state.json", {"last_event_t": last_t})
            now = time.time()
            if held and yes("alerts", "drop_alerts") and now - last_sent >= batch_s:
                today = sum(1 for d in drops_with_outage(LOGS.rows("events"))
                            if datetime.fromtimestamp(d[0]).date() == datetime.now().date())
                if len(held) == 1:
                    t, dur, kb = held[0]
                    body = (f"Dropped at {fmt_t(t, '%H:%M:%S')}, back after {fmt_dur(dur)}"
                            + (f" at {kb:,.0f} kbit/s" if kb else "") + f". Drops today: {today}.")
                    title = "Line dropped" if dur < 600 else f"Line was down for {fmt_dur(dur)}"
                else:
                    body = "\n".join(f"{fmt_t(t, '%H:%M')}  down {fmt_dur(d)}" + (f", back at {kb:,.0f}" if kb else "")
                                     for t, d, kb in held) + f"\nDrops today: {today}."
                    title = f"{len(held)} line drops since {fmt_t(held[0][0], '%H:%M')}"
                prio = "high" if any(d >= 600 for _, d, _ in held) or len(held) >= 3 else "default"
                ALERT.send(title, body, prio, "warning")
                held, last_sent = [], now
        except Exception as e:
            log("line watcher:", e)
        if ALERT.q:
            ALERT.flush()
        time.sleep(20)


def daily_summary_text(day):
    t0 = datetime.combine(day, datetime.min.time()).timestamp()
    t1 = t0 + 86400
    ds = [d for d in drops_with_outage(LOGS.rows("events")) if t0 <= d[0] < t1]
    er = [r for r in LOGS.rows("dslerrors") if t0 <= r[0] < t1]
    crc, es, ses = sum(r[1] for r in er), sum(r[5] for r in er), sum(r[6] for r in er)
    wins = {"night": 0, "day": 0, "evening": 0}
    for d in ds:
        wins[window_of(datetime.fromtimestamp(d[0]).hour)] += 1
    ups = [d[2] for d in ds if d[2]]
    s = (f"{day:%a %d %b}: {len(ds)} drops (night {wins['night']}, day {wins['day']}, evening {wins['evening']}).\n"
         f"CRC errors {crc:,.0f}, errored secs {es:,.0f}, severely errored {ses:,.0f}.")
    if ups:
        s += f"\nReconnect sync {min(ups):,.0f}-{max(ups):,.0f} kbit/s."
    sp = [r for r in read_csv("speedtests.csv") if r.get("time", "").startswith(day.strftime("%Y-%m-%d")) and r.get("download_mbit")]
    if sp:
        s += "\nSpeed tests: " + ", ".join(f"{r['time'][11:16]} {float(r['download_mbit']):.1f}/{float(r['upload_mbit']):.1f} Mbit/s" for r in sp)
    return s


def scheduler():
    """Daily summary and speed tests at fixed times."""
    done = load_json("schedule_state.json", {})
    while True:
        now = datetime.now()
        hm, today = now.strftime("%H:%M"), now.strftime("%F")
        try:
            dsum = cfg["alerts"]["daily_summary"].strip()
            if dsum and hm == dsum and done.get("summary") != today:
                done["summary"] = today
                save_json("schedule_state.json", done)
                ALERT.send("Daily line summary", daily_summary_text((now - timedelta(days=1)).date()), "low", "bar_chart")
            if yes("speedtest", "enabled"):
                for slot in [s.strip() for s in cfg["speedtest"]["times"].split(",") if s.strip()]:
                    key = "speed " + slot
                    if hm == slot and done.get(key) != today:
                        done[key] = today
                        save_json("schedule_state.json", done)
                        run_speedtest("scheduled")
            if yes("spectrum", "enabled"):
                every = int(cfg["spectrum"]["every_minutes"] or 0)
                if every > 0:
                    mins = now.hour * 60 + now.minute
                    key = "spectrum every " + now.strftime("%F %H:%M")
                    if mins % every == int(cfg["spectrum"]["offset_minutes"] or 0) % every and done.get("spectrum_every") != key:
                        done["spectrum_every"] = key
                        save_json("schedule_state.json", done)
                        spectrum_start("scheduled " + hm)
                for slot in [s.strip() for s in cfg["spectrum"]["times"].split(",") if s.strip()]:
                    key = "spectrum " + slot
                    if hm == slot and done.get(key) != today:
                        done[key] = today
                        save_json("schedule_state.json", done)
                        spectrum_start("scheduled " + slot)
                ad = SPEC_STATE.get("after_drop_at")
                if ad and time.time() >= ad:
                    SPEC_STATE["after_drop_at"] = None
                    gap = int(cfg["spectrum"]["min_gap_minutes"]) * 60
                    if time.time() - SPEC_STATE.get("last_run", 0) >= gap:
                        spectrum_start("after drop at " + fmt_t(ad - 180, "%H:%M:%S"))
        except Exception as e:
            log("scheduler:", e)
        time.sleep(20)


# ----------------------------------------------------------------- spectrum snapshots (go-dsl)
SPEC_LOCK = threading.Lock()
SPEC_STATE = {"after_drop_at": None, "last_run": 0}
SPEC_DIR = os.path.join(STATE_DIR, "spectrum")
SPEC_FILES = ("summary.txt", "qln.svg", "qln_scaled.svg", "snr.svg", "snr_scaled.svg", "bits.svg", "bits_scaled.svg",
              "hlog.svg", "hlog_scaled.svg")


def spectrum_start(trigger):
    if SPEC_LOCK.locked():
        return "A spectrum snapshot is already running."
    threading.Thread(target=run_spectrum, args=(trigger,), daemon=True).start()
    return "Snapshot started; it takes one to three minutes."


def run_spectrum(trigger):
    if not SPEC_LOCK.acquire(blocking=False):
        return
    t0 = time.time()
    SPEC_STATE["last_run"] = t0
    sid = datetime.fromtimestamp(t0).strftime("%Y%m%d_%H%M%S")
    d = os.path.join(SPEC_DIR, sid)
    meta = {"id": sid, "time": t0 * 1000, "trigger": trigger, "ok": False, "error": ""}
    try:
        os.makedirs(d, exist_ok=True)
        sc = cfg["spectrum"]
        binary = os.path.expanduser(sc["binary"])
        if not os.path.isfile(binary):
            raise RuntimeError(f"go-dsl not found at {binary}")
        sec = os.path.join(STATE_DIR, ".dsl-secrets.toml")
        fd = os.open(sec, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write("Password = " + json.dumps(fritz_password()) + "\n")
        empty = os.path.join(STATE_DIR, ".dsl-config.toml")
        if not os.path.exists(empty):
            open(empty, "w").close()
        cmd = [binary, "-config", empty, "-secrets", sec, "-state-dir", "", "-d", "fritzbox",
               "-u", cfg["fritzbox"]["user"], "-o", "LoadSupportData=" + sc["load_support_data"].strip(), cfg["fritzbox"]["host"]]
        p = subprocess.run(cmd, cwd=d, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=int(sc["timeout"]))
        out = (p.stdout + p.stderr).strip()
        for fn in os.listdir(d):
            m = re.match(r"dsl_\d{8}_\d{6}_(.+)$", fn)
            if m:
                if m.group(1) in SPEC_FILES:
                    os.replace(os.path.join(d, fn), os.path.join(d, m.group(1)))
                else:
                    os.remove(os.path.join(d, fn))      # raw data: large and may hold private details
        if p.returncode != 0 or not os.path.exists(os.path.join(d, "summary.txt")):
            raise RuntimeError(out.splitlines()[-1] if out else f"go-dsl exited with code {p.returncode}")
        meta["ok"] = True
        with open(os.path.join(d, "summary.txt")) as f:
            meta["summary"] = f.read()[:6000]
        try:
            meta["metrics"] = spectrum_metrics(sid, meta["summary"])
        except Exception as e:
            log("spectrum metrics:", e)
    except subprocess.TimeoutExpired:
        meta["error"] = "timed out"
    except Exception as e:
        meta["error"] = str(e)[:400]
    finally:
        meta["seconds"] = round(time.time() - t0)
        try:
            with open(os.path.join(d, "meta.json"), "w") as f:
                json.dump(meta, f)
        except OSError:
            pass
        prune_spectrum()
        SPEC_LOCK.release()
        log("spectrum snapshot", sid, "ok" if meta["ok"] else "failed: " + meta["error"])


def prune_spectrum():
    keep = time.time() - int(cfg["spectrum"]["keep_days"]) * 86400
    for sid in os.listdir(SPEC_DIR) if os.path.isdir(SPEC_DIR) else []:
        try:
            if datetime.strptime(sid, "%Y%m%d_%H%M%S").timestamp() < keep:
                import shutil
                shutil.rmtree(os.path.join(SPEC_DIR, sid), ignore_errors=True)
        except ValueError:
            pass


# --- reading the go-dsl graphs back into numbers (go-dsl's raw output is not kept)
def _svg_series(fn, step=1):
    """{fill colour: [(x, y), ...]} from a go-dsl SVG graph, in the graph's own axis units."""
    with open(fn) as f:
        s = f.read()
    xt = [(float(x), float(v)) for x, v in re.findall(r'<text x="([\d.]+)" y="108\.5">(-?[\d.]+)</text>', s)]
    yt = [(float(y) - 4, float(v)) for y, v in re.findall(r'<text x="23\.5" y="([\d.]+)">(-?[\d.]+)</text>', s)]
    if len(xt) < 2 or len(yt) < 2:
        return {}
    xf = lambda px: xt[0][1] + (px - xt[0][0]) * (xt[-1][1] - xt[0][1]) / (xt[-1][0] - xt[0][0])
    yf = lambda py: yt[0][1] + (py - yt[0][0]) * (yt[-1][1] - yt[0][1]) / (yt[-1][0] - yt[0][0])
    found = []
    tr = r'translate\(([-\d.]+) ([-\d.]+)\) scale\(([-\d.]+) ([-\d.]+)\)'
    for m in re.finditer(r'<path transform="' + tr + r'"([^>]*?) d="([^"]*)"', s):
        found.append((m.groups()[:4], m.group(5), m.group(6)))
    for g in re.finditer(r'<g transform="' + tr + r'">(.*?)</g>', s, re.S):
        for m in re.finditer(r'<path ([^>]*?)d="([^"]*)"', g.group(5)):
            found.append((g.groups()[:4], m.group(1), m.group(2)))
    out = {}
    for (tx, ty, sx, sy), attrs, d in found:
        fill = re.search(r'fill="(#[0-9a-fA-F]{6})"', attrs)
        if not fill or not d:
            continue
        tx, ty, sx, sy = float(tx), float(ty), float(sx), float(sy)
        vals = {}
        for sub in d.split("z"):
            toks = re.findall(r"[A-Za-z]|-?\d*\.?\d+", sub)
            x = y = 0.0
            i, cmd = 0, None
            while i < len(toks):
                t = toks[i]
                if t.isalpha():
                    cmd = t; i += 1; continue
                px, py = x, y
                if cmd in "ML":
                    x, y = float(t), float(toks[i + 1]); i += 2
                elif cmd == "l":
                    x += float(t); y += float(toks[i + 1]); i += 2
                elif cmd == "V":
                    y = float(t); i += 1
                elif cmd == "v":
                    y += float(t); i += 1
                elif cmd == "H":
                    x = float(t); i += 1
                elif cmd == "h":
                    x += float(t); i += 1
                else:
                    i += 1; continue
                if cmd == "M":
                    cmd = "L"; continue
                if x > px:
                    u = int(px) if px == int(px) else int(px) + 1
                    while u < x:
                        yy = py + (y - py) * (u - px) / (x - px)
                        if yy > 0 and u % step == 0:
                            vals[u] = yy
                        u += 1
        out[fill.group(1).lower()] = sorted((xf(tx + u * sx), yf(ty + v * sy)) for u, v in vals.items())
    return out


def _band():
    a, b = (float(v) for v in cfg["spectrum"]["watch_band_mhz"].split("-"))
    return a, b


def spectrum_series(sid):
    """Per-snapshot numbers, cached in series.json: bits per tone, SNR and QLN against MHz."""
    d = os.path.join(SPEC_DIR, sid)
    cache = os.path.join(d, "series.json")
    if os.path.exists(cache):
        with open(cache) as f:
            return json.load(f)
    ser = {}
    if os.path.exists(os.path.join(d, "bits.svg")):
        b = _svg_series(os.path.join(d, "bits.svg"))
        for col, key in (("#007fff", "bits_down"), ("#60c000", "bits_up")):
            ser[key] = [[round(t * 0.0043125, 4), round(v)] for t, v in ((round(t), v) for t, v in b.get(col, []))]
    for kind in ("snr", "qln"):
        fp = os.path.join(d, kind + ".svg")
        if os.path.exists(fp):
            sr = _svg_series(fp, step=4)
            pts = sr.get("#5f5f5f") or (list(sr.values())[0] if sr else [])
            ser[kind] = [[round(f, 4), round(v, 1)] for f, v in pts]
    with open(cache, "w") as f:
        json.dump(ser, f)
    return ser


def _num_pair(summary, label):
    m = re.search(r"^\s*" + re.escape(label) + r":\s+(\S+)(?:\s+\S*?/?\S*)?\s+(\S+)", summary, re.M)
    if not m:
        return None, None
    return num(m.group(1)), num(m.group(2))


def spectrum_metrics(sid, summary):
    ser = spectrum_series(sid)
    a, b = _band()
    m = {}
    up = re.search(r"Uptime:\s+(.+)", summary)
    secs = 0
    if up:
        for n_, unit in re.findall(r"(\d+)\s*(day|hour|minute|second)", up.group(1)):
            secs += int(n_) * {"day": 86400, "hour": 3600, "minute": 60, "second": 1}[unit]
    m["uptime_s"] = secs or None
    for label, key in (("Actual rate", "rate"), ("Attainable rate", "attainable"), ("SNR margin", "margin"),
                       ("Attenuation", "atten"), ("FEC Count", "fec"), ("CRC Count", "crc"), ("ES Count", "es"),
                       ("SES Count", "ses"), ("RTX C Count", "rtx_c"), ("RTX UC Count", "rtx_uc"), ("RTX TX Count", "rtx_tx")):
        m[key] = _num_pair(summary, label)[0]
    rt = re.search(r"Retransmission:\s+(\S+)", summary)
    m["retransmission"] = rt.group(1) if rt else None
    hrs = secs / 3600 if secs else None
    for key in ("fec", "crc", "es", "ses", "rtx_c", "rtx_uc"):
        m[key + "_per_h"] = round(m[key] / hrs, 1) if hrs and m.get(key) is not None else None
    bits = ser.get("bits_down", [])
    m["bits_total"] = sum(v for _, v in bits)
    m["tones_loaded"] = sum(1 for _, v in bits if v > 0)
    m["band_bits"] = sum(v for f, v in bits if a <= f <= b)
    snr = [v for f, v in ser.get("snr", []) if a <= f <= b]
    m["band_snr"] = round(sum(snr) / len(snr), 1) if snr else None
    q = [v for f, v in ser.get("qln", []) if a <= f <= b]
    m["band_qln"] = round(max(q), 1) if q else None
    return m


def api_spectrum():
    out = []
    for sid in sorted(os.listdir(SPEC_DIR), reverse=True) if os.path.isdir(SPEC_DIR) else []:
        mp = os.path.join(SPEC_DIR, sid, "meta.json")
        m = load_json(os.path.join("spectrum", sid, "meta.json"), None)
        if m:
            m["files"] = [f for f in SPEC_FILES if f.endswith(".svg") and os.path.exists(os.path.join(SPEC_DIR, sid, f))]
            if m.get("ok") and "metrics" not in m:
                try:
                    m["metrics"] = spectrum_metrics(sid, m.get("summary", ""))
                    with open(mp, "w") as f:
                        json.dump({k: v for k, v in m.items() if k != "files"}, f)
                except Exception as e:
                    log("spectrum metrics", sid, e)
            out.append(m)
    t0 = min((m["time"] for m in out), default=time.time() * 1000) / 1000
    drops = [d[0] * 1000 for d in drops_with_outage(LOGS.rows("events")) if d[0] >= t0]
    return {"snapshots": out, "running": SPEC_LOCK.locked(), "enabled": yes("spectrum", "enabled"),
            "times": cfg["spectrum"]["times"], "every": cfg["spectrum"]["every_minutes"],
            "offset": cfg["spectrum"]["offset_minutes"], "after_drop": yes("spectrum", "after_drop"),
            "min_gap": cfg["spectrum"]["min_gap_minutes"], "band": cfg["spectrum"]["watch_band_mhz"], "drops": drops}


# ----------------------------------------------------------------- speed tests
SPEED_LOCK = threading.Lock()
SPEED_HDR = ["time", "trigger", "download_mbit", "upload_mbit", "ping_ms", "server", "sync_kbit", "error"]


def current_sync():
    ls = LOGS.rows("linestats")
    return ls[-1][2] if ls and ls[-1][2] else None


def run_speedtest(trigger):
    if not SPEED_LOCK.acquire(blocking=False):
        return "A speed test is already running."
    try:
        t = datetime.now().strftime("%F %T")
        sync = current_sync()
        try:
            p = subprocess.run(cfg["speedtest"]["command"], shell=True, capture_output=True, text=True,
                               timeout=int(cfg["speedtest"]["timeout"]))
            j = json.loads(p.stdout)
            if isinstance(j.get("download"), dict):          # Ookla CLI: bytes per second
                dn, up = j["download"]["bandwidth"] * 8 / 1e6, j["upload"]["bandwidth"] * 8 / 1e6
                ping = j.get("ping", {}).get("latency")
                srv = j.get("server", {}).get("name", "")
            else:                                             # speedtest-cli: bits per second
                dn, up, ping = j["download"] / 1e6, j["upload"] / 1e6, j.get("ping")
                srv = (j.get("server") or {}).get("sponsor", "")
            append_csv("speedtests.csv", SPEED_HDR, [t, trigger, f"{dn:.2f}", f"{up:.2f}", f"{ping or 0:.1f}", srv,
                                                     f"{sync:.0f}" if sync else "", ""])
            pct = float(cfg["speedtest"]["alert_below_pct"])
            if sync and pct and dn * 1000 < sync * pct / 100:
                ALERT.send("Slow speed test", f"{t[11:16]}: {dn:.1f} Mbit/s down, {up:.1f} up, against a sync of "
                                              f"{sync / 1000:.1f} Mbit/s (under {pct:.0f}%).", "default", "turtle")
            return f"Done: {dn:.1f} Mbit/s down, {up:.1f} Mbit/s up."
        except Exception as e:
            msg = str(e) if not isinstance(e, subprocess.TimeoutExpired) else "timed out"
            if "p" in locals() and p.stderr:
                msg += " " + p.stderr.strip()[-200:]
            append_csv("speedtests.csv", SPEED_HDR, [t, trigger, "", "", "", "", f"{sync:.0f}" if sync else "", msg[:250]])
            return "Failed: " + msg[:250]
    finally:
        SPEED_LOCK.release()


# ----------------------------------------------------------------- devices
DEV_LOCK = threading.Lock()


def scan_devices(first=False):
    hosts = fritz_hosts()
    now = time.time()
    with DEV_LOCK:
        db = load_json("devices.json", {})
        baseline = not db
        for h in hosts:
            d = db.get(h["mac"])
            if d is None:
                d = db[h["mac"]] = {"first_seen": now, "label": "", "known": baseline, "watch": False,
                                    "alerted_offline": False}
                if not baseline and yes("devices", "new_device_alerts"):
                    ALERT.send("New device on the network",
                               f"{h['name'] or 'unnamed'}  {h['ip'] or ''}  {h['mac']}  ({h['iface'] or 'unknown link'})",
                               "high", "new")
            d.update({"ip": h["ip"] or d.get("ip", ""), "name": h["name"] or d.get("name", ""),
                      "iface": h["iface"], "speed": h["speed"], "active": h["active"], "seen_by_router": now})
            if h["active"]:
                d["last_seen"] = now
        offline_s = int(cfg["devices"]["offline_alert_minutes"]) * 60
        for mac, d in db.items():
            if mac not in {h["mac"] for h in hosts}:
                d["active"] = False
            if d.get("watch"):
                gone = now - d.get("last_seen", now)
                nm = d.get("label") or d.get("name") or mac
                if not d["active"] and gone >= offline_s and not d.get("alerted_offline"):
                    d["alerted_offline"] = True
                    ALERT.send("Device offline", f"{nm} has been offline since {fmt_t(d.get('last_seen', now), '%H:%M')}.",
                               "default", "electric_plug")
                elif d["active"] and d.get("alerted_offline"):
                    d["alerted_offline"] = False
                    ALERT.send("Device back online", f"{nm} is back online.", "low", "white_check_mark")
        save_json("devices.json", db)
        st = load_json("device_scan.json", {})
        st.update({"last_scan": now, "error": "", "count": len(hosts)})
        save_json("device_scan.json", st)
    return len(hosts)


def device_loop():
    while True:
        try:
            scan_devices()
        except Exception as e:
            log("device scan:", e)
            st = load_json("device_scan.json", {})
            st.update({"last_try": time.time(), "error": str(e)[:200]})
            save_json("device_scan.json", st)
        time.sleep(max(60, int(cfg["devices"]["scan_minutes"]) * 60))


# ----------------------------------------------------------------- dashboard data
def api_status():
    now = time.time()
    evs = LOGS.rows("events")
    ls = LOGS.rows("linestats")
    er = LOGS.rows("dslerrors")
    drops = drops_with_outage(evs)
    last = ls[-1] if ls else None
    st = {"now": now * 1000, "monitor_ok": bool(last and now - last[0] < 300),
          "last_reading": last[0] * 1000 if last else None}
    if last:
        st.update({"link": last[1], "down_kbit": last[2], "up_kbit": last[3], "margin_down": last[4], "margin_up": last[5],
                   "atten_down": last[6], "atten_up": last[7], "data_path": last[8]})
    st["live"] = live_dsl()
    last_drop = drops[-1] if drops else None
    st["last_drop"] = last_drop[0] * 1000 if last_drop else None
    st["hours_since_drop"] = (now - last_drop[0]) / 3600 if last_drop else None
    st["drops_24h"] = sum(1 for d in drops if d[0] >= now - 86400)
    st["drops_7d"] = sum(1 for d in drops if d[0] >= now - 7 * 86400)
    midnight = datetime.combine(datetime.now().date(), datetime.min.time()).timestamp()
    st["drops_today"] = sum(1 for d in drops if d[0] >= midnight)
    h = [r for r in er if r[0] >= now - 3600]
    st["errors_1h"] = {"crc": sum(r[1] for r in h), "es": sum(r[5] for r in h), "ses": sum(r[6] for r in h)}
    sp = [r for r in read_csv("speedtests.csv") if r.get("download_mbit")]
    st["last_speedtest"] = sp[-1] if sp else None
    db = load_json("devices.json", {})
    st["devices"] = {"total": len(db), "online": sum(1 for d in db.values() if d.get("active")),
                     "unknown": sum(1 for d in db.values() if not d.get("known"))}
    st["alert_channels"] = ALERT.channels()
    return st


def api_line(days):
    now = time.time()
    evs = LOGS.rows("events")
    t0 = now - days * 86400 if days else (evs[0][0] if evs else now - 86400)
    ls = [r for r in LOGS.rows("linestats") if r[0] >= t0]
    er = [r for r in LOGS.rows("dslerrors") if r[0] >= t0]
    drops = [d for d in drops_with_outage(evs) if d[0] >= t0]
    # line stats, thinned to about 900 points: highest sync, lowest margin in each bucket
    step = max(60, (now - t0) / 900)
    series, cur, bkey = [], None, None
    for r in ls:
        k = int(r[0] // step)
        if k != bkey:
            if cur:
                series.append(cur)
            bkey, cur = k, [r[0] * 1000, r[2], r[4], r[5], r[6], r[3]]
        else:
            if r[2] is not None and (cur[1] is None or r[2] > cur[1]):
                cur[1] = r[2]
            for i, j in ((2, 4), (3, 5)):
                if r[j] is not None and (cur[i] is None or r[j] < cur[i]):
                    cur[i] = r[j]
    if cur:
        series.append(cur)
    # errors per hour (or per day for long ranges)
    bucket = 3600 if (now - t0) <= 31 * 86400 else 86400
    eb = {}
    for r in er:
        if bucket == 3600:
            k = r[0] - r[0] % 3600
        else:
            k = datetime.combine(datetime.fromtimestamp(r[0]).date(), datetime.min.time()).timestamp()
        e = eb.setdefault(k, [0, 0, 0, 0])
        e[0] += r[1]; e[1] += r[5]; e[2] += r[6]; e[3] += 1
    errors = [[k * 1000, v[0], v[1], v[2], v[3]] for k, v in sorted(eb.items())]
    # drops per day by window, per hour of day
    per_day = {}
    d0 = datetime.fromtimestamp(t0).date()
    d = d0
    while d <= datetime.now().date():
        per_day[d.isoformat()] = {"night": 0, "day": 0, "evening": 0}
        d += timedelta(days=1)
    by_hour = [0] * 24
    for t, dur, kb in drops:
        dt = datetime.fromtimestamp(t)
        per_day.setdefault(dt.date().isoformat(), {"night": 0, "day": 0, "evening": 0})[window_of(dt.hour)] += 1
        by_hour[dt.hour] += 1
    outs = [d[1] for d in drops if d[1] is not None]
    reconnects = [[t * 1000, kb] for t, dur, kb in drops if kb]
    return {"from": t0 * 1000, "to": now * 1000, "series": series, "errors": errors, "error_bucket": bucket,
            "per_day": per_day, "by_hour": by_hour, "reconnects": reconnects,
            "drops": [[t * 1000, dur] for t, dur, kb in drops],
            "summary": {"drops": len(drops), "days": (now - t0) / 86400,
                        "avg_outage": sum(outs) / len(outs) if outs else None, "max_outage": max(outs) if outs else None,
                        "crc": sum(r[1] for r in er), "es": sum(r[5] for r in er), "ses": sum(r[6] for r in er),
                        "avg_reconnect": sum(r[1] for r in reconnects) / len(reconnects) if reconnects else None}}


def api_events(days):
    now = time.time()
    t0 = now - days * 86400 if days else 0
    out = []
    for ev in LOGS.rows("events"):
        if ev[0] < t0:
            continue
        k, note = classify(ev)
        out.append({"t": ev[0] * 1000, "type": ev[1], "kind": k, "note": note, "detail": ev[2],
                    "down": ev[3], "up": ev[4], "margin": ev[5], "atten": ev[7]})
    return out[::-1]


def api_devices():
    with DEV_LOCK:
        db = load_json("devices.json", {})
    st = load_json("device_scan.json", {})
    devs = [dict(mac=m, **{k: v for k, v in d.items()}) for m, d in db.items()]
    for d in devs:
        for k in ("first_seen", "last_seen", "seen_by_router"):
            if d.get(k):
                d[k] *= 1000
    devs.sort(key=lambda d: (not d.get("active"), (d.get("label") or d.get("name") or "").lower()))
    return {"devices": devs, "scan": st}


def api_settings():
    a = cfg["alerts"]
    return {"ntfy_url": a["ntfy_url"], "email_to": a["email_to"], "smtp_host": a["smtp_host"],
            "drop_alerts": yes("alerts", "drop_alerts"), "batch_minutes": a["batch_minutes"],
            "daily_summary": a["daily_summary"], "speedtest_times": cfg["speedtest"]["times"],
            "speedtest_enabled": yes("speedtest", "enabled"), "speedtest_command": cfg["speedtest"]["command"],
            "scan_minutes": cfg["devices"]["scan_minutes"], "offline_alert_minutes": cfg["devices"]["offline_alert_minutes"],
            "fritz_host": cfg["fritzbox"]["host"], "fritz_user": cfg["fritzbox"]["user"],
            "data_dir": DATA_DIR, "config": os.path.abspath(CFG_PATH),
            "exclude": [[a_ * 1000, b * 1000, lab] for a_, b, lab in EXCLUDE]}


# ----------------------------------------------------------------- web server
class Handler(BaseHTTPRequestHandler):
    server_version = "netmon/1.0"

    def log_message(self, *a):
        pass

    def _auth(self):
        pw = G.get("password", "").strip()
        if not pw:
            return True
        h = self.headers.get("Authorization", "")
        if h.startswith("Basic "):
            try:
                if base64.b64decode(h[6:]).decode().split(":", 1)[1] == pw:
                    return True
            except Exception:
                pass
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="netmon"')
        self.end_headers()
        return False

    def _send(self, code, body, ctype="application/json"):
        if not isinstance(body, bytes):
            body = json.dumps(body, default=str).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if not self._auth():
            return
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        days = float(q.get("days", 7) or 0)
        try:
            if u.path == "/api/status":
                return self._send(200, api_status())
            if u.path == "/api/line":
                return self._send(200, api_line(days))
            if u.path == "/api/events":
                return self._send(200, api_events(days))
            if u.path == "/api/devices":
                return self._send(200, api_devices())
            if u.path == "/api/speedtests":
                return self._send(200, {"tests": read_csv("speedtests.csv")[::-1], "running": SPEED_LOCK.locked()})
            if u.path == "/api/alerts":
                return self._send(200, {"log": read_csv("alerts.csv")[::-1][:200], "channels": ALERT.channels(),
                                        "queued": len(ALERT.q), "settings": api_settings()})
            if u.path == "/api/summary":
                d = datetime.strptime(q.get("day"), "%Y-%m-%d").date() if q.get("day") else (datetime.now() - timedelta(days=1)).date()
                return self._send(200, {"text": daily_summary_text(d)})
        except Exception as e:
            log("api error", u.path, e)
            return self._send(500, {"error": str(e)})
        m = re.match(r"^/spectrum/(\d{8}_\d{6})/([a-z_]+\.svg)$", u.path)
        if m and m.group(2) in SPEC_FILES:
            p = os.path.join(SPEC_DIR, m.group(1), m.group(2))
            if os.path.isfile(p):
                with open(p, "rb") as f:
                    return self._send(200, f.read(), "image/svg+xml")
            return self._send(404, b"not found", "text/plain")
        if u.path == "/api/spectrum":
            return self._send(200, api_spectrum())
        if u.path == "/api/spectrum/series":
            sid = parse_qs(u.query).get("id", [""])[0]
            if not re.match(r"^\d{8}_\d{6}$", sid) or not os.path.isdir(os.path.join(SPEC_DIR, sid)):
                return self._send(404, {"error": "unknown snapshot"})
            return self._send(200, spectrum_series(sid))
        if u.path == "/spectrum/download":
            import zipfile
            ids = [i for i in parse_qs(u.query).get("id", []) if re.match(r"^\d{8}_\d{6}$", i)][:10]
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
                for i in ids:
                    for fn in SPEC_FILES:
                        fp = os.path.join(SPEC_DIR, i, fn)
                        if os.path.isfile(fp):
                            z.write(fp, f"{i}/{fn}")
            body = buf.getvalue()
            self.send_response(200)
            self.send_header("Content-Type", "application/zip")
            self.send_header("Content-Disposition", f'attachment; filename="spectrum_{"_vs_".join(ids) or "none"}.zip"')
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        name = "index.html" if u.path in ("/", "") else u.path.lstrip("/")
        p = os.path.realpath(os.path.join(HERE, "static", name))
        if not p.startswith(os.path.realpath(os.path.join(HERE, "static")) + os.sep) or not os.path.isfile(p):
            return self._send(404, b"not found", "text/plain")
        ctype = {".html": "text/html; charset=utf-8", ".js": "application/javascript", ".css": "text/css",
                 ".svg": "image/svg+xml", ".md": "text/plain; charset=utf-8"}.get(os.path.splitext(p)[1], "application/octet-stream")
        with open(p, "rb") as f:
            self._send(200, f.read(), ctype)

    def do_POST(self):
        if not self._auth():
            return
        u = urlparse(self.path)
        try:
            n = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(n) or b"{}") if n else {}
        except ValueError:
            body = {}
        try:
            if u.path == "/api/speedtest/run":
                if SPEED_LOCK.locked():
                    return self._send(200, {"message": "A speed test is already running."})
                threading.Thread(target=run_speedtest, args=("manual",), daemon=True).start()
                return self._send(200, {"message": "Speed test started; it takes about a minute."})
            if u.path == "/api/devices/scan":
                return self._send(200, {"message": f"Found {scan_devices()} devices."})
            if u.path == "/api/devices/update":
                with DEV_LOCK:
                    db = load_json("devices.json", {})
                    d = db.get(str(body.get("mac", "")).upper())
                    if not d:
                        return self._send(404, {"error": "unknown device"})
                    for k in ("label", "known", "watch"):
                        if k in body:
                            d[k] = str(body[k])[:60] if k == "label" else bool(body[k])
                    if body.get("forget"):
                        db.pop(str(body["mac"]).upper(), None)
                    save_json("devices.json", db)
                return self._send(200, {"ok": True})
            if u.path == "/api/alerts/test":
                if not ALERT.channels():
                    return self._send(200, {"message": "No alert channel is set up yet: add ntfy_url (or e-mail) to config.ini."})
                ALERT.send("Test alert", f"Test from netmon on {os.uname().nodename} at {datetime.now():%H:%M:%S}.", "default", "bell")
                return self._send(200, {"message": "Test alert sent; check your phone or inbox."})
            if u.path == "/api/spectrum/run":
                return self._send(200, {"message": spectrum_start("manual")})
            if u.path == "/api/alerts/summary":
                ALERT.send("Daily line summary", daily_summary_text((datetime.now() - timedelta(days=1)).date()), "low", "bar_chart")
                return self._send(200, {"message": "Yesterday's summary sent."})
        except Exception as e:
            log("post error", u.path, e)
            return self._send(500, {"error": str(e)})
        self._send(404, {"error": "not found"})


def main():
    log(f"netmon starting: data {DATA_DIR}, state {STATE_DIR}, port {G['port']}")
    threading.Thread(target=line_watcher, daemon=True).start()
    threading.Thread(target=scheduler, daemon=True).start()
    if yes("devices", "enabled"):
        threading.Thread(target=device_loop, daemon=True).start()
    srv = ThreadingHTTPServer(("0.0.0.0", int(G["port"])), Handler)
    srv.daemon_threads = True
    srv.serve_forever()


if __name__ == "__main__":
    main()
