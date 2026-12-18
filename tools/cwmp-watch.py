#!/usr/bin/env python3
"""Watch the TR-069 (CWMP) sessions between the FRITZ!Box and the provider's
management server, and log what the server asks the router to do.

Uses the FRITZ!Box packet-capture page on the internet interface, keeps only
packets to or from the CWMP port, and decodes the SOAP messages. Only works
while the provider's server URL is plain http (check with --info).

Values of parameters whose names look secret (password, key, secret, PIN,
username) are masked. A filtered pcap of the CWMP packets is also kept; it
can contain credentials, so don't share it.

Usage (run on the Pi):
  python3 cwmp-watch.py --info            show the management-server settings
  python3 cwmp-watch.py [--hours 24]      watch and log (Ctrl+C to stop)
Output: ~/cwmp/cwmp-log.txt (readable log) and ~/cwmp/cwmp-YYYYmmdd-HHMM.pcap
"""
import argparse, hashlib, html, os, re, struct, sys, time, urllib.parse, urllib.request

sys.path.insert(0, os.path.expanduser("~/netmon"))
_argv, sys.argv = sys.argv, sys.argv[:1]  # netmon treats argv[1] as a config path
import netmon  # noqa: E402  (reads ~/netmon/config.ini and the stored password)
sys.argv = _argv

OUT = os.path.expanduser("~/cwmp")
SECRET = re.compile(r"pass|secret|key|pin\b|psk|username|user\b|\bauth", re.I)


def log(msg):
    line = time.strftime("%Y-%m-%d %H:%M:%S ") + msg
    print(line, flush=True)
    with open(os.path.join(OUT, "cwmp-log.txt"), "a") as f:
        f.write(line + "\n")


def mgmt_info():
    return netmon.tr064("mgmsrv", "ManagementServer:1", "GetInfo")


def login():
    host = netmon.cfg["fritzbox"]["host"]
    base = f"http://{host}/login_sid.lua?version=2"
    x = urllib.request.urlopen(base, timeout=15).read().decode()
    ch = re.search(r"<Challenge>(.*?)</Challenge>", x).group(1)
    pw = netmon.fritz_password()
    if ch.startswith("2$"):
        _, i1, s1, i2, s2 = ch.split("$")
        h1 = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(s1), int(i1))
        h2 = hashlib.pbkdf2_hmac("sha256", h1, bytes.fromhex(s2), int(i2))
        resp = f"{s2}${h2.hex()}"
    else:
        resp = ch + "-" + hashlib.md5(f"{ch}-{pw}".encode("utf-16-le")).hexdigest()
    data = urllib.parse.urlencode({"username": netmon.cfg["fritzbox"]["user"], "response": resp}).encode()
    x = urllib.request.urlopen(base, data=data, timeout=15).read().decode()
    sid = re.search(r"<SID>(.*?)</SID>", x).group(1)
    if set(sid) == {"0"}:
        sys.exit("FRITZ!Box login failed (check the user has the 'FRITZ!Box settings' right)")
    return host, sid


def find_tcp(pkt, port):
    """Return (src, dst, sport, dport, seq, flags, payload) if pkt carries TCP (IPv4 or IPv6) to/from port."""
    for off in (0, 2, 4, 14, 18, 22, 26, 30):
        if len(pkt) < off + 40:
            continue
        v = pkt[off] >> 4
        if v == 4:
            ihl = (pkt[off] & 15) * 4
            if ihl < 20 or pkt[off + 9] != 6:
                continue
            tot = struct.unpack("!H", pkt[off + 2:off + 4])[0]
            t, end = off + ihl, (off + tot if tot else len(pkt))
            src = ".".join(map(str, pkt[off + 12:off + 16])); dst = ".".join(map(str, pkt[off + 16:off + 20]))
        elif v == 6:
            if pkt[off + 6] != 6:
                continue
            plen = struct.unpack("!H", pkt[off + 4:off + 6])[0]
            t, end = off + 40, off + 40 + plen
            src = pkt[off + 8:off + 24].hex(); dst = pkt[off + 24:off + 40].hex()
        else:
            continue
        if len(pkt) < t + 20:
            continue
        sp, dp, seq = struct.unpack("!HHI", pkt[t:t + 8])
        if port not in (sp, dp):
            continue
        doff = (pkt[t + 12] >> 4) * 4
        return src, dst, sp, dp, seq, pkt[t + 13], pkt[t + doff:min(len(pkt), end)]
    return None


def tag(x, name):
    return [html.unescape(m) for m in re.findall(rf"<(?:\w+:)?{name}[^>]*>(.*?)</(?:\w+:)?{name}>", x, re.S)]


def decode(direction, body):
    """Summarise one HTTP body (SOAP envelope)."""
    out = []
    m = re.search(r"<(?:\w+:)?Body[^>]*>\s*<(?:\w+:)?(\w+)", body)
    if not m:
        return out
    method = m.group(1)
    if method == "Inform":
        ev = ", ".join(tag(body, "EventCode")) or "?"
        out.append(f"{direction} Inform (router checking in), events: {ev}")
    elif method in ("SetParameterValues",):
        out.append(f"{direction} SetParameterValues: the server CHANGES these settings")
        for blk in re.findall(r"<(?:\w+:)?ParameterValueStruct>(.*?)</(?:\w+:)?ParameterValueStruct>", body, re.S):
            n = (tag(blk, "Name") or ["?"])[0].strip(); v = (tag(blk, "Value") or [""])[0].strip()
            out.append(f"      {n} = {'(hidden)' if SECRET.search(n) else v}")
    elif method in ("GetParameterValues", "GetParameterNames", "GetParameterAttributes", "SetParameterAttributes"):
        names = [n.strip() for n in tag(body, "string")] or [n.strip() for n in tag(body, "ParameterPath")]
        out.append(f"{direction} {method}: " + (", ".join(names[:40]) or "(no names)"))
        if len(names) > 40:
            out.append(f"      ... and {len(names) - 40} more")
    elif method == "GetParameterValuesResponse":
        out.append(f"{direction} GetParameterValuesResponse (router reports values)")
        for blk in re.findall(r"<ParameterValueStruct>(.*?)</ParameterValueStruct>", body, re.S)[:60]:
            n = (tag(blk, "Name") or ["?"])[0].strip(); v = (tag(blk, "Value") or [""])[0].strip()
            out.append(f"      {n} = {'(hidden)' if SECRET.search(n) else v[:80]}")
    elif method in ("Download", "Upload", "Reboot", "FactoryReset", "AddObject", "DeleteObject", "ScheduleInform"):
        url = (tag(body, "URL") or [""])[0]
        ft = (tag(body, "FileType") or [""])[0]
        out.append(f"{direction} {method} {ft} {url}".rstrip())
    else:
        out.append(f"{direction} {method}")
    return out


def flush(key, conn):
    for direction, segs in (("router -> server:", conn["up"]), ("server -> router:", conn["down"])):
        data = b"".join(segs[s] for s in sorted(segs))
        for part in re.split(rb"(?=(?:POST|HTTP/1\.[01]) )", data):
            i = part.find(b"\r\n\r\n")
            body = part[i + 4:] if i >= 0 else b""
            if b"Envelope" in body:
                for line in decode(direction, body.decode("utf-8", "replace")):
                    log(line)
    log("---- end of session %s:%s ----" % key[:2])


def watch(hours, iface, port):
    host, sid = login()
    url = f"http://{host}/cgi-bin/capture_notimeout?ifaceorminor={iface}&snaplen=1600&capture=Start&sid={sid}"
    pcap_path = os.path.join(OUT, time.strftime("cwmp-%Y%m%d-%H%M.pcap"))
    log(f"Watching CWMP traffic on port {port} via capture interface {iface} for {hours} h. Ctrl+C to stop.")
    r = urllib.request.urlopen(url, timeout=600)

    def readn(n):
        buf = b""
        while len(buf) < n:
            chunk = r.read(n - len(buf))
            if not chunk:
                return None
            buf += chunk
        return buf

    first = readn(4)
    if first is None:
        log("capture stream returned nothing"); return
    pcapng = first == b"\x0a\x0d\x0d\x0a"
    conns, end, seen, total, beat = {}, time.time() + hours * 3600, 0, 0, time.time()
    pf = open(pcap_path.replace(".pcap", ".pcapng" if pcapng else ".pcap"), "wb")

    def packets():
        """Yield (raw_block_or_record, packet_bytes) from a pcap or pcapng stream."""
        if not pcapng:
            gh = first + readn(20)
            endian = "<" if first[0] in (0xd4, 0x4d, 0x34) else ">"
            hlen = 24 if first in (b"\x34\xcd\xb2\xa1", b"\xa1\xb2\xcd\x34") else 16  # "modified" pcap
            log(f"pcap magic {first.hex()}, {'little' if endian == '<' else 'big'}-endian, {hlen}-byte record headers")
            pf.write(gh)
            while True:
                h = readn(hlen)
                if h is None: return
                incl = struct.unpack(endian + "IIII", h[:16])[2]
                if incl > 262144: raise ValueError(f"bad pcap record length {incl}")
                pkt = readn(incl)
                if pkt is None: return
                yield h + pkt, pkt
        else:
            btype = first
            while True:
                hdr = readn(4)  # block total length (byte order from section header)
                if hdr is None: return
                if btype == b"\x0a\x0d\x0d\x0a":
                    bom = readn(4); endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
                    blen = struct.unpack(endian + "I", hdr)[0]
                    rest = readn(blen - 12)
                    blk = btype + hdr + bom + rest
                    pf.write(blk); pf.flush()
                else:
                    blen = struct.unpack(endian + "I", hdr)[0]
                    if blen < 12 or blen > 300000: raise ValueError(f"bad pcapng block length {blen}")
                    rest = readn(blen - 8)
                    if rest is None: return
                    blk = btype + hdr + rest
                    t = struct.unpack(endian + "I", btype)[0]
                    if t == 1:  # interface description
                        pf.write(blk); pf.flush()
                    elif t == 6:  # enhanced packet
                        cap = struct.unpack(endian + "I", rest[12:16])[0]
                        yield blk, rest[20:20 + cap]
                    elif t == 3:  # simple packet
                        yield blk, rest[4:-4]
                btype = readn(4)
                if btype is None: return

    log(f"capture format: {'pcapng' if pcapng else 'pcap'}")
    for raw, pkt in packets():
        if time.time() > end:
            break
        total += 1
        if time.time() - beat > 3600:
            log(f"still watching: {total} packets seen on the internet interface, {seen} of them CWMP")
            beat = time.time()
        t = find_tcp(pkt, port)
        if not t:
            continue
        src, dst, sp, dp, seq, flags, pl = t
        pf.write(raw); pf.flush()
        seen += 1
        key = (src, sp, dst, dp) if dp == port else (dst, dp, src, sp)
        c = conns.setdefault(key, {"up": {}, "down": {}, "t": time.time(), "fin": 0})
        if pl:
            c["up" if dp == port else "down"][seq] = pl
        c["t"] = time.time()
        if flags & 0x05:
            c["fin"] += 1
        for k in [k for k, v in conns.items() if v["fin"] >= 2 or time.time() - v["t"] > 120]:
            flush(k, conns.pop(k))
    else:
        log("capture stream ended")
    for k, v in conns.items():
        flush(k, v)
    pf.close()
    log(f"Stopped. {seen} CWMP packets kept in {OUT}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--info", action="store_true")
    ap.add_argument("--hours", type=float, default=24)
    ap.add_argument("--iface", default="2-1", help="FRITZ!Box capture interface (2-1 = internet connection)")
    ap.add_argument("--port", type=int, default=0, help="CWMP port (default: from the management-server URL)")
    a = ap.parse_args()
    os.makedirs(OUT, exist_ok=True)
    info = mgmt_info()
    if a.info:
        for k in ("NewURL", "NewPeriodicInformEnable", "NewPeriodicInformInterval", "NewParameterKey", "NewUpgradesManaged"):
            print(k, "=", info.get(k))
        return
    u = urllib.parse.urlparse(info.get("NewURL", ""))
    if u.scheme == "https":
        sys.exit("The management server uses https, so its messages can't be read from a capture.")
    port = a.port or u.port or 80
    import signal
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    try:
        watch(a.hours, a.iface, port)
    except KeyboardInterrupt:
        log("Stopped")
    except Exception as e:
        log(f"Stopped by error: {e!r}")
        raise


if __name__ == "__main__":
    main()
