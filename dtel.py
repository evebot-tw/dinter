#!/usr/bin/env python3
"""dinter -> Command Ring status reporter. Outbound only, hardware stats only.
Signs each report with /var/lib/dtel/key.pem (ECDSA P-256, IEEE P1363 r||s)."""
import base64, datetime, glob, json, os, subprocess, time, urllib.request, urllib.error

KEY = "/var/lib/dtel/key.pem"
URL = "https://command-ring.apps.grok.bot/api/ingest"

def rd(p, default=None):
    try:
        with open(p) as f: return f.read().strip()
    except Exception: return default

def num(p, scale=1.0):
    v = rd(p)
    try: return round(float(v) / scale, 1)
    except Exception: return None

def hwmon(name):
    for d in glob.glob("/sys/class/hwmon/hwmon*"):
        if rd(d + "/name") == name: return d
    return None

def cpu_energy_sources():
    for h in sorted(glob.glob("/sys/class/hwmon/hwmon*")):
        if rd(h + "/name") == "amd_energy":
            sockets = [p for p in sorted(glob.glob(h + "/energy*_input")) if rd(p.replace("_input", "_label"), "").startswith("Esocket")]
            if sockets and all(rd(p) is not None for p in sockets):
                return [(p, None) for p in sockets]
    sources = []
    for p in sorted(glob.glob("/sys/class/powercap/intel-rapl:*")):
        if rd(p + "/name", "").startswith("package-"):
            sources.append((p + "/energy_uj", p + "/max_energy_range_uj"))
    return sources

def cpu_usage_and_power():
    sources = cpu_energy_sources()
    def snap():
        v = list(map(int, rd("/proc/stat").splitlines()[0].split()[1:]))
        energy = [rd(p) for p, _ in sources]
        return sum(v), v[3] + v[4], energy, time.monotonic()
    t1, i1, e1, s1 = snap(); time.sleep(1); t2, i2, e2, s2 = snap()
    usage = round(100.0 * (1 - (i2 - i1) / max(t2 - t1, 1)), 1)
    power = None
    try:
        if sources and s2 > s1:
            total = 0
            for (_, maximum), a, b in zip(sources, e1, e2):
                delta = int(b) - int(a)
                if delta < 0:
                    limit = int(rd(maximum))
                    if limit <= 0: raise ValueError("invalid energy range")
                    delta += limit
                total += delta
            power = round(total / 1e6 / (s2 - s1), 1)
            if power < 0: power = None
    except (TypeError, ValueError):
        power = None
    if power is None:
        for name in ("zenpower", "k10temp"):
            h = hwmon(name)
            if h:
                for p in sorted(glob.glob(h + "/power*_input")):
                    label = rd(p.replace("_input", "_label"), "")
                    if label in ("SVI2_P_Core", "SVI3_P_Core", "package", "Package"):
                        v = num(p, 1e6)
                        if v is not None and v > 0:
                            power = (power or 0) + v
                if power is not None:
                    power = round(power, 1)
                    break
    return usage, power

def collect():
    unavailable = []
    model = next((l.split(":", 1)[1].strip() for l in rd("/proc/cpuinfo", "").splitlines() if l.startswith("model name")), None)
    k10 = hwmon("k10temp") or hwmon("zenpower")
    usage, power = cpu_usage_and_power()
    cpu = {"model": model, "usagePct": usage, "tempC": num(k10 + "/temp1_input", 1000) if k10 else None, "powerW": power}
    amd = hwmon("amdgpu")
    dev = next((d for d in glob.glob("/sys/class/drm/card*/device") if os.path.exists(d + "/gpu_busy_percent")), None)
    gpu = {"model": "AMD Radeon(TM) Graphics",
           "usagePct": num(dev + "/gpu_busy_percent") if dev else None,
           "vramUsedMiB": round(num(dev + "/mem_info_vram_used", 1048576)) if dev and num(dev + "/mem_info_vram_used") is not None else None,
           "vramTotalMiB": round(num(dev + "/mem_info_vram_total", 1048576)) if dev and num(dev + "/mem_info_vram_total") is not None else None,
           "powerW": num(amd + "/power1_average", 1e6) if amd else None,
           "tempC": num(amd + "/temp1_input", 1000) if amd else None,
           "hotspotC": None, "memTempC": None}
    mi = {l.split(":")[0]: int(l.split()[1]) for l in rd("/proc/meminfo").splitlines()}
    tot, avail = mi["MemTotal"] / 1048576, mi["MemAvailable"] / 1048576
    ram = {"usedGiB": round(tot - avail, 1), "totalGiB": round(tot, 1), "usagePct": round(100 * (tot - avail) / tot, 1)}
    st = os.statvfs("/")
    disk = {"drive": "/", "freeGiB": round(st.f_bavail * st.f_frsize / 1073741824, 1), "totalGiB": round(st.f_blocks * st.f_frsize / 1073741824, 1)}
    for sect, d in (("cpu", cpu), ("gpu", gpu)):
        unavailable += [f"{sect}.{k}" for k, v in d.items() if v is None and k != "model"]
    now = datetime.datetime.now().astimezone()
    return {"id": "eve-laptop", "name": "dinter", "online": True,
            "updatedAt": now.isoformat(timespec="seconds"), "updatedAtMs": int(now.timestamp() * 1000),
            "cpu": cpu, "gpu": gpu, "ram": ram, "disk": disk,
            "uptimeSec": int(float(rd("/proc/uptime").split()[0])), "unavailable": unavailable}

def der_to_p1363(der):
    def read_int(b, i):
        assert b[i] == 0x02; n = b[i + 1]; return int.from_bytes(b[i + 2:i + 2 + n], "big"), i + 2 + n
    assert der[0] == 0x30
    i = 3 if der[1] & 0x80 else 2
    r, i = read_int(der, i); s, _ = read_int(der, i)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")

def push():
    body = json.dumps({"slot": "rigs", "ts": time.time_ns() // 1_000_000,
                       "value": {"schemaVersion": 1, "rig": collect()}}, separators=(",", ":")).encode()
    der = subprocess.run(["openssl", "dgst", "-sha256", "-sign", KEY], input=body, capture_output=True, check=True).stdout
    sig = base64.b64encode(der_to_p1363(der)).decode()
    req = urllib.request.Request(URL, data=body, method="POST", headers={
        "Content-Type": "application/json", "X-Signature": sig, "User-Agent": "dinter-dtel/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r: print("ok", r.status)
    except urllib.error.HTTPError as e: print("refused", e.code, e.read(200).decode(errors="replace"))

if __name__ == "__main__":
    push()
