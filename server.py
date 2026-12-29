import hashlib
import hmac
import http.server
import json
import multiprocessing
import os
import platform
import secrets
import shutil
import socket
import socketserver
import subprocess
import sys
import threading
import time
from urllib.parse import parse_qs, urlparse

PORT = int(os.environ.get("PORT", "5001"))
SCRIPT_PATH = os.path.abspath(__file__)
SECTOR_BYTES = 512

ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
ADMIN_PASSWORD_HASH = os.environ.get("ADMIN_PASSWORD_HASH", "")
API_KEY = os.environ.get("API_KEY", "")
SESSION_SECRET = os.environ.get("SESSION_SECRET") or secrets.token_hex(32)
SESSION_TTL_SEC = int(os.environ.get("SESSION_TTL_SEC", "28800"))  # 8 hours
MAX_LOGIN_ATTEMPTS = int(os.environ.get("MAX_LOGIN_ATTEMPTS", "5"))
LOCKOUT_SEC = int(os.environ.get("LOCKOUT_SEC", "300"))

try:
    PAGE_SIZE = os.sysconf("SC_PAGE_SIZE")
except (ValueError, AttributeError, OSError):
    PAGE_SIZE = 4096

state_lock = threading.Lock()
last_cpu_times = {}
last_net_stats = {"rx": 0, "tx": 0, "time": 0.0}
last_net_ifaces = {}
last_disk_io = {"read_sectors": 0, "write_sectors": 0, "time": 0.0}

auth_lock = threading.Lock()
active_sessions = {}  # token -> {"user": str, "expires": float}
login_failures = {}  # client_ip -> {"count": int, "locked_until": float}

stress_lock = threading.Lock()
stress_processes = []
stress_end_time = 0.0
SERVER_START_TIME = time.monotonic()


def make_password_hash(password: str, salt: str | None = None) -> str:
    salt_val = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_val.encode("utf-8"), 200_000).hex()
    return f"pbkdf2_sha256${salt_val}${digest}"


def _verify_password(provided_password: str) -> bool:
    if not provided_password:
        return False

    if ADMIN_PASSWORD_HASH:
        parts = ADMIN_PASSWORD_HASH.split("$")
        if len(parts) == 3 and parts[0] == "pbkdf2_sha256":
            _, salt_val, expected_hex = parts
            actual_hex = hashlib.pbkdf2_hmac(
                "sha256",
                provided_password.encode("utf-8"),
                salt_val.encode("utf-8"),
                200_000,
            ).hex()
            return hmac.compare_digest(actual_hex, expected_hex)
        return hmac.compare_digest(provided_password, ADMIN_PASSWORD_HASH)

    if ADMIN_PASSWORD:
        return hmac.compare_digest(provided_password, ADMIN_PASSWORD)

    # Fail closed if no admin password is configured in the environment.
    return False


def _is_auth_configured() -> bool:
    return bool(ADMIN_PASSWORD or ADMIN_PASSWORD_HASH or API_KEY)


def _check_rate_limit(client_ip: str) -> tuple[bool, int]:
    now = time.monotonic()
    with auth_lock:
        rec = login_failures.get(client_ip)
        if not rec:
            return True, 0
        if rec["locked_until"] > now:
            return False, int(rec["locked_until"] - now)
        if rec["locked_until"] > 0 and rec["locked_until"] <= now:
            login_failures.pop(client_ip, None)
        return True, 0


def _record_login_failure(client_ip: str) -> None:
    now = time.monotonic()
    with auth_lock:
        rec = login_failures.get(client_ip, {"count": 0, "locked_until": 0.0})
        rec["count"] += 1
        if rec["count"] >= MAX_LOGIN_ATTEMPTS:
            rec["locked_until"] = now + LOCKOUT_SEC
            rec["count"] = 0
        login_failures[client_ip] = rec


def _clear_login_failures(client_ip: str) -> None:
    with auth_lock:
        login_failures.pop(client_ip, None)


def _create_session(username: str) -> str:
    token = secrets.token_urlsafe(32)
    sig = hmac.new(SESSION_SECRET.encode("utf-8"), token.encode("utf-8"), hashlib.sha256).hexdigest()
    signed_token = f"{token}.{sig}"
    with auth_lock:
        now = time.monotonic()
        expired = [k for k, v in active_sessions.items() if v["expires"] <= now]
        for k in expired:
            active_sessions.pop(k, None)
        active_sessions[signed_token] = {
            "user": username,
            "expires": now + SESSION_TTL_SEC,
        }
    return signed_token


def _validate_session(signed_token: str | None) -> str | None:
    if not signed_token or "." not in signed_token:
        return None
    token, sig = signed_token.rsplit(".", 1)
    expected_sig = hmac.new(SESSION_SECRET.encode("utf-8"), token.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        return None

    now = time.monotonic()
    with auth_lock:
        rec = active_sessions.get(signed_token)
        if not rec:
            return None
        if rec["expires"] <= now:
            active_sessions.pop(signed_token, None)
            return None
        return rec["user"]


def _extract_bearer_or_api_key(headers) -> str:
    auth_header = headers.get("Authorization", "")
    if auth_header.lower().startswith("bearer "):
        return auth_header[7:].strip()
    api_key_header = headers.get("X-API-Key", "")
    if api_key_header:
        return api_key_header.strip()
    return ""


def _parse_cookies(cookie_header: str) -> dict[str, str]:
    cookies = {}
    if not cookie_header:
        return cookies
    for chunk in cookie_header.split(";"):
        if "=" in chunk:
            k, v = chunk.split("=", 1)
            cookies[k.strip()] = v.strip()
    return cookies


def get_ip_address():
    candidates = []
    try:
        hostname = socket.gethostname()
        _, _, ips = socket.gethostbyname_ex(hostname)
        candidates.extend(ips)
    except Exception:
        pass

    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            addr = info[4][0]
            if addr not in candidates:
                candidates.append(addr)
    except Exception:
        pass

    for ip in candidates:
        if ip and not ip.startswith("127."):
            return ip
    return candidates[0] if candidates else "127.0.0.1"


def get_os_distro_info():
    distro = platform.system() or "Linux"
    pretty_name = distro
    version_id = ""
    if os.path.isfile("/etc/os-release"):
        data = {}
        try:
            with open("/etc/os-release", "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if "=" in line and not line.startswith("#"):
                        k, v = line.split("=", 1)
                        data[k.strip()] = v.strip().strip('"').strip("'")
            pretty_name = data.get("PRETTY_NAME") or data.get("NAME") or pretty_name
            version_id = data.get("VERSION_ID", "")
        except Exception:
            pass
    return {"distro": distro, "pretty_name": pretty_name, "version_id": version_id}


def format_speed(bytes_per_sec):
    val = max(0.0, float(bytes_per_sec))
    if val >= 1024 * 1024:
        return f"{round(val / (1024 * 1024), 2)} MB/s"
    return f"{round(val / 1024, 1)} KB/s"


def _is_primary_block_device(dev_name):
    if not dev_name:
        return False
    ignored_prefixes = ("loop", "ram", "sr", "dm-", "fd")
    if dev_name.startswith(ignored_prefixes):
        return False
    if os.path.exists(f"/sys/block/{dev_name}/device"):
        return True
    if dev_name.startswith(("sd", "vd", "nvme", "mmcblk", "xvd")) and "p" not in dev_name[-3:]:
        return True
    return False


def get_disk_io_speed():
    """Calculates disk read/write throughput from /proc/diskstats (Feature 1)."""
    global last_disk_io
    total_read_sectors = 0
    total_write_sectors = 0
    now = time.monotonic()

    try:
        with open("/proc/diskstats", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.split()
                if len(parts) < 14:
                    continue
                dev_name = parts[2]
                if not _is_primary_block_device(dev_name):
                    continue
                read_sectors = int(parts[5])
                write_sectors = int(parts[9])
                total_read_sectors += read_sectors
                total_write_sectors += write_sectors
    except Exception:
        pass

    with state_lock:
        dt = now - last_disk_io["time"] if last_disk_io["time"] > 0 else 0.0
        if dt > 0:
            read_bps = ((total_read_sectors - last_disk_io["read_sectors"]) * SECTOR_BYTES) / dt
            write_bps = ((total_write_sectors - last_disk_io["write_sectors"]) * SECTOR_BYTES) / dt
        else:
            read_bps, write_bps = 0.0, 0.0
        last_disk_io = {
            "read_sectors": total_read_sectors,
            "write_sectors": total_write_sectors,
            "time": now,
        }

    return f"R {format_speed(read_bps)} | W {format_speed(write_bps)}"


def _read_sysfs_text(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read().strip()
    except Exception:
        return ""


def get_thermal_and_power():
    """Reads thermal zones and power supply status from sysfs (Feature 2)."""
    zones = []
    thermal_dir = "/sys/class/thermal"
    if os.path.isdir(thermal_dir):
        try:
            entries = sorted(
                d for d in os.listdir(thermal_dir)
                if d.startswith("thermal_zone")
            )
            for entry in entries:
                zone_path = os.path.join(thermal_dir, entry)
                temp_raw = _read_sysfs_text(os.path.join(zone_path, "temp"))
                if not temp_raw:
                    continue
                try:
                    temp_c = round(float(temp_raw) / 1000.0, 1)
                except ValueError:
                    continue
                ztype = _read_sysfs_text(os.path.join(zone_path, "type")) or entry
                zones.append({
                    "zone": entry,
                    "label": ztype,
                    "temp_c": temp_c,
                })
        except Exception:
            pass

    supplies = []
    power_dir = "/sys/class/power_supply"
    if os.path.isdir(power_dir):
        try:
            entries = sorted(os.listdir(power_dir))
            for entry in entries:
                sp_path = os.path.join(power_dir, entry)
                sp_type = _read_sysfs_text(os.path.join(sp_path, "type")) or "Power"
                status = _read_sysfs_text(os.path.join(sp_path, "status"))
                cap_raw = _read_sysfs_text(os.path.join(sp_path, "capacity"))
                online_raw = _read_sysfs_text(os.path.join(sp_path, "online"))

                capacity_pct = None
                if cap_raw.isdigit():
                    capacity_pct = int(cap_raw)

                online = None
                if online_raw in ("0", "1"):
                    online = online_raw == "1"

                supplies.append({
                    "name": entry,
                    "type": sp_type,
                    "status": status or ("Online" if online else ("Offline" if online is False else "N/A")),
                    "capacity_pct": capacity_pct,
                    "online": online,
                })
        except Exception:
            pass

    max_temp_c = max((z["temp_c"] for z in zones), default=None)
    return {
        "available": bool(zones or supplies),
        "max_temp_c": max_temp_c,
        "thermal_zones": zones[:8],
        "power_supplies": supplies[:6],
    }


def get_network_metrics():
    """Calculates aggregate and per-interface RX/TX speeds plus errors/drops from /proc/net/dev (Feature 3)."""
    global last_net_stats, last_net_ifaces
    total_rx, total_tx = 0, 0
    now = time.monotonic()
    raw_ifaces = {}

    try:
        with open("/proc/net/dev", "r", encoding="utf-8", errors="replace") as f:
            for line in f.readlines()[2:]:
                if ":" not in line:
                    continue
                iface, rest = line.split(":", 1)
                iface = iface.strip()
                if iface == "lo" or iface.startswith("loop"):
                    continue
                parts = rest.split()
                if len(parts) < 12:
                    continue
                rx_bytes = int(parts[0])
                rx_errs = int(parts[2])
                rx_drop = int(parts[3])
                tx_bytes = int(parts[8])
                tx_errs = int(parts[10])
                tx_drop = int(parts[11])

                total_rx += rx_bytes
                total_tx += tx_bytes
                raw_ifaces[iface] = {
                    "rx_bytes": rx_bytes,
                    "tx_bytes": tx_bytes,
                    "rx_errs": rx_errs,
                    "rx_drop": rx_drop,
                    "tx_errs": tx_errs,
                    "tx_drop": tx_drop,
                }
    except Exception:
        pass

    interfaces = []
    with state_lock:
        dt = now - last_net_stats["time"] if last_net_stats["time"] > 0 else 0.0
        if dt > 0:
            agg_rx_bps = (total_rx - last_net_stats["rx"]) / dt
            agg_tx_bps = (total_tx - last_net_stats["tx"]) / dt
        else:
            agg_rx_bps, agg_tx_bps = 0.0, 0.0
        last_net_stats = {"rx": total_rx, "tx": total_tx, "time": now}

        new_last_ifaces = {}
        for iface in sorted(raw_ifaces.keys()):
            cur = raw_ifaces[iface]
            prev = last_net_ifaces.get(iface)
            if prev and (now - prev["time"]) > 0:
                idt = now - prev["time"]
                rx_bps = (cur["rx_bytes"] - prev["rx_bytes"]) / idt
                tx_bps = (cur["tx_bytes"] - prev["tx_bytes"]) / idt
            else:
                rx_bps, tx_bps = 0.0, 0.0

            new_last_ifaces[iface] = {
                "rx_bytes": cur["rx_bytes"],
                "tx_bytes": cur["tx_bytes"],
                "time": now,
            }
            interfaces.append({
                "name": iface,
                "rx_speed": format_speed(rx_bps),
                "tx_speed": format_speed(tx_bps),
                "rx_errs": cur["rx_errs"],
                "rx_drop": cur["rx_drop"],
                "tx_errs": cur["tx_errs"],
                "tx_drop": cur["tx_drop"],
            })
        last_net_ifaces = new_last_ifaces

    return {
        "aggregate": f"↓ {format_speed(agg_rx_bps)} | ↑ {format_speed(agg_tx_bps)}",
        "interfaces": interfaces,
    }


def get_per_core_cpu():
    global last_cpu_times
    cores = {}
    try:
        with open("/proc/stat", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.startswith("cpu") and not line.startswith("cpu "):
                    parts = line.split()
                    core_name = parts[0].upper()
                    vals = [int(x) for x in parts[1:]]
                    if len(vals) < 4:
                        continue
                    idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
                    total = sum(vals)

                    with state_lock:
                        if core_name in last_cpu_times:
                            prev_idle, prev_total = last_cpu_times[core_name]
                            idle_delta = idle - prev_idle
                            total_delta = total - prev_total
                            if total_delta > 0:
                                usage = round(
                                    min(100.0, max(0.0, (1.0 - (idle_delta / total_delta)) * 100.0)),
                                    1,
                                )
                            else:
                                usage = 0.0
                        else:
                            usage = 0.0
                        last_cpu_times[core_name] = (idle, total)

                    cores[core_name] = usage
    except Exception:
        pass

    if not cores:
        count = os.cpu_count() or 1
        for idx in range(count):
            cores[f"CPU{idx}"] = 0.0
    return cores


def get_top_processes(limit=12):
    procs = []
    try:
        for pid in os.listdir("/proc"):
            if not pid.isdigit():
                continue
            try:
                with open(f"/proc/{pid}/comm", "r", encoding="utf-8", errors="replace") as f:
                    comm = f.read().strip()
                with open(f"/proc/{pid}/statm", "r", encoding="utf-8", errors="replace") as f:
                    statm_parts = f.read().split()
                    if len(statm_parts) < 2:
                        continue
                    rss_pages = int(statm_parts[1])
                    mem_mb = round((rss_pages * PAGE_SIZE) / (1024 * 1024), 1)
                procs.append({"pid": int(pid), "name": comm, "mem_mb": mem_mb})
            except (OSError, ValueError, IndexError):
                continue
        procs.sort(key=lambda x: x["mem_mb"], reverse=True)
        return procs[:limit]
    except Exception:
        return []


def get_disk_stats(path):
    try:
        st = os.statvfs(path)
        free_bytes = st.f_bavail * st.f_frsize
        total_bytes = st.f_blocks * st.f_frsize
        used_bytes = max(0, total_bytes - (st.f_bfree * st.f_frsize))
        pct = round((used_bytes / total_bytes) * 100, 1) if total_bytes > 0 else 0.0
        return {
            "free_gb": round(free_bytes / (1024 ** 3), 2),
            "total_gb": round(total_bytes / (1024 ** 3), 2),
            "free_mb": round(free_bytes / (1024 ** 2), 1),
            "used_pct": pct,
        }
    except Exception:
        return {"free_gb": 0.0, "total_gb": 0.0, "free_mb": 0.0, "used_pct": 0.0}


def get_gpu_info():
    gpus = []
    nvidia_bin = shutil.which("nvidia-smi")
    if nvidia_bin:
        try:
            proc = subprocess.run(
                [
                    nvidia_bin,
                    "--query-gpu=index,name,utilization.gpu,memory.used,memory.total,temperature.gpu",
                    "--format=csv,noheader,nounits",
                ],
                capture_output=True,
                text=True,
                timeout=2.0,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                for line in proc.stdout.strip().splitlines():
                    parts = [p.strip() for p in line.split(",")]
                    if len(parts) >= 6:
                        gpus.append({
                            "id": f"GPU{parts[0]}",
                            "name": parts[1],
                            "util_pct": parts[2],
                            "mem_used_mb": parts[3],
                            "mem_total_mb": parts[4],
                            "temp_c": parts[5],
                        })
                return {"available": True, "source": "nvidia-smi", "devices": gpus}
        except Exception:
            pass

    drm_path = "/sys/class/drm"
    if os.path.isdir(drm_path):
        try:
            cards = sorted(
                d for d in os.listdir(drm_path)
                if d.startswith("card") and "-" not in d
            )
            for card in cards:
                device_dir = os.path.join(drm_path, card, "device")
                vendor = ""
                vendor_file = os.path.join(device_dir, "vendor")
                if os.path.isfile(vendor_file):
                    with open(vendor_file, "r", encoding="utf-8", errors="replace") as vf:
                        vendor = vf.read().strip()
                gpus.append({
                    "id": card.upper(),
                    "name": f"DRM Device ({vendor})" if vendor else "DRM Graphics Device",
                    "util_pct": "N/A",
                    "mem_used_mb": "N/A",
                    "mem_total_mb": "N/A",
                    "temp_c": "N/A",
                })
            if gpus:
                return {"available": True, "source": "sysfs-drm", "devices": gpus}
        except Exception:
            pass

    return {"available": False, "source": "none", "devices": []}


def get_docker_info():
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return {"installed": False, "daemon_running": False, "containers": [], "note": "Docker CLI not found"}

    try:
        ps_proc = subprocess.run(
            [docker_bin, "ps", "-a", "--format", "{{json .}}"],
            capture_output=True,
            text=True,
            timeout=2.5,
        )
        if ps_proc.returncode != 0:
            err_msg = (ps_proc.stderr or ps_proc.stdout or "Docker daemon unavailable").strip()
            return {"installed": True, "daemon_running": False, "containers": [], "note": err_msg}

        containers_by_name = {}
        for line in ps_proc.stdout.strip().splitlines():
            if not line.strip():
                continue
            item = json.loads(line)
            name = item.get("Names", "")
            containers_by_name[name] = {
                "id": (item.get("ID") or "")[:12],
                "name": name,
                "image": item.get("Image", ""),
                "state": item.get("State", ""),
                "status": item.get("Status", ""),
                "cpu_pct": "0.0%",
                "mem_usage": "-",
            }

        stats_proc = subprocess.run(
            [docker_bin, "stats", "--no-stream", "--format", "{{json .}}"],
            capture_output=True,
            text=True,
            timeout=3.0,
        )
        if stats_proc.returncode == 0 and stats_proc.stdout.strip():
            for line in stats_proc.stdout.strip().splitlines():
                if not line.strip():
                    continue
                st = json.loads(line)
                cname = st.get("Name", "")
                if cname in containers_by_name:
                    containers_by_name[cname]["cpu_pct"] = st.get("CPUPerc", "0.0%")
                    containers_by_name[cname]["mem_usage"] = st.get("MemUsage", "-")

        return {
            "installed": True,
            "daemon_running": True,
            "containers": list(containers_by_name.values()),
            "note": "",
        }
    except Exception as exc:
        return {"installed": True, "daemon_running": False, "containers": [], "note": str(exc)}


def _stress_worker_loop(end_time):
    acc = 0.000123
    while time.monotonic() < end_time:
        for _ in range(100000):
            acc = (acc * 1.000003 + 0.000007) % 100000.0


def _reap_finished_stress_locked():
    global stress_processes, stress_end_time
    now = time.monotonic()
    alive = []
    for p in stress_processes:
        if p.is_alive():
            if now >= stress_end_time:
                p.terminate()
            else:
                alive.append(p)
    stress_processes = alive
    if not stress_processes:
        stress_end_time = 0.0


def trigger_cpu_stress(duration_sec=60, workers=None):
    global stress_processes, stress_end_time
    duration = max(5, min(600, int(duration_sec)))
    max_cores = os.cpu_count() or 1
    num_workers = max(1, min(64, int(workers) if workers else max_cores))

    with stress_lock:
        _reap_finished_stress_locked()
        now = time.monotonic()
        if stress_processes and now < stress_end_time:
            rem = int(stress_end_time - now)
            return {
                "status": "running",
                "message": f"CPU stress test already active (~{rem}s left across {len(stress_processes)} worker(s)).",
            }

        stress_end_time = now + duration
        procs = []
        for _ in range(num_workers):
            p = multiprocessing.Process(
                target=_stress_worker_loop,
                args=(stress_end_time,),
                daemon=True,
            )
            p.start()
            procs.append(p)
        stress_processes = procs

    def _cleanup():
        time.sleep(duration + 0.5)
        with stress_lock:
            _reap_finished_stress_locked()

    threading.Thread(target=_cleanup, daemon=True).start()
    return {
        "status": "started",
        "message": f"Started {duration}s CPU stress test with {num_workers} worker process(es).",
    }


def stop_cpu_stress():
    """Stops any active CPU stress worker processes early (Feature 4)."""
    global stress_processes, stress_end_time
    stopped = 0
    with stress_lock:
        for p in stress_processes:
            if p.is_alive():
                p.terminate()
                p.join(timeout=1.0)
                stopped += 1
        stress_processes = []
        stress_end_time = 0.0

    if stopped > 0:
        return {"status": "stopped", "message": f"Stopped {stopped} CPU stress worker process(es)."}
    return {"status": "idle", "message": "No active CPU stress test to stop."}


def get_health_status():
    """Lightweight health response for Docker/reverse-proxy probes (Feature 4)."""
    with stress_lock:
        _reap_finished_stress_locked()
        stress_running = bool(stress_processes) and time.monotonic() < stress_end_time

    return {
        "status": "ok",
        "uptime_sec": round(time.monotonic() - SERVER_START_TIME, 1),
        "stress_running": stress_running,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


def get_sys_metrics():
    mem = {}
    try:
        with open("/proc/meminfo", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if ":" in line:
                    key, val = line.split(":", 1)
                    num_parts = val.strip().split()
                    if num_parts and num_parts[0].isdigit():
                        mem[key.strip()] = int(num_parts[0]) // 1024
    except Exception:
        pass

    total_ram = mem.get("MemTotal", 0)
    if "MemAvailable" in mem:
        avail_ram = mem["MemAvailable"]
    else:
        avail_ram = mem.get("MemFree", 0) + mem.get("Buffers", 0) + mem.get("Cached", 0)

    used_ram = max(0, total_ram - avail_ram)
    ram_pct = round((used_ram / total_ram) * 100, 1) if total_ram > 0 else 0.0

    total_swap = mem.get("SwapTotal", 0)
    free_swap = mem.get("SwapFree", 0)
    used_swap = max(0, total_swap - free_swap)

    try:
        load1, load5, load15 = os.getloadavg()
    except Exception:
        load1, load5, load15 = 0.0, 0.0, 0.0

    root_disk = get_disk_stats("/")
    home_target = "/home" if os.path.exists("/home") else os.path.expanduser("~")
    home_disk = get_disk_stats(home_target)

    try:
        with open("/proc/uptime", "r", encoding="utf-8", errors="replace") as f:
            uptime_sec = float(f.readline().split()[0])
            days, rem_days = divmod(int(uptime_sec), 86400)
            hours, remainder = divmod(rem_days, 3600)
            minutes, seconds = divmod(remainder, 60)
            if days > 0:
                uptime_str = f"{days}d {hours}h {minutes}m {seconds}s"
            else:
                uptime_str = f"{hours}h {minutes}m {seconds}s"
    except Exception:
        uptime_str = "N/A"

    cores = get_per_core_cpu()
    os_info = get_os_distro_info()
    net_metrics = get_network_metrics()

    with stress_lock:
        _reap_finished_stress_locked()
        stress_running = bool(stress_processes) and time.monotonic() < stress_end_time
        stress_remaining = max(0, int(stress_end_time - time.monotonic())) if stress_running else 0

    return {
        "hostname": platform.node() or socket.gethostname(),
        "os_pretty": os_info["pretty_name"],
        "os_version": os_info["version_id"],
        "kernel": f"{platform.system()} {platform.release()}",
        "arch": platform.machine() or "unknown",
        "python_version": sys.version.split()[0],
        "cpu_count": len(cores) or (os.cpu_count() or 1),
        "ip": get_ip_address(),
        "port": PORT,
        "path": SCRIPT_PATH,
        "load1": round(load1, 2),
        "load5": round(load5, 2),
        "load15": round(load15, 2),
        "cores_usage": cores,
        "net_speed": net_metrics["aggregate"],
        "net_interfaces": net_metrics["interfaces"],
        "disk_io": get_disk_io_speed(),
        "thermal_power": get_thermal_and_power(),
        "total_ram": total_ram,
        "used_ram": used_ram,
        "avail_ram": avail_ram,
        "ram_pct": ram_pct,
        "total_swap": total_swap,
        "used_swap": used_swap,
        "free_disk": root_disk["free_gb"],
        "total_disk": root_disk["total_gb"],
        "disk_pct": root_disk["used_pct"],
        "home_free_mb": home_disk["free_mb"],
        "home_free_gb": home_disk["free_gb"],
        "home_path": home_target,
        "uptime": uptime_str,
        "stress_running": stress_running,
        "stress_remaining": stress_remaining,
        "gpu": get_gpu_info(),
        "docker": get_docker_info(),
        "processes": get_top_processes(limit=12),
        "timestamp": time.strftime("%H:%M:%S"),
    }


LOGIN_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Admin Sign In — Server Telemetry</title>
    <style>
        :root { --bg: #0b1120; --card: #111827; --card-alt: #1e293b; --text: #f8fafc; --muted: #94a3b8; --accent: #38bdf8; --border: #1f2937; --warn: #f87171; }
        * { box-sizing: border-box; }
        body { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; background: var(--bg); color: var(--text); margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 20px; }
        .box { width: 100%; max-width: 400px; background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 24px; }
        h1 { color: var(--accent); margin: 0 0 8px 0; font-size: 1.25rem; }
        .sub { color: var(--muted); font-size: 0.8rem; margin-bottom: 18px; line-height: 1.4; }
        label { display: block; font-size: 0.78rem; color: var(--muted); margin-bottom: 6px; text-transform: uppercase; }
        input { width: 100%; background: var(--card-alt); color: var(--text); border: 1px solid var(--border); padding: 10px 12px; border-radius: 6px; font-size: 0.9rem; font-family: inherit; margin-bottom: 14px; }
        button { width: 100%; background: #0284c7; color: #ffffff; border: none; padding: 10px 14px; border-radius: 6px; font-size: 0.9rem; font-family: inherit; cursor: pointer; }
        button:hover { background: #0369a1; }
        .err { background: rgba(248, 113, 113, 0.14); border: 1px solid var(--warn); color: var(--warn); padding: 10px 12px; border-radius: 6px; font-size: 0.8rem; margin-bottom: 14px; }
    </style>
</head>
<body>
    <div class="box">
        <h1>Admin Sign In</h1>
        <div class="sub">Sign in with your configured admin account to access telemetry and controls.</div>
        __ERROR_BLOCK__
        <form method="POST" action="/login">
            <label for="username">Admin Username</label>
            <input id="username" name="username" type="text" autocomplete="username" required>
            <label for="password">Admin Password</label>
            <input id="password" name="password" type="password" autocomplete="current-password" required>
            <button type="submit">Sign In</button>
        </form>
    </div>
</body>
</html>
"""


STATUS_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Linux Server Telemetry &amp; Stress Dashboard</title>
    <style>
        :root { --bg: #0b1120; --card: #111827; --card-alt: #1e293b; --text: #f8fafc; --muted: #94a3b8; --accent: #38bdf8; --border: #1f2937; --warn: #f87171; --ok: #4ade80; }
        .light-mode { --bg: #f1f5f9; --card: #ffffff; --card-alt: #f8fafc; --text: #0f172a; --muted: #475569; --accent: #0284c7; --border: #cbd5e1; --warn: #dc2626; --ok: #16a34a; }
        * { box-sizing: border-box; }
        body { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; background: var(--bg); color: var(--text); margin: 0; padding: 20px; transition: background 0.2s, color 0.2s; }
        .container { max-width: 1080px; margin: auto; }
        .header-flex { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 14px; background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 16px 18px; }
        h1 { color: var(--accent); margin: 0; font-size: 1.35rem; }
        .badge { background: var(--card-alt); color: var(--accent); border: 1px solid var(--border); font-size: 0.74rem; padding: 3px 8px; border-radius: 5px; margin-top: 8px; display: inline-block; word-break: break-all; }
        .status-pill { font-size: 0.74rem; padding: 3px 8px; border-radius: 5px; border: 1px solid var(--border); background: var(--card-alt); margin-left: 6px; display: inline-block; }
        .btn { background: var(--card-alt); color: var(--text); border: 1px solid var(--border); padding: 7px 12px; border-radius: 6px; cursor: pointer; font-size: 0.82rem; font-family: inherit; }
        .btn:hover:not(:disabled) { border-color: var(--accent); color: var(--accent); }
        .btn:disabled { opacity: 0.45; cursor: not-allowed; }
        .btn-action { background: #0284c7; color: #ffffff; border-color: #0284c7; }
        .btn-action:hover:not(:disabled) { background: #0369a1; color: #ffffff; }
        .btn-stop { background: #b91c1c; color: #ffffff; border-color: #b91c1c; }
        .btn-stop:hover:not(:disabled) { background: #991b1b; color: #ffffff; }
        .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 14px; margin-top: 16px; }
        .card { background: var(--card); padding: 16px; border-radius: 10px; border: 1px solid var(--border); margin-top: 16px; }
        .card.alert-card { border-color: var(--warn); box-shadow: 0 0 0 1px var(--warn); }
        .grid .card { margin-top: 0; }
        .card h3 { margin: 0 0 10px 0; color: var(--muted); font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.05em; }
        .value { font-size: 1.2rem; font-weight: bold; }
        .sub { font-size: 0.78rem; color: var(--muted); margin-top: 6px; line-height: 1.45; }
        .warn-text { color: var(--warn); font-weight: bold; }
        .ok-text { color: var(--ok); font-weight: bold; }
        .bar-bg { background: var(--card-alt); height: 8px; border-radius: 4px; overflow: hidden; margin-top: 8px; }
        .bar-fill { background: var(--accent); height: 100%; width: 0%; transition: width 0.35s ease; }
        .sparkline { width: 100%; height: 34px; margin-top: 8px; display: block; }
        .alert-banner { margin-top: 16px; padding: 12px 14px; border-radius: 8px; border: 1px solid var(--warn); background: rgba(248, 113, 113, 0.12); font-size: 0.82rem; display: none; }
        .threshold-row { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-top: 10px; font-size: 0.8rem; }
        .threshold-item { display: flex; align-items: center; gap: 6px; background: var(--card-alt); padding: 6px 10px; border-radius: 6px; border: 1px solid var(--border); }
        .cpu-grid, .gpu-grid, .info-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 10px; margin-top: 10px; }
        .sub-card { font-size: 0.8rem; background: var(--card-alt); padding: 10px; border-radius: 7px; border: 1px solid var(--border); }
        .toolbar { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; }
        .controls-inline { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
        .input-sm { background: var(--card-alt); color: var(--text); border: 1px solid var(--border); padding: 6px 10px; border-radius: 6px; font-size: 0.82rem; font-family: inherit; width: 92px; }
        .search-input { background: var(--card-alt); color: var(--text); border: 1px solid var(--border); padding: 6px 10px; border-radius: 6px; font-size: 0.82rem; font-family: inherit; min-width: 210px; }
        table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 0.82rem; }
        th, td { text-align: left; padding: 9px 8px; border-bottom: 1px solid var(--border); }
        th { color: var(--accent); font-size: 0.76rem; text-transform: uppercase; }
        .footer { margin-top: 22px; text-align: center; font-size: 0.78rem; color: var(--muted); }
    </style>
</head>
<body>
    <div class="container">
        <div class="header-flex">
            <div>
                <h1 id="host-title">Linux Server Telemetry</h1>
                <div class="badge" id="script-loc">Script: Loading...</div>
                <span class="status-pill" id="stress-badge">Stress: Idle</span>
                <div id="ip-info" class="sub">Host info loading...</div>
            </div>
            <div>
                <button class="btn" id="pause-btn" onclick="togglePause()">⏸ Pause</button>
                <button class="btn" onclick="toggleTheme()">🌓 Theme</button>
                <button class="btn" onclick="logoutAdmin()">Sign Out</button>
            </div>
        </div>

        <div id="alert-banner" class="alert-banner"></div>

        <div class="card">
            <h3>Threshold Alerts &amp; Live Trends</h3>
            <div class="threshold-row">
                <label class="threshold-item">RAM % ≥ <input type="number" id="th-ram" class="input-sm" value="85" min="1" max="100" oninput="refreshAlertsAndTrends()"></label>
                <label class="threshold-item">Disk % ≥ <input type="number" id="th-disk" class="input-sm" value="90" min="1" max="100" oninput="refreshAlertsAndTrends()"></label>
                <label class="threshold-item">1m Load ≥ <input type="number" id="th-load" class="input-sm" value="4" min="0.1" step="0.5" oninput="refreshAlertsAndTrends()"></label>
                <label class="threshold-item">Temp °C ≥ <input type="number" id="th-temp" class="input-sm" value="80" min="1" max="130" oninput="refreshAlertsAndTrends()"></label>
            </div>
            <div class="info-grid">
                <div class="sub-card">
                    <div class="sub" style="margin-top:0;">RAM % Trend</div>
                    <svg id="spark-ram" class="sparkline" viewBox="0 0 240 34" preserveAspectRatio="none"></svg>
                </div>
                <div class="sub-card">
                    <div class="sub" style="margin-top:0;">1m Load Trend</div>
                    <svg id="spark-load" class="sparkline" viewBox="0 0 240 34" preserveAspectRatio="none"></svg>
                </div>
                <div class="sub-card">
                    <div class="sub" style="margin-top:0;">Peak Temp (°C) Trend</div>
                    <svg id="spark-temp" class="sparkline" viewBox="0 0 240 34" preserveAspectRatio="none"></svg>
                </div>
            </div>
        </div>

        <div class="card">
            <h3>Server &amp; OS Information</h3>
            <div id="server-info-grid" class="info-grid">Loading server details...</div>
        </div>

        <div class="grid">
            <div class="card" id="ram-card">
                <h3>RAM &amp; Swap</h3>
                <div id="ram-val" class="value">-- MB</div>
                <div class="bar-bg"><div id="ram-bar" class="bar-fill"></div></div>
                <div id="ram-sub" class="sub">-- MB free</div>
            </div>

            <div class="card" id="load-card">
                <h3>Load Average &amp; Network</h3>
                <div id="cpu-val" class="value">0.00</div>
                <div id="net-speed" class="sub">Network: --</div>
            </div>

            <div class="card" id="disk-card">
                <h3>Root Disk (/) &amp; I/O</h3>
                <div id="disk-val" class="value">-- GB</div>
                <div class="bar-bg"><div id="disk-bar" class="bar-fill"></div></div>
                <div id="disk-sub" class="sub">of -- GB Total</div>
                <div id="disk-io" class="sub">Disk I/O: --</div>
            </div>

            <div class="card">
                <h3 id="home-label">Home Storage</h3>
                <div id="home-val" class="value">-- MB Free</div>
                <div id="home-sub" class="sub">Available capacity</div>
            </div>
        </div>

        <div class="card">
            <h3>Network Interfaces</h3>
            <table>
                <thead>
                    <tr><th>Interface</th><th>Download (RX)</th><th>Upload (TX)</th><th>RX Err / Drop</th><th>TX Err / Drop</th></tr>
                </thead>
                <tbody id="net-table">
                    <tr><td colspan="5">Loading network interfaces...</td></tr>
                </tbody>
            </table>
        </div>

        <div class="card" id="thermal-card">
            <h3>Thermal &amp; Power Sensors</h3>
            <div id="thermal-power-container" class="info-grid">Checking thermal &amp; power sensors...</div>
        </div>

        <div class="card">
            <h3>GPU Telemetry</h3>
            <div id="gpu-container" class="gpu-grid">Detecting GPU devices...</div>
        </div>

        <div class="card">
            <div class="toolbar">
                <h3>Per-Core CPU Usage &amp; Stress Test</h3>
                <div class="controls-inline">
                    <input type="number" id="stress-secs" class="input-sm" value="60" min="5" max="600" title="Duration in seconds">
                    <input type="number" id="stress-workers" class="input-sm" placeholder="Auto cores" min="1" max="64" title="Worker processes (optional)">
                    <button class="btn btn-action" id="stress-start-btn" onclick="runStressTest()">🔥 Run CPU Stress</button>
                    <button class="btn btn-stop" id="stress-stop-btn" onclick="stopStressTest()" disabled>■ Stop Stress</button>
                </div>
            </div>
            <div id="cpu-cores" class="cpu-grid">Calculating cores...</div>
        </div>

        <div class="card">
            <h3>Docker Containers</h3>
            <div id="docker-summary" class="sub">Checking Docker status...</div>
            <table>
                <thead>
                    <tr><th>ID</th><th>Name</th><th>Image</th><th>State</th><th>CPU</th><th>Memory</th></tr>
                </thead>
                <tbody id="docker-table">
                    <tr><td colspan="6">Loading containers...</td></tr>
                </tbody>
            </table>
        </div>

        <div class="card">
            <div class="toolbar">
                <h3>Active Top Processes (RSS Memory)</h3>
                <input type="text" id="proc-filter" class="search-input" placeholder="Filter PID or process name..." oninput="renderProcesses()">
            </div>
            <table>
                <thead>
                    <tr><th>PID</th><th>Command</th><th>Memory</th></tr>
                </thead>
                <tbody id="proc-table">
                    <tr><td colspan="3">Loading active processes...</td></tr>
                </tbody>
            </table>
        </div>

        <div class="footer">
            Updated: <span id="time">--</span> | Polling: <span id="poll-mode">2s</span> | Health: <code>/healthz</code>
        </div>
    </div>

    <script>
        let isPaused = false;
        let latestProcesses = [];
        let latestMetrics = null;
        const MAX_SAMPLES = 30;
        const history = { ram: [], load: [], temp: [] };

        function escapeHtml(str) {
            return String(str ?? '')
                .replace(/&/g, '&amp;')
                .replace(/</g, '&lt;')
                .replace(/>/g, '&gt;')
                .replace(/"/g, '&quot;');
        }

        function toggleTheme() {
            document.body.classList.toggle('light-mode');
        }

        function togglePause() {
            isPaused = !isPaused;
            document.getElementById('pause-btn').innerText = isPaused ? '▶ Resume' : '⏸ Pause';
            document.getElementById('poll-mode').innerText = isPaused ? 'Paused' : '2s';
            if (!isPaused) updateDashboard();
        }

        async function logoutAdmin() {
            try {
                await fetch('/api/logout', { method: 'POST' });
            } catch (err) {}
            window.location.href = '/login';
        }

        function pushSample(arr, val) {
            if (typeof val !== 'number' || !Number.isFinite(val)) return;
            arr.push(val);
            if (arr.length > MAX_SAMPLES) arr.shift();
        }

        function renderSparkline(svgId, series, fixedMax) {
            const svg = document.getElementById(svgId);
            if (!svg) return;
            if (!series || series.length < 2) {
                svg.innerHTML = '<text x="4" y="20" fill="#94a3b8" font-size="10">Collecting samples...</text>';
                return;
            }
            const width = 240;
            const height = 34;
            const pad = 3;
            const minVal = 0;
            const maxVal = fixedMax || Math.max(...series, 1);
            const span = Math.max(maxVal - minVal, 0.001);

            const points = series.map((v, idx) => {
                const x = (idx / (series.length - 1)) * (width - pad * 2) + pad;
                const clamped = Math.min(maxVal, Math.max(minVal, v));
                const y = height - pad - ((clamped - minVal) / span) * (height - pad * 2);
                return `${x.toFixed(1)},${y.toFixed(1)}`;
            }).join(' ');

            svg.innerHTML = `<polyline fill="none" stroke="#38bdf8" stroke-width="2" points="${points}" />`;
        }

        function refreshAlertsAndTrends() {
            renderSparkline('spark-ram', history.ram, 100);
            renderSparkline('spark-load', history.load, null);
            renderSparkline('spark-temp', history.temp, null);

            if (!latestMetrics) return;
            const thRam = parseFloat(document.getElementById('th-ram').value) || 85;
            const thDisk = parseFloat(document.getElementById('th-disk').value) || 90;
            const thLoad = parseFloat(document.getElementById('th-load').value) || 4;
            const thTemp = parseFloat(document.getElementById('th-temp').value) || 80;

            const ramBreach = Number(latestMetrics.ram_pct) >= thRam;
            const diskBreach = Number(latestMetrics.disk_pct) >= thDisk;
            const loadBreach = Number(latestMetrics.load1) >= thLoad;
            const maxTemp = latestMetrics.thermal_power?.max_temp_c;
            const tempBreach = (maxTemp !== null && maxTemp !== undefined) && Number(maxTemp) >= thTemp;

            document.getElementById('ram-card').classList.toggle('alert-card', ramBreach);
            document.getElementById('disk-card').classList.toggle('alert-card', diskBreach);
            document.getElementById('load-card').classList.toggle('alert-card', loadBreach);
            document.getElementById('thermal-card').classList.toggle('alert-card', tempBreach);

            const messages = [];
            if (ramBreach) messages.push(`RAM ${latestMetrics.ram_pct}% ≥ ${thRam}%`);
            if (diskBreach) messages.push(`Root Disk ${latestMetrics.disk_pct}% ≥ ${thDisk}%`);
            if (loadBreach) messages.push(`1m Load ${latestMetrics.load1} ≥ ${thLoad}`);
            if (tempBreach) messages.push(`Temp ${maxTemp}°C ≥ ${thTemp}°C`);

            const banner = document.getElementById('alert-banner');
            if (messages.length) {
                banner.style.display = 'block';
                banner.innerHTML = `<span class="warn-text">⚠ Threshold Alert:</span> ${escapeHtml(messages.join(' | '))}`;
            } else {
                banner.style.display = 'none';
                banner.innerHTML = '';
            }
        }

        async function runStressTest() {
            const secs = parseInt(document.getElementById('stress-secs').value || '60', 10);
            const workersVal = document.getElementById('stress-workers').value.trim();
            const params = new URLSearchParams({ seconds: String(secs) });
            if (workersVal) params.set('workers', workersVal);

            try {
                const res = await fetch('/api/stress?' + params.toString());
                if (res.status === 401) {
                    window.location.href = '/login';
                    return;
                }
                const data = await res.json();
                alert(data.message);
                updateDashboard();
            } catch (err) {
                alert("Failed to start CPU stress test.");
            }
        }

        async function stopStressTest() {
            try {
                const res = await fetch('/api/stress/stop');
                if (res.status === 401) {
                    window.location.href = '/login';
                    return;
                }
                const data = await res.json();
                alert(data.message);
                updateDashboard();
            } catch (err) {
                alert("Failed to stop CPU stress test.");
            }
        }

        function renderServerInfo(data) {
            const grid = document.getElementById('server-info-grid');
            const items = [
                { label: 'OS / Distro', val: data.os_pretty || data.kernel },
                { label: 'Kernel & Arch', val: `${data.kernel} (${data.arch})` },
                { label: 'Hostname & IP', val: `${data.hostname} (${data.ip}:${data.port})` },
                { label: 'CPU Cores & Uptime', val: `${data.cpu_count} cores | Up ${data.uptime}` },
                { label: 'Python Runtime', val: `Python ${data.python_version}` }
            ];
            grid.innerHTML = items.map(item => `
                <div class="sub-card">
                    <div class="sub" style="margin-top:0;">${escapeHtml(item.label)}</div>
                    <div style="margin-top:4px;"><b>${escapeHtml(item.val)}</b></div>
                </div>
            `).join('');
        }

        function renderNetworkInterfaces(interfaces) {
            const tbody = document.getElementById('net-table');
            if (!interfaces || !interfaces.length) {
                tbody.innerHTML = '<tr><td colspan="5">No non-loopback network interfaces found.</td></tr>';
                return;
            }
            tbody.innerHTML = interfaces.map(iface => {
                const rxIssues = (iface.rx_errs > 0 || iface.rx_drop > 0);
                const txIssues = (iface.tx_errs > 0 || iface.tx_drop > 0);
                return `
                    <tr>
                        <td><b>${escapeHtml(iface.name)}</b></td>
                        <td>${escapeHtml(iface.rx_speed)}</td>
                        <td>${escapeHtml(iface.tx_speed)}</td>
                        <td class="${rxIssues ? 'warn-text' : ''}">${escapeHtml(iface.rx_errs)} / ${escapeHtml(iface.rx_drop)}</td>
                        <td class="${txIssues ? 'warn-text' : ''}">${escapeHtml(iface.tx_errs)} / ${escapeHtml(iface.tx_drop)}</td>
                    </tr>
                `;
            }).join('');
        }

        function renderThermalPower(tp) {
            const container = document.getElementById('thermal-power-container');
            const zones = tp?.thermal_zones || [];
            const supplies = tp?.power_supplies || [];

            if (!zones.length && !supplies.length) {
                container.innerHTML = '<div class="sub-card">No thermal zone or power supply sensors exposed on this host.</div>';
                return;
            }

            const cards = [];
            for (const z of zones) {
                const isHot = Number(z.temp_c) >= 80;
                cards.push(`
                    <div class="sub-card">
                        <div class="sub" style="margin-top:0;">Thermal (${escapeHtml(z.zone)})</div>
                        <div style="margin-top:4px;" class="${isHot ? 'warn-text' : ''}">${escapeHtml(z.label)}: ${escapeHtml(z.temp_c)}°C</div>
                    </div>
                `);
            }
            for (const p of supplies) {
                const capText = (p.capacity_pct !== null && p.capacity_pct !== undefined) ? ` (${escapeHtml(p.capacity_pct)}%)` : '';
                cards.push(`
                    <div class="sub-card">
                        <div class="sub" style="margin-top:0;">${escapeHtml(p.type)} (${escapeHtml(p.name)})</div>
                        <div style="margin-top:4px;"><b>${escapeHtml(p.status)}${capText}</b></div>
                    </div>
                `);
            }
            container.innerHTML = cards.join('');
        }

        function renderProcesses() {
            const q = (document.getElementById('proc-filter').value || '').trim().toLowerCase();
            const filtered = q
                ? latestProcesses.filter(p => String(p.pid).includes(q) || String(p.name).toLowerCase().includes(q))
                : latestProcesses;

            const tbody = document.getElementById('proc-table');
            if (!filtered.length) {
                tbody.innerHTML = '<tr><td colspan="3">No matching processes.</td></tr>';
                return;
            }
            tbody.innerHTML = filtered.map(p => `
                <tr>
                    <td><code>${escapeHtml(p.pid)}</code></td>
                    <td><b>${escapeHtml(p.name)}</b></td>
                    <td>${escapeHtml(p.mem_mb)} MB</td>
                </tr>
            `).join('');
        }

        function renderGpu(gpu) {
            const container = document.getElementById('gpu-container');
            if (!gpu || !gpu.available || !gpu.devices || !gpu.devices.length) {
                container.innerHTML = `<div class="sub-card">No discrete GPU telemetry detected (source: ${escapeHtml(gpu?.source || 'none')}).</div>`;
                return;
            }
            container.innerHTML = gpu.devices.map(d => {
                const utilNum = parseFloat(d.util_pct);
                const barWidth = Number.isFinite(utilNum) ? Math.min(100, Math.max(0, utilNum)) : 0;
                const memLine = (d.mem_used_mb !== 'N/A' && d.mem_total_mb !== 'N/A')
                    ? `VRAM: ${escapeHtml(d.mem_used_mb)} / ${escapeHtml(d.mem_total_mb)} MB`
                    : 'VRAM: N/A';
                const tempLine = d.temp_c !== 'N/A' ? ` | Temp: ${escapeHtml(d.temp_c)}°C` : '';
                return `
                    <div class="sub-card">
                        <b>${escapeHtml(d.id)}: ${escapeHtml(d.name)}</b>
                        <div class="sub">Util: ${escapeHtml(d.util_pct)}${Number.isFinite(utilNum) ? '%' : ''}${tempLine}</div>
                        <div class="bar-bg"><div class="bar-fill" style="width: ${barWidth}%"></div></div>
                        <div class="sub">${memLine}</div>
                    </div>
                `;
            }).join('');
        }

        function renderDocker(docker) {
            const summary = document.getElementById('docker-summary');
            const tbody = document.getElementById('docker-table');

            if (!docker || !docker.installed) {
                summary.innerText = docker?.note || 'Docker not installed on this host.';
                tbody.innerHTML = '<tr><td colspan="6">No Docker CLI available.</td></tr>';
                return;
            }
            if (!docker.daemon_running) {
                summary.innerHTML = `<span class="warn-text">Docker daemon not reachable:</span> ${escapeHtml(docker.note || '')}`;
                tbody.innerHTML = '<tr><td colspan="6">Docker daemon stopped or permission denied.</td></tr>';
                return;
            }

            const list = docker.containers || [];
            summary.innerText = `${list.length} container(s) found`;
            if (!list.length) {
                tbody.innerHTML = '<tr><td colspan="6">No containers found.</td></tr>';
                return;
            }
            tbody.innerHTML = list.map(c => `
                <tr>
                    <td><code>${escapeHtml(c.id)}</code></td>
                    <td><b>${escapeHtml(c.name)}</b></td>
                    <td>${escapeHtml(c.image)}</td>
                    <td>${escapeHtml(c.status)}</td>
                    <td>${escapeHtml(c.cpu_pct)}</td>
                    <td>${escapeHtml(c.mem_usage)}</td>
                </tr>
            `).join('');
        }

        async function updateDashboard() {
            if (isPaused) return;
            try {
                const res = await fetch('/api/stats');
                if (res.status === 401) {
                    window.location.href = '/login';
                    return;
                }
                const data = await res.json();
                latestMetrics = data;

                document.getElementById('host-title').innerText = `${data.hostname} — Server Telemetry`;
                document.getElementById('script-loc').innerText = `Script: ${data.path}`;
                document.getElementById('ip-info').innerText =
                    `${data.os_pretty} | ${data.kernel} (${data.arch}) | IP: ${data.ip}:${data.port} | Uptime: ${data.uptime}`;

                const stressBadge = document.getElementById('stress-badge');
                const startBtn = document.getElementById('stress-start-btn');
                const stopBtn = document.getElementById('stress-stop-btn');
                if (data.stress_running) {
                    stressBadge.innerText = `🔥 Stress: Running (${data.stress_remaining}s)`;
                    stressBadge.className = 'status-pill warn-text';
                    startBtn.disabled = true;
                    stopBtn.disabled = false;
                } else {
                    stressBadge.innerText = 'Stress: Idle';
                    stressBadge.className = 'status-pill ok-text';
                    startBtn.disabled = false;
                    stopBtn.disabled = true;
                }

                renderServerInfo(data);
                renderNetworkInterfaces(data.net_interfaces);
                renderThermalPower(data.thermal_power);

                document.getElementById('ram-val').innerText = `${data.used_ram} / ${data.total_ram} MB (${data.ram_pct}%)`;
                document.getElementById('ram-bar').style.width = `${data.ram_pct}%`;
                const swapText = data.total_swap > 0 ? ` | Swap: ${data.used_swap}/${data.total_swap} MB` : '';
                document.getElementById('ram-sub').innerText = `${data.avail_ram} MB free${swapText}`;

                document.getElementById('cpu-val').innerText = `${data.load1.toFixed(2)}, ${data.load5.toFixed(2)}, ${data.load15.toFixed(2)}`;
                document.getElementById('net-speed').innerText = `Network: ${data.net_speed}`;

                document.getElementById('disk-val').innerText = `${data.free_disk} GB Free`;
                document.getElementById('disk-bar').style.width = `${data.disk_pct}%`;
                document.getElementById('disk-sub').innerText = `of ${data.total_disk} GB Total (${data.disk_pct}% used)`;
                document.getElementById('disk-io').innerText = `I/O: ${data.disk_io || 'N/A'}`;

                document.getElementById('home-label').innerText = `Storage (${data.home_path})`;
                const homeVal = document.getElementById('home-val');
                homeVal.innerText = `${data.home_free_mb} MB Free`;
                homeVal.className = data.home_free_mb < 500 ? 'value warn-text' : 'value';
                document.getElementById('home-sub').innerText = `${data.home_free_gb} GB available`;

                document.getElementById('time').innerText = data.timestamp;

                pushSample(history.ram, Number(data.ram_pct));
                pushSample(history.load, Number(data.load1));
                if (data.thermal_power?.max_temp_c !== null && data.thermal_power?.max_temp_c !== undefined) {
                    pushSample(history.temp, Number(data.thermal_power.max_temp_c));
                }
                refreshAlertsAndTrends();

                renderGpu(data.gpu);

                const coresContainer = document.getElementById('cpu-cores');
                const coreKeys = Object.keys(data.cores_usage || {}).sort((a, b) =>
                    a.localeCompare(b, undefined, { numeric: true })
                );
                if (coreKeys.length > 0) {
                    coresContainer.innerHTML = coreKeys.map(k => `
                        <div class="sub-card">
                            <b>${escapeHtml(k)}:</b> ${escapeHtml(data.cores_usage[k])}%
                            <div class="bar-bg"><div class="bar-fill" style="width: ${escapeHtml(data.cores_usage[k])}%"></div></div>
                        </div>
                    `).join('');
                } else {
                    coresContainer.innerHTML = '<div class="sub-card">Calculating cores...</div>';
                }

                renderDocker(data.docker);

                latestProcesses = data.processes || [];
                renderProcesses();
            } catch (err) {
                console.error("Fetch failed:", err);
            }
        }

        setInterval(updateDashboard, 2000);
        updateDashboard();
    </script>
</body>
</html>
"""


class ThreadingServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


class ServerHandler(http.server.BaseHTTPRequestHandler):
    def _client_ip(self) -> str:
        forwarded = self.headers.get("X-Forwarded-For", "")
        if forwarded:
            return forwarded.split(",")[0].strip()
        return self.client_address[0] if self.client_address else "unknown"

    def _is_authenticated(self) -> bool:
        if not _is_auth_configured():
            return False

        cookies = _parse_cookies(self.headers.get("Cookie", ""))
        session_user = _validate_session(cookies.get("telemetry_session"))
        if session_user:
            return True

        provided_key = _extract_bearer_or_api_key(self.headers)
        if provided_key and API_KEY:
            return hmac.compare_digest(provided_key, API_KEY)

        return False

    def _send_json(self, payload, status_code=200, extra_headers=None):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, html_str, status_code=200, extra_headers=None):
        body = html_str.encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _render_login(self, error_msg: str = "", status_code: int = 200):
        err_html = ""
        if error_msg:
            safe_err = (
                error_msg.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
            )
            err_html = f'<div class="err">{safe_err}</div>'
        self._send_html(LOGIN_HTML.replace("__ERROR_BLOCK__", err_html), status_code=status_code)

    def do_GET(self):
        parsed = urlparse(self.path)
        route = parsed.path
        params = parse_qs(parsed.query)

        if route == "/healthz":
            self._send_json(get_health_status())
            return

        if route == "/login":
            if not _is_auth_configured():
                self._render_login(
                    "Set ADMIN_PASSWORD (or ADMIN_PASSWORD_HASH) or API_KEY in the environment before starting.",
                    status_code=503,
                )
                return
            self._render_login()
            return

        if not self._is_authenticated():
            if route.startswith("/api/"):
                self._send_json({"error": "Authentication required."}, status_code=401)
            else:
                self.send_response(302)
                self.send_header("Location", "/login")
                self.end_headers()
            return

        if route == "/api/stats":
            self._send_json(get_sys_metrics())
        elif route == "/api/stress/stop":
            self._send_json(stop_cpu_stress())
        elif route == "/api/stress":
            secs_raw = params.get("seconds", ["60"])[0]
            workers_raw = params.get("workers", [""])[0]
            try:
                secs = int(secs_raw)
            except ValueError:
                secs = 60
            workers = int(workers_raw) if workers_raw.isdigit() else None
            self._send_json(trigger_cpu_stress(duration_sec=secs, workers=workers))
        else:
            self._send_html(STATUS_HTML)

    def do_POST(self):
        parsed = urlparse(self.path)
        route = parsed.path
        length = int(self.headers.get("Content-Length", "0") or "0")
        raw_body = self.rfile.read(min(length, 65536)).decode("utf-8", errors="replace")

        if route == "/login":
            client_ip = self._client_ip()
            allowed, wait_sec = _check_rate_limit(client_ip)
            if not allowed:
                self._render_login(f"Too many failed attempts. Try again in {wait_sec}s.", status_code=429)
                return

            if not _is_auth_configured():
                self._render_login("Admin authentication is not configured.", status_code=503)
                return

            content_type = self.headers.get("Content-Type", "")
            username = ""
            password = ""
            if "application/json" in content_type:
                try:
                    data = json.loads(raw_body)
                    username = str(data.get("username", ""))
                    password = str(data.get("password", ""))
                except Exception:
                    pass
            else:
                form = parse_qs(raw_body)
                username = form.get("username", [""])[0]
                password = form.get("password", [""])[0]

            if hmac.compare_digest(username, ADMIN_USER) and _verify_password(password):
                _clear_login_failures(client_ip)
                session_cookie = _create_session(ADMIN_USER)
                self.send_response(302)
                self.send_header("Location", "/")
                self.send_header(
                    "Set-Cookie",
                    f"telemetry_session={session_cookie}; HttpOnly; SameSite=Lax; Path=/; Max-Age={SESSION_TTL_SEC}",
                )
                self.end_headers()
            else:
                _record_login_failure(client_ip)
                self._render_login("Invalid admin username or password.", status_code=401)
            return

        if route == "/api/logout":
            cookies = _parse_cookies(self.headers.get("Cookie", ""))
            sess = cookies.get("telemetry_session")
            if sess:
                with auth_lock:
                    active_sessions.pop(sess, None)
            self._send_json(
                {"status": "logged_out"},
                status_code=200,
                extra_headers={"Set-Cookie": "telemetry_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"},
            )
            return

        self._send_json({"error": "Not found."}, status_code=404)

    def log_message(self, format, *args):
        pass


def main():
    if not _is_auth_configured():
        print("[!] WARNING: No ADMIN_PASSWORD, ADMIN_PASSWORD_HASH, or API_KEY set in environment.")
        print("[!] Dashboard and /api/* routes will reject requests until credentials are provided.")
    with ThreadingServer(("", PORT), ServerHandler) as httpd:
        print(f"[*] Dashboard running on http://0.0.0.0:{PORT} (local: http://localhost:{PORT})")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            stop_cpu_stress()
            print("\n[-] Server stopped.")


if __name__ == "__main__":
    main()