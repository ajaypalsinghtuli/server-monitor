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


LOGIN_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Sign In — Server Telemetry</title>
    <script>
        (function () {
            try {
                if (localStorage.getItem('telemetry-theme') === 'light') {
                    document.documentElement.classList.add('light-mode');
                }
            } catch (e) {}
        })();
    </script>
    <style>
        :root {
            --bg: #090d16;
            --surface: #0f1623;
            --surface-raised: #151d2e;
            --text: #f1f5f9;
            --text-secondary: #94a3b8;
            --text-muted: #64748b;
            --accent: #38bdf8;
            --accent-hover: #0ea5e9;
            --accent-soft: rgba(56, 189, 248, 0.14);
            --border: rgba(148, 163, 184, 0.14);
            --border-strong: rgba(148, 163, 184, 0.28);
            --danger: #f87171;
            --danger-soft: rgba(248, 113, 113, 0.12);
            --danger-border: rgba(248, 113, 113, 0.35);
            --shadow: 0 24px 64px -16px rgba(0, 0, 0, 0.65);
            --font-sans: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
            --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
        }
        .light-mode {
            --bg: #f1f5f9;
            --surface: #ffffff;
            --surface-raised: #f8fafc;
            --text: #0f172a;
            --text-secondary: #475569;
            --text-muted: #64748b;
            --accent: #0284c7;
            --accent-hover: #0369a1;
            --accent-soft: rgba(2, 132, 199, 0.1);
            --border: rgba(15, 23, 42, 0.1);
            --border-strong: rgba(15, 23, 42, 0.2);
            --danger: #dc2626;
            --danger-soft: rgba(220, 38, 38, 0.08);
            --danger-border: rgba(220, 38, 38, 0.3);
            --shadow: 0 20px 50px -20px rgba(15, 23, 42, 0.18);
        }
        *, *::before, *::after { box-sizing: border-box; }
        body {
            font-family: var(--font-sans);
            background-color: var(--bg);
            background-image:
                radial-gradient(600px circle at 20% 15%, var(--accent-soft), transparent 55%),
                radial-gradient(500px circle at 85% 85%, rgba(52, 211, 153, 0.08), transparent 55%);
            color: var(--text);
            margin: 0;
            min-height: 100vh;
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: center;
            padding: 24px;
            -webkit-font-smoothing: antialiased;
        }
        .card {
            width: 100%;
            max-width: 416px;
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: 16px;
            padding: 32px;
            box-shadow: var(--shadow);
        }
        .brand {
            display: flex;
            align-items: center;
            gap: 12px;
            margin-bottom: 20px;
        }
        .brand-icon {
            width: 40px;
            height: 40px;
            border-radius: 10px;
            background: linear-gradient(135deg, #0ea5e9, #2563eb);
            display: flex;
            align-items: center;
            justify-content: center;
            color: #ffffff;
            flex-shrink: 0;
            box-shadow: 0 8px 20px -6px rgba(14, 165, 233, 0.55);
        }
        .brand-title {
            font-size: 1.05rem;
            font-weight: 700;
            letter-spacing: -0.015em;
            line-height: 1.2;
        }
        .brand-sub {
            font-size: 0.78rem;
            color: var(--text-muted);
            margin-top: 2px;
        }
        h1 {
            margin: 0 0 6px 0;
            font-size: 1.35rem;
            font-weight: 700;
            letter-spacing: -0.02em;
        }
        .sub {
            color: var(--text-secondary);
            font-size: 0.875rem;
            line-height: 1.5;
            margin: 0 0 24px 0;
        }
        .err {
            display: flex;
            align-items: flex-start;
            gap: 10px;
            background: var(--danger-soft);
            border: 1px solid var(--danger-border);
            color: var(--danger);
            padding: 12px 14px;
            border-radius: 10px;
            font-size: 0.84rem;
            line-height: 1.45;
            margin-bottom: 20px;
        }
        .field { margin-bottom: 16px; }
        label {
            display: block;
            font-size: 0.78rem;
            font-weight: 600;
            color: var(--text-secondary);
            margin-bottom: 7px;
            letter-spacing: 0.01em;
        }
        .input-wrap {
            position: relative;
            display: flex;
            align-items: center;
        }
        input {
            width: 100%;
            background: var(--surface-raised);
            color: var(--text);
            border: 1px solid var(--border-strong);
            padding: 11px 14px;
            border-radius: 10px;
            font-size: 0.925rem;
            font-family: var(--font-sans);
            outline: none;
            transition: border-color 0.15s ease, box-shadow 0.15s ease, background 0.15s ease;
        }
        input.has-toggle { padding-right: 42px; }
        input:hover { border-color: var(--accent); }
        input:focus {
            border-color: var(--accent);
            box-shadow: 0 0 0 3px var(--accent-soft);
        }
        .toggle-pw {
            position: absolute;
            right: 8px;
            width: 30px;
            height: 30px;
            border-radius: 7px;
            border: none;
            background: transparent;
            color: var(--text-muted);
            cursor: pointer;
            display: inline-flex;
            align-items: center;
            justify-content: center;
            padding: 0;
            transition: color 0.15s ease, background 0.15s ease;
        }
        .toggle-pw:hover {
            color: var(--text);
            background: var(--accent-soft);
        }
        .submit-btn {
            width: 100%;
            margin-top: 8px;
            background: linear-gradient(135deg, #0ea5e9, #0284c7);
            color: #ffffff;
            border: none;
            padding: 12px 16px;
            border-radius: 10px;
            font-size: 0.925rem;
            font-weight: 600;
            font-family: var(--font-sans);
            cursor: pointer;
            display: inline-flex;
            align-items: center;
            justify-content: center;
            gap: 8px;
            transition: transform 0.1s ease, filter 0.15s ease, box-shadow 0.15s ease;
            box-shadow: 0 10px 24px -10px rgba(2, 132, 199, 0.7);
        }
        .submit-btn:hover:not(:disabled) { filter: brightness(1.08); }
        .submit-btn:active:not(:disabled) { transform: translateY(1px); }
        .submit-btn:disabled { opacity: 0.7; cursor: not-allowed; }
        .meta {
            margin-top: 20px;
            display: flex;
            align-items: center;
            justify-content: center;
            gap: 6px;
            font-size: 0.76rem;
            color: var(--text-muted);
            font-family: var(--font-mono);
        }
        @keyframes spin { to { transform: rotate(360deg); } }
        .spinner {
            width: 15px;
            height: 15px;
            border: 2px solid rgba(255, 255, 255, 0.35);
            border-top-color: #ffffff;
            border-radius: 50%;
            animation: spin 0.7s linear infinite;
            display: none;
        }
    </style>
</head>
<body>
    <main class="card">
        <div class="brand">
            <div class="brand-icon" aria-hidden="true">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
                    <path d="M22 12h-4l-3 9L9 3l-3 9H2"/>
                </svg>
            </div>
            <div>
                <div class="brand-title">Server Telemetry</div>
                <div class="brand-sub">System Observability &amp; Control</div>
            </div>
        </div>

        <h1>Sign in</h1>
        <p class="sub">Enter your administrator credentials to view live host metrics and run diagnostics.</p>

        __ERROR_BLOCK__

        <form method="POST" action="/login" id="login-form">
            <div class="field">
                <label for="username">Admin Username</label>
                <input id="username" name="username" type="text" autocomplete="username" placeholder="admin" autofocus required>
            </div>
            <div class="field">
                <label for="password">Admin Password</label>
                <div class="input-wrap">
                    <input id="password" name="password" type="password" class="has-toggle" autocomplete="current-password" placeholder="Enter password" required>
                    <button type="button" class="toggle-pw" id="pw-toggle" aria-label="Show password" title="Show password">
                        <svg id="eye-icon" width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                            <path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"/>
                            <circle cx="12" cy="12" r="3"/>
                        </svg>
                    </button>
                </div>
            </div>
            <button type="submit" class="submit-btn" id="submit-btn">
                <span class="spinner" id="btn-spinner" aria-hidden="true"></span>
                <span id="btn-label">Sign in to Dashboard</span>
            </button>
        </form>
    </main>

    <div class="meta">
        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <rect width="18" height="11" x="3" y="11" rx="2" ry="2"/>
            <path d="M7 11V7a5 5 0 0 1 10 0v4"/>
        </svg>
        <span>HttpOnly signed session • Rate-limited</span>
    </div>

    <script>
        (function () {
            const pwInput = document.getElementById('password');
            const toggle = document.getElementById('pw-toggle');
            const icon = document.getElementById('eye-icon');
            const form = document.getElementById('login-form');
            const btn = document.getElementById('submit-btn');
            const spinner = document.getElementById('btn-spinner');
            const label = document.getElementById('btn-label');

            toggle.addEventListener('click', function () {
                const isHidden = pwInput.type === 'password';
                pwInput.type = isHidden ? 'text' : 'password';
                toggle.setAttribute('aria-label', isHidden ? 'Hide password' : 'Show password');
                toggle.setAttribute('title', isHidden ? 'Hide password' : 'Show password');
                icon.innerHTML = isHidden
                    ? '<path d="M9.88 9.88a3 3 0 1 0 4.24 4.24"/><path d="M10.73 5.08A10.43 10.43 0 0 1 12 5c7 0 10 7 10 7a13.16 13.16 0 0 1-1.67 2.68"/><path d="M6.61 6.61A13.526 13.526 0 0 0 2 12s3 7 10 7a9.74 9.74 0 0 0 5.39-1.61"/><line x1="2" x2="22" y1="2" y2="22"/>'
                    : '<path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/>';
            });

            form.addEventListener('submit', function () {
                btn.disabled = true;
                spinner.style.display = 'inline-block';
                label.textContent = 'Signing in...';
            });
        })();
    </script>
</body>
</html>
"""


STATUS_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Linux Server Telemetry &amp; Stress Dashboard</title>
    <script>
        (function () {
            try {
                if (localStorage.getItem('telemetry-theme') === 'light') {
                    document.documentElement.classList.add('light-mode');
                }
            } catch (e) {}
        })();
    </script>
    <style>
        :root {
            --bg: #090d16;
            --topbar-bg: rgba(9, 13, 22, 0.82);
            --surface: #0f1623;
            --surface-raised: #151d2e;
            --surface-hover: #1b2538;
            --text: #f1f5f9;
            --text-secondary: #94a3b8;
            --text-muted: #64748b;
            --accent: #38bdf8;
            --accent-strong: #0ea5e9;
            --accent-soft: rgba(56, 189, 248, 0.14);
            --border: rgba(148, 163, 184, 0.13);
            --border-strong: rgba(148, 163, 184, 0.24);
            --ok: #34d399;
            --ok-soft: rgba(52, 211, 153, 0.13);
            --warn: #fbbf24;
            --warn-soft: rgba(251, 191, 36, 0.14);
            --danger: #f87171;
            --danger-soft: rgba(248, 113, 113, 0.13);
            --danger-border: rgba(248, 113, 113, 0.42);
            --shadow-sm: 0 1px 2px rgba(0, 0, 0, 0.25);
            --shadow-md: 0 12px 32px -12px rgba(0, 0, 0, 0.55);
            --radius: 14px;
            --radius-sm: 9px;
            --font-sans: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
            --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
        }
        .light-mode {
            --bg: #f4f6fa;
            --topbar-bg: rgba(244, 246, 250, 0.85);
            --surface: #ffffff;
            --surface-raised: #f8fafc;
            --surface-hover: #eef2f7;
            --text: #0f172a;
            --text-secondary: #475569;
            --text-muted: #64748b;
            --accent: #0284c7;
            --accent-strong: #0369a1;
            --accent-soft: rgba(2, 132, 199, 0.1);
            --border: rgba(15, 23, 42, 0.09);
            --border-strong: rgba(15, 23, 42, 0.18);
            --ok: #059669;
            --ok-soft: rgba(5, 150, 105, 0.1);
            --warn: #d97706;
            --warn-soft: rgba(217, 119, 6, 0.11);
            --danger: #dc2626;
            --danger-soft: rgba(220, 38, 38, 0.09);
            --danger-border: rgba(220, 38, 38, 0.35);
            --shadow-sm: 0 1px 2px rgba(15, 23, 42, 0.05);
            --shadow-md: 0 10px 28px -12px rgba(15, 23, 42, 0.14);
        }
        *, *::before, *::after { box-sizing: border-box; }
        html { scroll-behavior: smooth; }
        body {
            font-family: var(--font-sans);
            background: var(--bg);
            color: var(--text);
            margin: 0;
            min-height: 100vh;
            -webkit-font-smoothing: antialiased;
            transition: background 0.2s ease, color 0.2s ease;
        }
        .mono {
            font-family: var(--font-mono);
            font-variant-numeric: tabular-nums;
        }

        /* Sticky Header */
        .topbar {
            position: sticky;
            top: 0;
            z-index: 40;
            background: var(--topbar-bg);
            backdrop-filter: blur(14px);
            -webkit-backdrop-filter: blur(14px);
            border-bottom: 1px solid var(--border);
        }
        .topbar-inner {
            max-width: 1320px;
            margin: 0 auto;
            padding: 12px 24px;
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            justify-content: space-between;
            gap: 14px;
        }
        .brand {
            display: flex;
            align-items: center;
            gap: 12px;
            min-width: 0;
        }
        .brand-mark {
            width: 36px;
            height: 36px;
            border-radius: 10px;
            background: linear-gradient(135deg, #0ea5e9, #2563eb);
            color: #ffffff;
            display: flex;
            align-items: center;
            justify-content: center;
            flex-shrink: 0;
            box-shadow: 0 6px 18px -6px rgba(14, 165, 233, 0.6);
        }
        .brand-text { min-width: 0; }
        .title-row {
            display: flex;
            align-items: center;
            gap: 10px;
            flex-wrap: wrap;
        }
        .host-title {
            margin: 0;
            font-size: 1.05rem;
            font-weight: 700;
            letter-spacing: -0.02em;
            white-space: nowrap;
        }
        .host-sub {
            font-size: 0.76rem;
            color: var(--text-muted);
            margin-top: 2px;
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
            max-width: 620px;
        }
        .pill {
            display: inline-flex;
            align-items: center;
            gap: 6px;
            padding: 3px 9px;
            border-radius: 999px;
            font-size: 0.72rem;
            font-weight: 600;
            letter-spacing: 0.01em;
            border: 1px solid transparent;
            white-space: nowrap;
        }
        .pill-ok { background: var(--ok-soft); color: var(--ok); }
        .pill-warn { background: var(--warn-soft); color: var(--warn); }
        .pill-danger { background: var(--danger-soft); color: var(--danger); }
        .pill-muted { background: var(--surface-raised); color: var(--text-secondary); border-color: var(--border); }
        .pill-accent { background: var(--accent-soft); color: var(--accent); }
        .dot {
            width: 7px;
            height: 7px;
            border-radius: 50%;
            background: currentColor;
            flex-shrink: 0;
        }
        @keyframes pulse-ring {
            0% { box-shadow: 0 0 0 0 rgba(52, 211, 153, 0.55); }
            70% { box-shadow: 0 0 0 6px rgba(52, 211, 153, 0); }
            100% { box-shadow: 0 0 0 0 rgba(52, 211, 153, 0); }
        }
        .dot-live { animation: pulse-ring 2s infinite; }

        .topbar-actions {
            display: flex;
            align-items: center;
            gap: 8px;
            flex-wrap: wrap;
        }
        .btn, .select-ctrl {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            gap: 6px;
            height: 34px;
            padding: 0 12px;
            border-radius: var(--radius-sm);
            border: 1px solid var(--border-strong);
            background: var(--surface);
            color: var(--text);
            font-family: var(--font-sans);
            font-size: 0.8rem;
            font-weight: 500;
            cursor: pointer;
            transition: background 0.15s ease, border-color 0.15s ease, color 0.15s ease, opacity 0.15s ease;
            white-space: nowrap;
        }
        .select-ctrl { padding: 0 10px; }
        .btn:hover:not(:disabled), .select-ctrl:hover {
            background: var(--surface-hover);
            border-color: var(--accent);
        }
        .btn:focus-visible, .select-ctrl:focus-visible, input:focus-visible {
            outline: none;
            border-color: var(--accent);
            box-shadow: 0 0 0 3px var(--accent-soft);
        }
        .btn:disabled { opacity: 0.45; cursor: not-allowed; }
        .btn-icon { width: 34px; padding: 0; }
        .btn-primary {
            background: var(--accent-strong);
            border-color: var(--accent-strong);
            color: #ffffff;
        }
        .btn-primary:hover:not(:disabled) {
            background: #0284c7;
            border-color: #0284c7;
            color: #ffffff;
        }
        .btn-danger {
            background: #dc2626;
            border-color: #dc2626;
            color: #ffffff;
        }
        .btn-danger:hover:not(:disabled) {
            background: #b91c1c;
            border-color: #b91c1c;
            color: #ffffff;
        }

        /* Layout Container */
        .container {
            max-width: 1320px;
            margin: 0 auto;
            padding: 20px 24px 48px;
            display: flex;
            flex-direction: column;
            gap: 18px;
        }

        /* Alert Banner */
        .alert-banner {
            display: none;
            align-items: center;
            flex-wrap: wrap;
            gap: 10px;
            padding: 12px 16px;
            border-radius: var(--radius);
            background: var(--danger-soft);
            border: 1px solid var(--danger-border);
            color: var(--danger);
            font-size: 0.84rem;
        }
        .alert-banner.visible { display: flex; }
        .alert-banner strong { font-weight: 700; display: inline-flex; align-items: center; gap: 6px; }
        .alert-chips { display: flex; flex-wrap: wrap; gap: 6px; }
        .alert-chip {
            padding: 2px 9px;
            border-radius: 999px;
            background: rgba(248, 113, 113, 0.16);
            font-family: var(--font-mono);
            font-size: 0.76rem;
            font-weight: 600;
            font-variant-numeric: tabular-nums;
        }

        /* Cards */
        .card {
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: var(--radius);
            padding: 18px 20px;
            box-shadow: var(--shadow-sm);
            transition: border-color 0.2s ease, box-shadow 0.2s ease;
        }
        .card.alert-card {
            border-color: var(--danger-border);
            box-shadow: 0 0 0 1px var(--danger-border), var(--shadow-sm);
        }
        .card-header {
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            justify-content: space-between;
            gap: 10px;
            margin-bottom: 14px;
        }
        .card-title {
            margin: 0;
            font-size: 0.82rem;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.055em;
            color: var(--text-secondary);
            display: inline-flex;
            align-items: center;
            gap: 8px;
        }
        .card-title svg { color: var(--accent); flex-shrink: 0; }

        /* KPI Grid */
        .kpi-grid {
            display: grid;
            grid-template-columns: repeat(4, minmax(0, 1fr));
            gap: 14px;
        }
        .kpi-card {
            display: flex;
            flex-direction: column;
            justify-content: space-between;
            gap: 10px;
        }
        .kpi-top {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 8px;
        }
        .kpi-label {
            font-size: 0.78rem;
            font-weight: 600;
            color: var(--text-secondary);
            letter-spacing: 0.02em;
        }
        .kpi-icon {
            width: 30px;
            height: 30px;
            border-radius: 8px;
            background: var(--accent-soft);
            color: var(--accent);
            display: inline-flex;
            align-items: center;
            justify-content: center;
            flex-shrink: 0;
        }
        .kpi-value {
            font-size: 1.55rem;
            font-weight: 700;
            letter-spacing: -0.025em;
            line-height: 1.15;
            font-family: var(--font-mono);
            font-variant-numeric: tabular-nums;
        }
        .kpi-sub {
            font-size: 0.78rem;
            color: var(--text-muted);
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            justify-content: space-between;
            gap: 6px;
        }
        .progress {
            width: 100%;
            height: 7px;
            border-radius: 999px;
            background: var(--surface-raised);
            overflow: hidden;
            border: 1px solid var(--border);
        }
        .progress-fill {
            height: 100%;
            width: 0%;
            border-radius: 999px;
            background: linear-gradient(90deg, #0ea5e9, #38bdf8);
            transition: width 0.4s cubic-bezier(0.22, 1, 0.36, 1), background 0.25s ease;
        }
        .progress-fill.warn { background: linear-gradient(90deg, #f59e0b, #fbbf24); }
        .progress-fill.danger { background: linear-gradient(90deg, #ef4444, #f87171); }
        .progress-fill.ok { background: linear-gradient(90deg, #10b981, #34d399); }

        /* Trends Grid */
        .threshold-row {
            display: flex;
            flex-wrap: wrap;
            gap: 8px;
            align-items: center;
        }
        .th-chip {
            display: inline-flex;
            align-items: center;
            gap: 6px;
            background: var(--surface-raised);
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 4px 8px;
            font-size: 0.76rem;
            color: var(--text-secondary);
        }
        .input-sm {
            background: var(--surface);
            color: var(--text);
            border: 1px solid var(--border-strong);
            padding: 4px 7px;
            border-radius: 6px;
            font-size: 0.78rem;
            font-family: var(--font-mono);
            font-variant-numeric: tabular-nums;
            width: 66px;
        }
        .input-md {
            background: var(--surface-raised);
            color: var(--text);
            border: 1px solid var(--border-strong);
            height: 34px;
            padding: 0 10px;
            border-radius: var(--radius-sm);
            font-size: 0.8rem;
            font-family: var(--font-mono);
            font-variant-numeric: tabular-nums;
            width: 96px;
        }
        .search-input {
            background: var(--surface-raised);
            color: var(--text);
            border: 1px solid var(--border-strong);
            height: 34px;
            padding: 0 12px 0 34px;
            border-radius: var(--radius-sm);
            font-size: 0.82rem;
            font-family: var(--font-sans);
            min-width: 240px;
            transition: border-color 0.15s ease, box-shadow 0.15s ease;
        }
        .search-wrap { position: relative; display: inline-flex; align-items: center; }
        .search-wrap svg {
            position: absolute;
            left: 10px;
            color: var(--text-muted);
            pointer-events: none;
        }
        .trends-grid {
            display: grid;
            grid-template-columns: repeat(3, minmax(0, 1fr));
            gap: 14px;
        }
        .chart-box {
            background: var(--surface-raised);
            border: 1px solid var(--border);
            border-radius: 11px;
            padding: 12px 14px 10px;
        }
        .chart-meta {
            display: flex;
            align-items: baseline;
            justify-content: space-between;
            gap: 8px;
            margin-bottom: 6px;
        }
        .chart-name { font-size: 0.78rem; font-weight: 600; color: var(--text-secondary); }
        .chart-stat { font-size: 0.82rem; font-weight: 700; font-family: var(--font-mono); font-variant-numeric: tabular-nums; }
        .chart-sub { font-size: 0.7rem; color: var(--text-muted); font-family: var(--font-mono); margin-top: 4px; display: flex; justify-content: space-between; }
        .sparkline { width: 100%; height: 68px; display: block; }

        /* Two-column Ops Grid */
        .split-grid {
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 18px;
        }

        /* Metadata & Sensor Sub-cards */
        .meta-grid {
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 10px;
        }
        .meta-tile {
            background: var(--surface-raised);
            border: 1px solid var(--border);
            border-radius: 10px;
            padding: 11px 12px;
            display: flex;
            flex-direction: column;
            gap: 4px;
            min-width: 0;
        }
        .meta-tile.full { grid-column: 1 / -1; }
        .meta-label {
            font-size: 0.7rem;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            color: var(--text-muted);
            font-weight: 600;
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 8px;
        }
        .meta-val {
            font-size: 0.84rem;
            font-weight: 600;
            word-break: break-word;
            line-height: 1.35;
        }
        .copy-btn {
            border: none;
            background: transparent;
            color: var(--text-muted);
            cursor: pointer;
            padding: 2px 5px;
            border-radius: 5px;
            display: inline-flex;
            align-items: center;
            gap: 4px;
            font-size: 0.7rem;
            font-family: var(--font-sans);
            transition: color 0.15s ease, background 0.15s ease;
        }
        .copy-btn:hover { color: var(--accent); background: var(--accent-soft); }

        .sensor-grid {
            display: grid;
            grid-template-columns: repeat(auto-fill, minmax(185px, 1fr));
            gap: 10px;
        }
        .sensor-tile {
            background: var(--surface-raised);
            border: 1px solid var(--border);
            border-radius: 10px;
            padding: 11px 12px;
            display: flex;
            flex-direction: column;
            gap: 7px;
        }
        .sensor-head {
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 8px;
            font-size: 0.75rem;
            color: var(--text-muted);
        }
        .sensor-val {
            font-size: 1.05rem;
            font-weight: 700;
            font-family: var(--font-mono);
            font-variant-numeric: tabular-nums;
        }

        /* CPU Cores */
        .stress-controls {
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            gap: 8px;
        }
        .control-label {
            display: inline-flex;
            align-items: center;
            gap: 6px;
            font-size: 0.75rem;
            color: var(--text-muted);
        }
        .cores-grid {
            display: grid;
            grid-template-columns: repeat(auto-fill, minmax(136px, 1fr));
            gap: 10px;
        }
        .core-tile {
            background: var(--surface-raised);
            border: 1px solid var(--border);
            border-radius: 10px;
            padding: 10px 12px;
            display: flex;
            flex-direction: column;
            gap: 7px;
            transition: border-color 0.2s ease;
        }
        .core-tile.hot { border-color: var(--danger-border); }
        .core-head {
            display: flex;
            justify-content: space-between;
            align-items: center;
            font-size: 0.78rem;
            font-family: var(--font-mono);
            font-variant-numeric: tabular-nums;
        }
        .core-name { font-weight: 600; color: var(--text-secondary); }
        .core-pct { font-weight: 700; }

        /* GPU */
        .gpu-grid {
            display: grid;
            grid-template-columns: repeat(auto-fill, minmax(260px, 1fr));
            gap: 12px;
        }
        .gpu-tile {
            background: var(--surface-raised);
            border: 1px solid var(--border);
            border-radius: 10px;
            padding: 14px;
            display: flex;
            flex-direction: column;
            gap: 8px;
        }
        .gpu-name { font-size: 0.88rem; font-weight: 600; }

        /* Tables */
        .table-wrap {
            width: 100%;
            overflow-x: auto;
            border: 1px solid var(--border);
            border-radius: 10px;
        }
        table {
            width: 100%;
            border-collapse: collapse;
            font-size: 0.82rem;
            min-width: 560px;
        }
        thead { background: var(--surface-raised); }
        th {
            text-align: left;
            padding: 10px 14px;
            font-size: 0.72rem;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: 0.055em;
            color: var(--text-muted);
            border-bottom: 1px solid var(--border);
            white-space: nowrap;
        }
        th.sortable { cursor: pointer; user-select: none; }
        th.sortable:hover { color: var(--text); }
        .sort-ind { margin-left: 4px; opacity: 0.75; }
        td {
            padding: 10px 14px;
            border-bottom: 1px solid var(--border);
            vertical-align: middle;
        }
        tbody tr:last-child td { border-bottom: none; }
        tbody tr:hover { background: var(--surface-hover); }
        .empty-row {
            text-align: center;
            color: var(--text-muted);
            padding: 22px 14px;
            font-size: 0.83rem;
        }
        .mem-cell {
            display: flex;
            align-items: center;
            gap: 10px;
            min-width: 180px;
        }
        .mem-bar {
            flex: 1;
            max-width: 110px;
            height: 6px;
            border-radius: 999px;
            background: var(--surface-raised);
            overflow: hidden;
        }
        .mem-bar-fill {
            height: 100%;
            background: var(--accent);
            border-radius: 999px;
        }

        /* Empty Box */
        .empty-box {
            background: var(--surface-raised);
            border: 1px dashed var(--border-strong);
            border-radius: 10px;
            padding: 18px;
            text-align: center;
            font-size: 0.82rem;
            color: var(--text-muted);
            grid-column: 1 / -1;
        }

        /* Semantic text colors */
        .text-ok { color: var(--ok); }
        .text-warn { color: var(--warn); }
        .text-danger { color: var(--danger); }
        .text-muted { color: var(--text-muted); }

        /* Footer */
        .footer {
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            justify-content: space-between;
            gap: 10px;
            padding: 8px 4px 0;
            font-size: 0.76rem;
            color: var(--text-muted);
        }
        .footer a { color: var(--accent); text-decoration: none; }
        .footer a:hover { text-decoration: underline; }
        .kbd {
            display: inline-block;
            padding: 1px 6px;
            border-radius: 5px;
            border: 1px solid var(--border-strong);
            background: var(--surface-raised);
            font-family: var(--font-mono);
            font-size: 0.7rem;
            color: var(--text-secondary);
        }

        /* Toasts */
        .toast-container {
            position: fixed;
            right: 20px;
            bottom: 20px;
            z-index: 100;
            display: flex;
            flex-direction: column;
            gap: 8px;
            max-width: 360px;
            pointer-events: none;
        }
        .toast {
            pointer-events: auto;
            display: flex;
            align-items: flex-start;
            gap: 10px;
            padding: 12px 14px;
            border-radius: 10px;
            background: var(--surface-raised);
            color: var(--text);
            border: 1px solid var(--border-strong);
            box-shadow: var(--shadow-md);
            font-size: 0.82rem;
            line-height: 1.4;
            animation: toast-in 0.2s ease-out;
        }
        .toast.ok { border-left: 3px solid var(--ok); }
        .toast.warn { border-left: 3px solid var(--warn); }
        .toast.danger { border-left: 3px solid var(--danger); }
        .toast.info { border-left: 3px solid var(--accent); }
        @keyframes toast-in {
            from { opacity: 0; transform: translateY(8px); }
            to { opacity: 1; transform: translateY(0); }
        }

        /* Responsive */
        @media (max-width: 1080px) {
            .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
            .trends-grid { grid-template-columns: 1fr; }
            .split-grid { grid-template-columns: 1fr; }
        }
        @media (max-width: 640px) {
            .topbar-inner { padding: 12px 16px; }
            .container { padding: 14px 16px 36px; gap: 14px; }
            .kpi-grid { grid-template-columns: 1fr; }
            .meta-grid { grid-template-columns: 1fr; }
            .search-input { min-width: 0; width: 100%; }
            .host-sub { max-width: 240px; }
        }
        @media (prefers-reduced-motion: reduce) {
            *, *::before, *::after {
                animation-duration: 0.01ms !important;
                transition-duration: 0.01ms !important;
            }
        }
    </style>
</head>
<body>
    <header class="topbar">
        <div class="topbar-inner">
            <div class="brand">
                <div class="brand-mark" aria-hidden="true">
                    <svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
                        <path d="M22 12h-4l-3 9L9 3l-3 9H2"/>
                    </svg>
                </div>
                <div class="brand-text">
                    <div class="title-row">
                        <h1 class="host-title" id="host-title">Server Telemetry</h1>
                        <span class="pill pill-ok" id="conn-pill"><span class="dot dot-live"></span><span id="conn-label">Connecting</span></span>
                        <span class="pill pill-muted" id="stress-badge">Stress: Idle</span>
                    </div>
                    <div class="host-sub mono" id="ip-info">Loading host metadata...</div>
                </div>
            </div>

            <div class="topbar-actions">
                <select id="poll-select" class="select-ctrl mono" title="Polling interval" aria-label="Polling interval">
                    <option value="1000">1s</option>
                    <option value="2000" selected>2s</option>
                    <option value="5000">5s</option>
                    <option value="10000">10s</option>
                </select>
                <button class="btn" id="pause-btn" onclick="togglePause()" title="Pause or resume polling (Space)">
                    <svg id="pause-icon" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
                        <rect width="4" height="16" x="6" y="4" rx="1"/><rect width="4" height="16" x="14" y="4" rx="1"/>
                    </svg>
                    <span id="pause-label">Pause</span>
                </button>
                <button class="btn btn-icon" id="theme-btn" onclick="toggleTheme()" title="Toggle color theme (T)" aria-label="Toggle color theme">
                    <svg id="theme-icon" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                        <circle cx="12" cy="12" r="4"/>
                        <path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/>
                    </svg>
                </button>
                <button class="btn" onclick="logoutAdmin()" title="Sign out">
                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                        <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/>
                        <polyline points="16 17 21 12 16 7"/>
                        <line x1="21" x2="9" y1="12" y2="12"/>
                    </svg>
                    <span>Sign Out</span>
                </button>
            </div>
        </div>
    </header>

    <main class="container">
        <div id="alert-banner" class="alert-banner" role="alert"></div>

        <!-- Executive KPI Strip -->
        <section class="kpi-grid" aria-label="Key metrics">
            <div class="card kpi-card" id="ram-card">
                <div class="kpi-top">
                    <span class="kpi-label">Memory (RAM)</span>
                    <span class="kpi-icon" aria-hidden="true">
                        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                            <path d="M6 19v-3M10 19v-3M14 19v-3M18 19v-3M8 11V9M16 11V9M12 11V9"/>
                            <rect width="20" height="8" x="2" y="8" rx="2"/>
                        </svg>
                    </span>
                </div>
                <div id="ram-val" class="kpi-value">--%</div>
                <div class="progress"><div id="ram-bar" class="progress-fill"></div></div>
                <div class="kpi-sub">
                    <span id="ram-detail" class="mono">-- / -- MB</span>
                    <span id="ram-swap" class="mono">Swap: --</span>
                </div>
            </div>

            <div class="card kpi-card" id="load-card">
                <div class="kpi-top">
                    <span class="kpi-label">Load Average</span>
                    <span class="kpi-icon" aria-hidden="true">
                        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                            <rect width="16" height="16" x="4" y="4" rx="2"/>
                            <rect width="6" height="6" x="9" y="9" rx="1"/>
                            <path d="M15 2v2M15 20v2M2 15h2M2 9h2M20 15h2M20 9h2M9 2v2M9 20v2"/>
                        </svg>
                    </span>
                </div>
                <div id="cpu-val" class="kpi-value">0.00</div>
                <div id="load-pills" class="kpi-sub mono">
                    <span>1m / 5m / 15m</span>
                    <span class="pill pill-accent" id="net-agg">--</span>
                </div>
            </div>

            <div class="card kpi-card" id="disk-card">
                <div class="kpi-top">
                    <span class="kpi-label">Root Storage (/)</span>
                    <span class="kpi-icon" aria-hidden="true">
                        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                            <line x1="22" x2="2" y1="12" y2="12"/>
                            <path d="M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z"/>
                            <line x1="6" x2="6.01" y1="16" y2="16"/>
                            <line x1="10" x2="10.01" y1="16" y2="16"/>
                        </svg>
                    </span>
                </div>
                <div id="disk-val" class="kpi-value">-- GB</div>
                <div class="progress"><div id="disk-bar" class="progress-fill"></div></div>
                <div class="kpi-sub">
                    <span id="disk-sub" class="mono">of -- GB</span>
                    <span id="disk-io" class="mono">I/O: --</span>
                </div>
            </div>

            <div class="card kpi-card" id="home-card">
                <div class="kpi-top">
                    <span class="kpi-label" id="home-label">Home Storage</span>
                    <span class="kpi-icon" aria-hidden="true">
                        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                            <path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/>
                        </svg>
                    </span>
                </div>
                <div id="home-val" class="kpi-value">-- MB</div>
                <div class="kpi-sub">
                    <span id="home-sub" class="mono">Free capacity</span>
                    <a href="#thermal-card" id="peak-temp-pill" class="pill pill-muted" style="text-decoration:none;">Temp: N/A</a>
                </div>
            </div>
        </section>

        <!-- Live Trends & Threshold Controls -->
        <section class="card">
            <div class="card-header">
                <h2 class="card-title">
                    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="22 7 13.5 15.5 8.5 10.5 2 17"/><polyline points="16 7 22 7 22 13"/></svg>
                    Live Trends &amp; Alert Thresholds
                </h2>
                <div class="threshold-row">
                    <label class="th-chip">RAM % ≥ <input type="number" id="th-ram" class="input-sm" value="85" min="1" max="100"></label>
                    <label class="th-chip">Disk % ≥ <input type="number" id="th-disk" class="input-sm" value="90" min="1" max="100"></label>
                    <label class="th-chip">Load ≥ <input type="number" id="th-load" class="input-sm" value="4" min="0.1" step="0.5"></label>
                    <label class="th-chip">Temp °C ≥ <input type="number" id="th-temp" class="input-sm" value="80" min="1" max="130"></label>
                </div>
            </div>
            <div class="trends-grid">
                <div class="chart-box">
                    <div class="chart-meta">
                        <span class="chart-name">Memory Usage</span>
                        <span class="chart-stat" id="stat-ram">--%</span>
                    </div>
                    <svg id="spark-ram" class="sparkline" viewBox="0 0 320 68" preserveAspectRatio="none"></svg>
                    <div class="chart-sub"><span id="peak-ram">Peak: --</span><span>0 – 100%</span></div>
                </div>
                <div class="chart-box">
                    <div class="chart-meta">
                        <span class="chart-name">1m Load Average</span>
                        <span class="chart-stat" id="stat-load">--</span>
                    </div>
                    <svg id="spark-load" class="sparkline" viewBox="0 0 320 68" preserveAspectRatio="none"></svg>
                    <div class="chart-sub"><span id="peak-load">Peak: --</span><span>Auto scale</span></div>
                </div>
                <div class="chart-box">
                    <div class="chart-meta">
                        <span class="chart-name">Peak Temperature</span>
                        <span class="chart-stat" id="stat-temp">N/A</span>
                    </div>
                    <svg id="spark-temp" class="sparkline" viewBox="0 0 320 68" preserveAspectRatio="none"></svg>
                    <div class="chart-sub"><span id="peak-temp">Peak: --</span><span>°C</span></div>
                </div>
            </div>
        </section>

        <!-- Per-Core CPU & Stress Controls -->
        <section class="card">
            <div class="card-header">
                <h2 class="card-title">
                    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20v2M12 2v2M17 20v2M17 2v2M2 12h2M2 17h2M2 7h2M20 12h2M20 17h2M20 7h2M7 20v2M7 2v2"/><rect width="16" height="16" x="4" y="4" rx="2"/><rect width="6" height="6" x="9" y="9" rx="1"/></svg>
                    Per-Core CPU &amp; Stress Diagnostics
                </h2>
                <div class="stress-controls">
                    <label class="control-label">Duration
                        <input type="number" id="stress-secs" class="input-md" value="60" min="5" max="600" title="Duration in seconds">
                    </label>
                    <label class="control-label">Workers
                        <input type="number" id="stress-workers" class="input-md" placeholder="Auto" min="1" max="64" title="Worker processes (optional)">
                    </label>
                    <button class="btn btn-primary" id="stress-start-btn" onclick="runStressTest()">
                        <svg width="13" height="13" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><polygon points="6 3 20 12 6 21 6 3"/></svg>
                        <span>Start Stress</span>
                    </button>
                    <button class="btn btn-danger" id="stress-stop-btn" onclick="stopStressTest()" disabled>
                        <svg width="12" height="12" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><rect width="14" height="14" x="5" y="5" rx="2"/></svg>
                        <span>Stop</span>
                    </button>
                </div>
            </div>
            <div id="cpu-cores" class="cores-grid">
                <div class="empty-box">Calculating per-core CPU utilization...</div>
            </div>
        </section>

        <!-- Two-Column Ops Section: Server Metadata & Thermal/Power -->
        <div class="split-grid">
            <section class="card">
                <div class="card-header">
                    <h2 class="card-title">
                        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect width="20" height="8" x="2" y="2" rx="2" ry="2"/><rect width="20" height="8" x="2" y="14" rx="2" ry="2"/><line x1="6" x2="6.01" y1="6" y2="6"/><line x1="6" x2="6.01" y1="18" y2="18"/></svg>
                        Server &amp; Runtime Metadata
                    </h2>
                </div>
                <div id="server-info-grid" class="meta-grid">
                    <div class="empty-box">Loading server details...</div>
                </div>
            </section>

            <section class="card" id="thermal-card">
                <div class="card-header">
                    <h2 class="card-title">
                        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 4v10.54a4 4 0 1 1-4 0V4a2 2 0 0 1 4 0Z"/></svg>
                        Thermal &amp; Power Sensors
                    </h2>
                </div>
                <div id="thermal-power-container" class="sensor-grid">
                    <div class="empty-box">Checking thermal &amp; power sensors...</div>
                </div>
            </section>
        </div>

        <!-- GPU Telemetry -->
        <section class="card">
            <div class="card-header">
                <h2 class="card-title">
                    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect width="20" height="12" x="2" y="6" rx="2"/><path d="M6 12h.01M10 12h.01M14 12h.01M18 12h.01"/></svg>
                    GPU Telemetry
                </h2>
                <span class="pill pill-muted mono" id="gpu-source">source: --</span>
            </div>
            <div id="gpu-container" class="gpu-grid">
                <div class="empty-box">Detecting GPU devices...</div>
            </div>
        </section>

        <!-- Network Interfaces -->
        <section class="card">
            <div class="card-header">
                <h2 class="card-title">
                    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="16" y="16" width="6" height="6" rx="1"/><rect x="2" y="16" width="6" height="6" rx="1"/><rect x="9" y="2" width="6" height="6" rx="1"/><path d="M5 16v-3a1 1 0 0 1 1-1h12a1 1 0 0 1 1 1v3M12 12V8"/></svg>
                    Network Interfaces
                </h2>
                <span class="pill pill-muted mono" id="net-count">0 interfaces</span>
            </div>
            <div class="table-wrap">
                <table>
                    <thead>
                        <tr>
                            <th>Interface</th>
                            <th>Download (RX)</th>
                            <th>Upload (TX)</th>
                            <th>RX Err / Drop</th>
                            <th>TX Err / Drop</th>
                        </tr>
                    </thead>
                    <tbody id="net-table">
                        <tr><td colspan="5" class="empty-row">Loading network interfaces...</td></tr>
                    </tbody>
                </table>
            </div>
        </section>

        <!-- Docker Containers -->
        <section class="card">
            <div class="card-header">
                <h2 class="card-title">
                    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16Z"/><path d="m3.3 7 8.7 5 8.7-5M12 22V12"/></svg>
                    Docker Containers
                </h2>
                <span class="pill pill-muted mono" id="docker-summary">Checking Docker...</span>
            </div>
            <div class="table-wrap">
                <table>
                    <thead>
                        <tr>
                            <th>ID</th>
                            <th>Name</th>
                            <th>Image</th>
                            <th>State</th>
                            <th>CPU</th>
                            <th>Memory</th>
                        </tr>
                    </thead>
                    <tbody id="docker-table">
                        <tr><td colspan="6" class="empty-row">Loading containers...</td></tr>
                    </tbody>
                </table>
            </div>
        </section>

        <!-- Top Processes -->
        <section class="card">
            <div class="card-header">
                <h2 class="card-title">
                    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="8" x2="21" y1="6" y2="6"/><line x1="8" x2="21" y1="12" y2="12"/><line x1="8" x2="21" y1="18" y2="18"/><line x1="3" x2="3.01" y1="6" y2="6"/><line x1="3" x2="3.01" y1="12" y2="12"/><line x1="3" x2="3.01" y1="18" y2="18"/></svg>
                    Top Processes (RSS Memory)
                </h2>
                <div class="search-wrap">
                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                        <circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/>
                    </svg>
                    <input type="text" id="proc-filter" class="search-input" placeholder="Filter by PID or process name..." aria-label="Filter processes" oninput="renderProcesses()">
                </div>
            </div>
            <div class="table-wrap">
                <table>
                    <thead>
                        <tr>
                            <th class="sortable" onclick="sortProcesses('pid')">PID <span class="sort-ind" id="sort-pid"></span></th>
                            <th class="sortable" onclick="sortProcesses('name')">Command <span class="sort-ind" id="sort-name"></span></th>
                            <th class="sortable" onclick="sortProcesses('mem_mb')">Memory (RSS) <span class="sort-ind" id="sort-mem_mb">▼</span></th>
                        </tr>
                    </thead>
                    <tbody id="proc-table">
                        <tr><td colspan="3" class="empty-row">Loading active processes...</td></tr>
                    </tbody>
                </table>
            </div>
        </section>

        <footer class="footer">
            <div class="mono">Last updated: <span id="time">--</span> &bull; Interval: <span id="poll-mode">2s</span> &bull; <a href="/healthz" target="_blank" rel="noopener">/healthz</a></div>
            <div>Shortcuts: <span class="kbd">Space</span> Pause &nbsp;<span class="kbd">T</span> Theme</div>
        </footer>
    </main>

    <div class="toast-container" id="toasts" aria-live="polite" aria-atomic="true"></div>

    <script>
        let isPaused = false;
        let pollMs = 2000;
        let pollTimer = null;
        let latestProcesses = [];
        let latestMetrics = null;
        let procSort = { key: 'mem_mb', dir: 'desc' };
        let isOffline = false;
        const MAX_SAMPLES = 36;
        const history = { ram: [], load: [], temp: [] };

        function escapeHtml(str) {
            return String(str ?? '')
                .replace(/&/g, '&amp;')
                .replace(/</g, '&lt;')
                .replace(/>/g, '&gt;')
                .replace(/"/g, '&quot;');
        }

        function showToast(message, kind = 'info') {
            const wrap = document.getElementById('toasts');
            const el = document.createElement('div');
            el.className = `toast ${kind}`;
            el.textContent = message;
            wrap.appendChild(el);
            setTimeout(() => {
                el.style.opacity = '0';
                el.style.transition = 'opacity 0.2s ease';
                setTimeout(() => el.remove(), 220);
            }, 3400);
        }

        function copyText(text, label) {
            if (!text) return;
            if (navigator.clipboard && navigator.clipboard.writeText) {
                navigator.clipboard.writeText(text).then(
                    () => showToast(`Copied ${label} to clipboard`, 'ok'),
                    () => showToast('Copy failed — browser denied clipboard access', 'warn')
                );
            } else {
                showToast('Clipboard API unavailable on this origin', 'warn');
            }
        }

        function updateThemeIcon() {
            const isLight = document.documentElement.classList.contains('light-mode');
            const icon = document.getElementById('theme-icon');
            if (!icon) return;
            icon.innerHTML = isLight
                ? '<path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/>'
                : '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/>';
        }

        function toggleTheme() {
            const isLight = document.documentElement.classList.toggle('light-mode');
            try { localStorage.setItem('telemetry-theme', isLight ? 'light' : 'dark'); } catch (e) {}
            updateThemeIcon();
        }

        function setConnectionState(state) {
            const pill = document.getElementById('conn-pill');
            const label = document.getElementById('conn-label');
            if (state === 'live') {
                pill.className = 'pill pill-ok';
                pill.innerHTML = '<span class="dot dot-live"></span><span id="conn-label">Live</span>';
            } else if (state === 'paused') {
                pill.className = 'pill pill-warn';
                pill.innerHTML = '<span class="dot"></span><span id="conn-label">Paused</span>';
            } else {
                pill.className = 'pill pill-danger';
                pill.innerHTML = '<span class="dot"></span><span id="conn-label">Disconnected</span>';
            }
            if (label) label.textContent = state === 'live' ? 'Live' : (state === 'paused' ? 'Paused' : 'Disconnected');
        }

        function restartPolling() {
            if (pollTimer) clearInterval(pollTimer);
            if (!isPaused) {
                pollTimer = setInterval(updateDashboard, pollMs);
            }
        }

        function togglePause() {
            isPaused = !isPaused;
            document.getElementById('pause-label').textContent = isPaused ? 'Resume' : 'Pause';
            document.getElementById('pause-icon').innerHTML = isPaused
                ? '<polygon points="6 3 20 12 6 21 6 3" fill="currentColor" stroke="none"/>'
                : '<rect width="4" height="16" x="6" y="4" rx="1"/><rect width="4" height="16" x="14" y="4" rx="1"/>';
            document.getElementById('poll-mode').textContent = isPaused ? 'Paused' : `${pollMs / 1000}s`;
            setConnectionState(isPaused ? 'paused' : (isOffline ? 'offline' : 'live'));
            restartPolling();
            if (!isPaused) updateDashboard();
        }

        async function logoutAdmin() {
            try { await fetch('/api/logout', { method: 'POST' }); } catch (err) {}
            window.location.href = '/login';
        }

        function loadThresholds() {
            try {
                const raw = localStorage.getItem('telemetry-thresholds');
                if (!raw) return;
                const saved = JSON.parse(raw);
                if (saved.ram) document.getElementById('th-ram').value = saved.ram;
                if (saved.disk) document.getElementById('th-disk').value = saved.disk;
                if (saved.load) document.getElementById('th-load').value = saved.load;
                if (saved.temp) document.getElementById('th-temp').value = saved.temp;
            } catch (e) {}
        }

        function saveThresholds() {
            try {
                localStorage.setItem('telemetry-thresholds', JSON.stringify({
                    ram: document.getElementById('th-ram').value,
                    disk: document.getElementById('th-disk').value,
                    load: document.getElementById('th-load').value,
                    temp: document.getElementById('th-temp').value
                }));
            } catch (e) {}
        }

        function getBarLevelClass(val, threshold) {
            if (val >= threshold) return 'danger';
            if (val >= threshold * 0.82) return 'warn';
            return '';
        }

        function pushSample(arr, val) {
            if (typeof val !== 'number' || !Number.isFinite(val)) return;
            arr.push(val);
            if (arr.length > MAX_SAMPLES) arr.shift();
        }

        function renderSparkline(svgId, series, opts = {}) {
            const svg = document.getElementById(svgId);
            if (!svg) return;
            const W = 320, H = 68, padX = 4, padY = 6;
            const grid = `
                <line x1="0" y1="${H * 0.25}" x2="${W}" y2="${H * 0.25}" stroke="currentColor" stroke-opacity="0.08" stroke-dasharray="3 4"/>
                <line x1="0" y1="${H * 0.5}" x2="${W}" y2="${H * 0.5}" stroke="currentColor" stroke-opacity="0.08" stroke-dasharray="3 4"/>
                <line x1="0" y1="${H * 0.75}" x2="${W}" y2="${H * 0.75}" stroke="currentColor" stroke-opacity="0.08" stroke-dasharray="3 4"/>
            `;
            if (!series || series.length < 2) {
                svg.innerHTML = `${grid}<text x="10" y="${H / 2 + 4}" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace, monospace">Collecting samples...</text>`;
                return;
            }
            const color = opts.color || '#38bdf8';
            const minVal = 0;
            const maxSeries = Math.max(...series);
            const maxVal = opts.fixedMax || Math.max(maxSeries * 1.15, (opts.threshold || 0) * 1.1, 1);
            const span = Math.max(maxVal - minVal, 0.001);

            const coords = series.map((v, idx) => {
                const x = (idx / (series.length - 1)) * (W - padX * 2) + padX;
                const clamped = Math.min(maxVal, Math.max(minVal, v));
                const y = H - padY - ((clamped - minVal) / span) * (H - padY * 2);
                return [x, y];
            });
            const linePts = coords.map(p => `${p[0].toFixed(1)},${p[1].toFixed(1)}`).join(' ');
            const first = coords[0], last = coords[coords.length - 1];
            const areaPts = `${first[0].toFixed(1)},${H - padY} ${linePts} ${last[0].toFixed(1)},${H - padY}`;
            const gradId = `grad-${svgId}`;

            let thLine = '';
            if (typeof opts.threshold === 'number' && opts.threshold > 0 && opts.threshold <= maxVal) {
                const ty = H - padY - ((opts.threshold - minVal) / span) * (H - padY * 2);
                thLine = `<line x1="0" y1="${ty.toFixed(1)}" x2="${W}" y2="${ty.toFixed(1)}" stroke="#f87171" stroke-opacity="0.55" stroke-width="1" stroke-dasharray="4 4"/>`;
            }

            svg.innerHTML = `
                <defs>
                    <linearGradient id="${gradId}" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" stop-color="${color}" stop-opacity="0.32"/>
                        <stop offset="100%" stop-color="${color}" stop-opacity="0.0"/>
                    </linearGradient>
                </defs>
                ${grid}
                ${thLine}
                <polygon points="${areaPts}" fill="url(#${gradId})"/>
                <polyline fill="none" stroke="${color}" stroke-width="2" stroke-linejoin="round" stroke-linecap="round" points="${linePts}"/>
                <circle cx="${last[0].toFixed(1)}" cy="${last[1].toFixed(1)}" r="3.2" fill="${color}"/>
            `;
        }

        function refreshAlertsAndTrends() {
            const thRam = parseFloat(document.getElementById('th-ram').value) || 85;
            const thDisk = parseFloat(document.getElementById('th-disk').value) || 90;
            const thLoad = parseFloat(document.getElementById('th-load').value) || 4;
            const thTemp = parseFloat(document.getElementById('th-temp').value) || 80;

            const ramBreach = latestMetrics && Number(latestMetrics.ram_pct) >= thRam;
            const diskBreach = latestMetrics && Number(latestMetrics.disk_pct) >= thDisk;
            const loadBreach = latestMetrics && Number(latestMetrics.load1) >= thLoad;
            const maxTemp = latestMetrics?.thermal_power?.max_temp_c;
            const tempBreach = (maxTemp !== null && maxTemp !== undefined) && Number(maxTemp) >= thTemp;

            renderSparkline('spark-ram', history.ram, { fixedMax: 100, threshold: thRam, color: ramBreach ? '#f87171' : '#38bdf8' });
            renderSparkline('spark-load', history.load, { threshold: thLoad, color: loadBreach ? '#f87171' : '#34d399' });
            renderSparkline('spark-temp', history.temp, { threshold: thTemp, color: tempBreach ? '#f87171' : '#fbbf24' });

            if (history.ram.length) {
                document.getElementById('stat-ram').textContent = `${history.ram[history.ram.length - 1].toFixed(1)}%`;
                document.getElementById('peak-ram').textContent = `Peak: ${Math.max(...history.ram).toFixed(1)}%`;
            }
            if (history.load.length) {
                document.getElementById('stat-load').textContent = history.load[history.load.length - 1].toFixed(2);
                document.getElementById('peak-load').textContent = `Peak: ${Math.max(...history.load).toFixed(2)}`;
            }
            if (history.temp.length) {
                document.getElementById('stat-temp').textContent = `${history.temp[history.temp.length - 1].toFixed(1)}°C`;
                document.getElementById('peak-temp').textContent = `Peak: ${Math.max(...history.temp).toFixed(1)}°C`;
            }

            if (!latestMetrics) return;

            document.getElementById('ram-card').classList.toggle('alert-card', ramBreach);
            document.getElementById('disk-card').classList.toggle('alert-card', diskBreach);
            document.getElementById('load-card').classList.toggle('alert-card', loadBreach);
            document.getElementById('thermal-card').classList.toggle('alert-card', tempBreach);

            const ramBar = document.getElementById('ram-bar');
            ramBar.className = 'progress-fill ' + getBarLevelClass(Number(latestMetrics.ram_pct), thRam);
            const diskBar = document.getElementById('disk-bar');
            diskBar.className = 'progress-fill ' + getBarLevelClass(Number(latestMetrics.disk_pct), thDisk);

            const messages = [];
            if (ramBreach) messages.push(`RAM ${latestMetrics.ram_pct}% ≥ ${thRam}%`);
            if (diskBreach) messages.push(`Disk ${latestMetrics.disk_pct}% ≥ ${thDisk}%`);
            if (loadBreach) messages.push(`Load ${latestMetrics.load1} ≥ ${thLoad}`);
            if (tempBreach) messages.push(`Temp ${maxTemp}°C ≥ ${thTemp}°C`);

            const banner = document.getElementById('alert-banner');
            if (messages.length) {
                banner.classList.add('visible');
                banner.innerHTML = `
                    <strong>
                        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><path d="M12 9v4M12 17h.01"/></svg>
                        Threshold Alert
                    </strong>
                    <div class="alert-chips">${messages.map(m => `<span class="alert-chip">${escapeHtml(m)}</span>`).join('')}</div>
                `;
            } else {
                banner.classList.remove('visible');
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
                if (res.status === 401) { window.location.href = '/login'; return; }
                const data = await res.json();
                showToast(data.message || 'Stress test triggered', data.status === 'started' ? 'warn' : 'info');
                updateDashboard();
            } catch (err) {
                showToast('Failed to start CPU stress test.', 'danger');
            }
        }

        async function stopStressTest() {
            try {
                const res = await fetch('/api/stress/stop');
                if (res.status === 401) { window.location.href = '/login'; return; }
                const data = await res.json();
                showToast(data.message || 'Stress test stopped', 'ok');
                updateDashboard();
            } catch (err) {
                showToast('Failed to stop CPU stress test.', 'danger');
            }
        }

        function renderServerInfo(data) {
            const grid = document.getElementById('server-info-grid');
            const addr = `${data.ip}:${data.port}`;
            grid.innerHTML = `
                <div class="meta-tile">
                    <div class="meta-label">OS / Distribution</div>
                    <div class="meta-val">${escapeHtml(data.os_pretty || data.kernel)}</div>
                </div>
                <div class="meta-tile">
                    <div class="meta-label">Kernel &amp; Arch</div>
                    <div class="meta-val mono">${escapeHtml(data.kernel)} (${escapeHtml(data.arch)})</div>
                </div>
                <div class="meta-tile">
                    <div class="meta-label">
                        <span>Host &amp; Address</span>
                        <button type="button" class="copy-btn" data-copy="${escapeHtml(addr)}" data-label="address">Copy</button>
                    </div>
                    <div class="meta-val mono">${escapeHtml(data.hostname)} (${escapeHtml(addr)})</div>
                </div>
                <div class="meta-tile">
                    <div class="meta-label">CPU &amp; Uptime</div>
                    <div class="meta-val mono">${escapeHtml(data.cpu_count)} cores &bull; ${escapeHtml(data.uptime)}</div>
                </div>
                <div class="meta-tile">
                    <div class="meta-label">Python Runtime</div>
                    <div class="meta-val mono">Python ${escapeHtml(data.python_version)}</div>
                </div>
                <div class="meta-tile">
                    <div class="meta-label">Host IP</div>
                    <div class="meta-val mono">${escapeHtml(data.ip)}</div>
                </div>
                <div class="meta-tile full">
                    <div class="meta-label">
                        <span>Script Path</span>
                        <button type="button" class="copy-btn" data-copy="${escapeHtml(data.path)}" data-label="script path">Copy</button>
                    </div>
                    <div class="meta-val mono">${escapeHtml(data.path)}</div>
                </div>
            `;
            grid.querySelectorAll('.copy-btn').forEach(btn => {
                btn.addEventListener('click', () => copyText(btn.dataset.copy, btn.dataset.label));
            });
        }

        function renderNetworkInterfaces(interfaces) {
            const tbody = document.getElementById('net-table');
            const count = document.getElementById('net-count');
            const list = interfaces || [];
            count.textContent = `${list.length} interface${list.length === 1 ? '' : 's'}`;
            if (!list.length) {
                tbody.innerHTML = '<tr><td colspan="5" class="empty-row">No non-loopback network interfaces found.</td></tr>';
                return;
            }
            tbody.innerHTML = list.map(iface => {
                const rxIssues = (iface.rx_errs > 0 || iface.rx_drop > 0);
                const txIssues = (iface.tx_errs > 0 || iface.tx_drop > 0);
                return `
                    <tr>
                        <td class="mono"><strong>${escapeHtml(iface.name)}</strong></td>
                        <td class="mono text-ok">&darr; ${escapeHtml(iface.rx_speed)}</td>
                        <td class="mono" style="color:var(--accent);">&uarr; ${escapeHtml(iface.tx_speed)}</td>
                        <td class="mono"><span class="pill ${rxIssues ? 'pill-danger' : 'pill-muted'}">${escapeHtml(iface.rx_errs)} / ${escapeHtml(iface.rx_drop)}</span></td>
                        <td class="mono"><span class="pill ${txIssues ? 'pill-danger' : 'pill-muted'}">${escapeHtml(iface.tx_errs)} / ${escapeHtml(iface.tx_drop)}</span></td>
                    </tr>
                `;
            }).join('');
        }

        function renderThermalPower(tp) {
            const container = document.getElementById('thermal-power-container');
            const zones = tp?.thermal_zones || [];
            const supplies = tp?.power_supplies || [];
            const peakPill = document.getElementById('peak-temp-pill');

            if (tp?.max_temp_c !== null && tp?.max_temp_c !== undefined) {
                const t = Number(tp.max_temp_c);
                const thTemp = parseFloat(document.getElementById('th-temp').value) || 80;
                peakPill.textContent = `Temp: ${t.toFixed(1)}°C`;
                peakPill.className = `pill mono ${t >= thTemp ? 'pill-danger' : (t >= thTemp * 0.8 ? 'pill-warn' : 'pill-ok')}`;
            } else {
                peakPill.textContent = 'Temp: N/A';
                peakPill.className = 'pill pill-muted mono';
            }

            if (!zones.length && !supplies.length) {
                container.innerHTML = '<div class="empty-box">No thermal zone or power supply sensors exposed on this host.</div>';
                return;
            }

            const tiles = [];
            for (const z of zones) {
                const temp = Number(z.temp_c);
                const pct = Math.min(100, Math.max(0, (temp / 110) * 100));
                const lvl = temp >= 80 ? 'danger' : (temp >= 62 ? 'warn' : 'ok');
                const textCls = temp >= 80 ? 'text-danger' : (temp >= 62 ? 'text-warn' : 'text-ok');
                tiles.push(`
                    <div class="sensor-tile">
                        <div class="sensor-head"><span>${escapeHtml(z.label)}</span><span class="mono">${escapeHtml(z.zone)}</span></div>
                        <div class="sensor-val ${textCls}">${escapeHtml(z.temp_c)}°C</div>
                        <div class="progress"><div class="progress-fill ${lvl}" style="width:${pct.toFixed(1)}%"></div></div>
                    </div>
                `);
            }
            for (const p of supplies) {
                const hasCap = p.capacity_pct !== null && p.capacity_pct !== undefined;
                const capBar = hasCap
                    ? `<div class="progress"><div class="progress-fill ${p.capacity_pct <= 20 ? 'danger' : 'ok'}" style="width:${Math.min(100, Math.max(0, p.capacity_pct))}%"></div></div>`
                    : '';
                tiles.push(`
                    <div class="sensor-tile">
                        <div class="sensor-head"><span>${escapeHtml(p.type)}</span><span class="mono">${escapeHtml(p.name)}</span></div>
                        <div class="sensor-val">${escapeHtml(p.status)}${hasCap ? ` (${escapeHtml(p.capacity_pct)}%)` : ''}</div>
                        ${capBar}
                    </div>
                `);
            }
            container.innerHTML = tiles.join('');
        }

        function sortProcesses(key) {
            if (procSort.key === key) {
                procSort.dir = procSort.dir === 'asc' ? 'desc' : 'asc';
            } else {
                procSort.key = key;
                procSort.dir = key === 'name' ? 'asc' : 'desc';
            }
            ['pid', 'name', 'mem_mb'].forEach(k => {
                const el = document.getElementById(`sort-${k}`);
                if (el) el.textContent = procSort.key === k ? (procSort.dir === 'asc' ? '▲' : '▼') : '';
            });
            renderProcesses();
        }

        function renderProcesses() {
            const q = (document.getElementById('proc-filter').value || '').trim().toLowerCase();
            let list = q
                ? latestProcesses.filter(p => String(p.pid).includes(q) || String(p.name).toLowerCase().includes(q))
                : latestProcesses.slice();

            const dir = procSort.dir === 'asc' ? 1 : -1;
            list.sort((a, b) => {
                if (procSort.key === 'name') return String(a.name).localeCompare(String(b.name)) * dir;
                return (Number(a[procSort.key]) - Number(b[procSort.key])) * dir;
            });

            const tbody = document.getElementById('proc-table');
            if (!list.length) {
                tbody.innerHTML = '<tr><td colspan="3" class="empty-row">No matching processes found.</td></tr>';
                return;
            }
            const maxMem = Math.max(...latestProcesses.map(p => Number(p.mem_mb) || 0), 1);
            tbody.innerHTML = list.map(p => {
                const width = Math.min(100, Math.max(2, ((Number(p.mem_mb) || 0) / maxMem) * 100));
                return `
                    <tr>
                        <td class="mono text-muted">${escapeHtml(p.pid)}</td>
                        <td class="mono"><strong>${escapeHtml(p.name)}</strong></td>
                        <td>
                            <div class="mem-cell">
                                <span class="mono" style="min-width:74px;">${escapeHtml(p.mem_mb)} MB</span>
                                <div class="mem-bar"><div class="mem-bar-fill" style="width:${width.toFixed(1)}%"></div></div>
                            </div>
                        </td>
                    </tr>
                `;
            }).join('');
        }

        function renderGpu(gpu) {
            const container = document.getElementById('gpu-container');
            document.getElementById('gpu-source').textContent = `source: ${gpu?.source || 'none'}`;
            if (!gpu || !gpu.available || !gpu.devices || !gpu.devices.length) {
                container.innerHTML = `<div class="empty-box">No discrete GPU telemetry detected on this host.</div>`;
                return;
            }
            container.innerHTML = gpu.devices.map(d => {
                const utilNum = parseFloat(d.util_pct);
                const barWidth = Number.isFinite(utilNum) ? Math.min(100, Math.max(0, utilNum)) : 0;
                const memLine = (d.mem_used_mb !== 'N/A' && d.mem_total_mb !== 'N/A')
                    ? `VRAM: ${escapeHtml(d.mem_used_mb)} / ${escapeHtml(d.mem_total_mb)} MB`
                    : 'VRAM: N/A';
                const tempBadge = d.temp_c !== 'N/A'
                    ? `<span class="pill ${Number(d.temp_c) >= 80 ? 'pill-danger' : 'pill-muted'} mono">${escapeHtml(d.temp_c)}°C</span>`
                    : '';
                return `
                    <div class="gpu-tile">
                        <div class="kpi-top">
                            <span class="gpu-name">${escapeHtml(d.id)} &bull; ${escapeHtml(d.name)}</span>
                            ${tempBadge}
                        </div>
                        <div class="kpi-sub mono">
                            <span>Utilization: <strong>${escapeHtml(d.util_pct)}${Number.isFinite(utilNum) ? '%' : ''}</strong></span>
                            <span>${memLine}</span>
                        </div>
                        <div class="progress"><div class="progress-fill ${barWidth >= 85 ? 'danger' : (barWidth >= 65 ? 'warn' : '')}" style="width:${barWidth}%"></div></div>
                    </div>
                `;
            }).join('');
        }

        function renderDocker(docker) {
            const summary = document.getElementById('docker-summary');
            const tbody = document.getElementById('docker-table');

            if (!docker || !docker.installed) {
                summary.textContent = 'CLI not installed';
                summary.className = 'pill pill-muted mono';
                tbody.innerHTML = '<tr><td colspan="6" class="empty-row">Docker CLI is not available in this environment.</td></tr>';
                return;
            }
            if (!docker.daemon_running) {
                summary.textContent = 'Daemon unreachable';
                summary.className = 'pill pill-warn mono';
                tbody.innerHTML = `<tr><td colspan="6" class="empty-row">Docker daemon stopped or permission denied${docker.note ? ': ' + escapeHtml(docker.note) : '.'}</td></tr>`;
                return;
            }

            const list = docker.containers || [];
            const running = list.filter(c => String(c.state).toLowerCase() === 'running').length;
            summary.textContent = `${running}/${list.length} running`;
            summary.className = `pill ${running > 0 ? 'pill-ok' : 'pill-muted'} mono`;
            if (!list.length) {
                tbody.innerHTML = '<tr><td colspan="6" class="empty-row">No Docker containers found.</td></tr>';
                return;
            }
            tbody.innerHTML = list.map(c => {
                const st = String(c.state || '').toLowerCase();
                const pillCls = st === 'running' ? 'pill-ok' : (st === 'paused' ? 'pill-warn' : 'pill-muted');
                return `
                    <tr>
                        <td class="mono text-muted">${escapeHtml(c.id)}</td>
                        <td class="mono"><strong>${escapeHtml(c.name)}</strong></td>
                        <td class="mono text-muted">${escapeHtml(c.image)}</td>
                        <td><span class="pill ${pillCls}"><span class="dot"></span>${escapeHtml(c.status || c.state)}</span></td>
                        <td class="mono">${escapeHtml(c.cpu_pct)}</td>
                        <td class="mono">${escapeHtml(c.mem_usage)}</td>
                    </tr>
                `;
            }).join('');
        }

        async function updateDashboard() {
            if (isPaused) return;
            try {
                const res = await fetch('/api/stats');
                if (res.status === 401) { window.location.href = '/login'; return; }
                if (!res.ok) throw new Error(`HTTP ${res.status}`);
                const data = await res.json();
                latestMetrics = data;

                if (isOffline) {
                    isOffline = false;
                    showToast('Reconnected to telemetry server', 'ok');
                }
                setConnectionState('live');

                document.getElementById('host-title').textContent = data.hostname || 'Server Telemetry';
                document.getElementById('ip-info').textContent =
                    `${data.os_pretty} • ${data.kernel} (${data.arch}) • ${data.ip}:${data.port} • Up ${data.uptime}`;

                const stressBadge = document.getElementById('stress-badge');
                const startBtn = document.getElementById('stress-start-btn');
                const stopBtn = document.getElementById('stress-stop-btn');
                if (data.stress_running) {
                    stressBadge.innerHTML = `<span class="dot dot-live"></span>Stress: ${escapeHtml(data.stress_remaining)}s left`;
                    stressBadge.className = 'pill pill-danger mono';
                    startBtn.disabled = true;
                    stopBtn.disabled = false;
                } else {
                    stressBadge.textContent = 'Stress: Idle';
                    stressBadge.className = 'pill pill-muted';
                    startBtn.disabled = false;
                    stopBtn.disabled = true;
                }

                renderServerInfo(data);
                renderNetworkInterfaces(data.net_interfaces);
                renderThermalPower(data.thermal_power);

                document.getElementById('ram-val').textContent = `${data.ram_pct}%`;
                document.getElementById('ram-bar').style.width = `${Math.min(100, Math.max(0, data.ram_pct))}%`;
                document.getElementById('ram-detail').textContent = `${data.used_ram} / ${data.total_ram} MB`;
                document.getElementById('ram-swap').textContent = data.total_swap > 0
                    ? `Swap: ${data.used_swap}/${data.total_swap} MB`
                    : 'Swap: none';

                document.getElementById('cpu-val').textContent = `${data.load1.toFixed(2)}`;
                document.getElementById('load-pills').innerHTML = `
                    <span>5m ${data.load5.toFixed(2)} &bull; 15m ${data.load15.toFixed(2)}</span>
                    <span class="pill pill-accent mono">${escapeHtml(data.net_speed)}</span>
                `;

                document.getElementById('disk-val').textContent = `${data.free_disk} GB`;
                document.getElementById('disk-bar').style.width = `${Math.min(100, Math.max(0, data.disk_pct))}%`;
                document.getElementById('disk-sub').textContent = `free of ${data.total_disk} GB (${data.disk_pct}%)`;
                document.getElementById('disk-io').textContent = data.disk_io || 'I/O: N/A';

                document.getElementById('home-label').textContent = `Storage (${data.home_path})`;
                const homeVal = document.getElementById('home-val');
                homeVal.textContent = data.home_free_gb >= 1 ? `${data.home_free_gb} GB` : `${data.home_free_mb} MB`;
                homeVal.className = data.home_free_mb < 500 ? 'kpi-value text-danger' : 'kpi-value';
                document.getElementById('home-sub').textContent = `${data.home_free_mb} MB available`;

                document.getElementById('time').textContent = data.timestamp;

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
                    coresContainer.innerHTML = coreKeys.map(k => {
                        const val = Number(data.cores_usage[k]) || 0;
                        const lvl = val >= 85 ? 'danger' : (val >= 60 ? 'warn' : '');
                        const cls = val >= 85 ? 'hot' : '';
                        return `
                            <div class="core-tile ${cls}">
                                <div class="core-head">
                                    <span class="core-name">${escapeHtml(k)}</span>
                                    <span class="core-pct ${val >= 85 ? 'text-danger' : (val >= 60 ? 'text-warn' : '')}">${escapeHtml(val)}%</span>
                                </div>
                                <div class="progress"><div class="progress-fill ${lvl}" style="width:${Math.min(100, Math.max(0, val))}%"></div></div>
                            </div>
                        `;
                    }).join('');
                } else {
                    coresContainer.innerHTML = '<div class="empty-box">Calculating cores...</div>';
                }

                renderDocker(data.docker);
                latestProcesses = data.processes || [];
                renderProcesses();
            } catch (err) {
                console.error('Fetch failed:', err);
                if (!isOffline) {
                    isOffline = true;
                    showToast('Lost connection to server — retrying...', 'danger');
                }
                setConnectionState('offline');
            }
        }

        // Event bindings
        ['th-ram', 'th-disk', 'th-load', 'th-temp'].forEach(id => {
            document.getElementById(id).addEventListener('input', () => {
                saveThresholds();
                refreshAlertsAndTrends();
            });
        });
        document.getElementById('poll-select').addEventListener('change', e => {
            pollMs = parseInt(e.target.value, 10) || 2000;
            if (!isPaused) {
                document.getElementById('poll-mode').textContent = `${pollMs / 1000}s`;
                restartPolling();
                showToast(`Polling interval set to ${pollMs / 1000}s`, 'info');
            }
        });
        document.addEventListener('keydown', e => {
            if (['INPUT', 'SELECT', 'TEXTAREA'].includes(document.activeElement.tagName)) return;
            if (e.code === 'Space') { e.preventDefault(); togglePause(); }
            if (e.key === 't' || e.key === 'T') toggleTheme();
        });

        loadThresholds();
        updateThemeIcon();
        restartPolling();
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