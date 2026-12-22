# Linux Server Telemetry & Stress Dashboard

A lightweight, zero-dependency Python web dashboard for monitoring Linux/Ubuntu servers and laptops directly from a browser—without SSHing into a terminal just to check health or run a CPU stress test.

## Why This Project Exists
Most server monitors either require heavy agents/databases or expect you to live inside a terminal (`htop`, `free -h`, `df -h`, `docker stats`). This single-file Python server gives you an instant, clean web view of:
- **OS & Runtime Details:** Distro name (`/etc/os-release`), kernel, architecture, hostname, IP, Python version, and uptime.
- **Compute & Memory:** Per-core CPU usage, load averages (`1m`, `5m`, `15m`), RAM & Swap usage.
- **Storage & Network:** Root (`/`) and home storage capacity, live RX/TX network throughput.
- **GPU & Docker Telemetry:** `nvidia-smi` / DRM GPU detection and Docker container status/CPU/RAM.
- **Built-in CPU Stress Test:** Configurable multi-process CPU stress runner triggered directly from the browser.
- **Process Explorer:** Filterable table of top processes by RSS memory.

## Quick Start (Docker — Recommended for Servers)

1. **Clone the repository:**
   ```bash
   git clone [https://github.com/](https://github.com/)<your-username>/<your-repo-name>.git
   cd <your-repo-name>