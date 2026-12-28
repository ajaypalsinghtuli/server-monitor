# Linux Server Telemetry & Stress Dashboard

A zero-dependency Python web telemetry dashboard and CPU stress-testing tool for Linux/Ubuntu servers and laptops. It exposes real-time system, hardware, container, and runtime metrics in a browser alongside browser-triggered CPU stress and stop controls.

## Key Features

1. **Disk Read/Write I/O Throughput:** Tracks live block-device read/write speeds (`KB/s` or `MB/s`) from `/proc/diskstats` alongside root (`/`) and home storage usage.
2. **Thermal & Power Sensors:** Reads thermal zone temperatures (`/sys/class/thermal`) and power/battery status (`/sys/class/power_supply`) when exposed by the host.
3. **Per-Interface Network Breakdown:** Displays aggregate and per-interface RX/TX speeds plus packet error and drop counters from `/proc/net/dev`.
4. **Stress Test Controls & Health Endpoint:** Start or stop multi-worker CPU stress tests from the UI or API, and check service health via `/healthz`.
5. **Live Trend Sparklines & Threshold Alerts:** Plots live browser sparklines for RAM %, 1-minute load, and peak temperature, with customizable warning thresholds and visual alerts.

Additional included views and metrics:
- **OS & Runtime Metadata:** Distro (`/etc/os-release`), kernel, architecture, hostname, resolved local IP, port, script path, Python version, uptime, and load averages (`1m`, `5m`, `15m`).
- **Memory, GPU, Docker & Processes:** RAM & Swap bars, `nvidia-smi` / DRM GPU telemetry, Docker container status/CPU/memory (when Docker CLI and daemon access are available), and a searchable top-processes table by RSS memory.
- **UI Controls:** Dark/light theme toggle and pause/resume live polling.

## HTTP Endpoints

| Endpoint | Method | Description |
| :--- | :--- | :--- |
| `/` | `GET` | Interactive web dashboard |
| `/healthz` | `GET` | Lightweight JSON health check (`status`, `uptime_sec`, `stress_running`, `timestamp`) |
| `/api/stats` | `GET` | JSON snapshot of system, CPU, memory, disk, network, thermal, GPU, Docker, and process metrics |
| `/api/stress` | `GET` | Starts a multi-process CPU stress test (`?seconds=60&workers=<n>`) |
| `/api/stress/stop` | `GET` | Stops active CPU stress worker processes early |

## Running with Docker Compose

1. **Build and start in detached mode:**
   ```bash
   docker compose up -d --build 