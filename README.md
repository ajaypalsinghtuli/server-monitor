# Linux Server Telemetry & Stress Dashboard

A zero-dependency Python web telemetry dashboard and CPU stress-testing tool for Linux/Ubuntu servers and laptops. It exposes real-time system, hardware, container, and runtime metrics in a browser alongside browser-triggered CPU stress and stop controls, protected by built-in authentication.

## Key Features

1. **Disk Read/Write I/O Throughput:** Tracks live block-device read/write speeds (`KB/s` or `MB/s`) from `/proc/diskstats` alongside root (`/`) and home storage usage.
2. **Thermal & Power Sensors:** Reads thermal zone temperatures (`/sys/class/thermal`) and power/battery status (`/sys/class/power_supply`) when exposed by the host.
3. **Per-Interface Network Breakdown:** Displays aggregate and per-interface RX/TX speeds plus packet error and drop counters from `/proc/net/dev`.
4. **Stress Test Controls & Health Endpoint:** Start or stop multi-worker CPU stress tests from the UI or API, and check service health via `/healthz`.
5. **Live Trend Charts & Threshold Alerts:** Plots live SVG area trend charts (with threshold reference lines and peak readouts) for RAM %, 1-minute load, and peak temperature, with customizable `localStorage`-persisted warning thresholds and visual alerts.
6. **Built-in Authentication & Rate Limiting:** Protects the dashboard and `/api/*` endpoints using signed session cookies (`HttpOnly`, `SameSite=Lax`), PBKDF2 password hashing support, `API_KEY` header auth, and per-IP login lockout. Fails closed if no credentials are configured.

Additional included views and metrics:
- **OS & Runtime Metadata:** Distro (`/etc/os-release`), kernel, architecture, hostname, resolved local IP, port, script path (with one-click copy buttons), Python version, uptime, and load averages (`1m`, `5m`, `15m`).
- **Memory, GPU, Docker & Processes:** RAM & Swap bars, `nvidia-smi` / DRM GPU telemetry, Docker container status/CPU/memory (when Docker CLI and daemon access are available), and a searchable, sortable top-processes table (`PID`, `Command`, `Memory (RSS)`) with proportional memory bars.
- **Dashboard & Login UX:** Sticky header with live connection indicator (`Live` / `Paused` / `Disconnected`), configurable polling interval (`1s` / `2s` / `5s` / `10s`), persisted dark/light theme, pause/resume polling, non-blocking toast notifications, keyboard shortcuts (`Space` to pause/resume, `T` to toggle theme), password visibility toggle on `/login`, and sign out.

## Configuration (`.env`)

Create a `.env` file in the project root (already ignored by `.gitignore`). Docker Compose loads it automatically.

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PORT` | `5001` | Port the HTTP server listens on |
| `ADMIN_USER` | `admin` | Username for the web login form |
| `ADMIN_PASSWORD` | _(empty)_ | Plaintext admin password (used if `ADMIN_PASSWORD_HASH` is not set) |
| `ADMIN_PASSWORD_HASH` | _(empty)_ | PBKDF2-SHA256 hash (`pbkdf2_sha256$<salt>$<hex>`). Takes precedence over `ADMIN_PASSWORD` when set |
| `API_KEY` | _(empty)_ | Optional API key accepted via `Authorization: Bearer <key>` or `X-API-Key: <key>` |
| `SESSION_SECRET` | _(random)_ | Secret used to HMAC-sign session cookies (random per restart if omitted) |
| `SESSION_TTL_SEC` | `28800` | Session cookie lifetime in seconds (default: 8 hours) |
| `MAX_LOGIN_ATTEMPTS` | `5` | Failed login attempts allowed per IP before temporary lockout |
| `LOCKOUT_SEC` | `300` | Lockout duration in seconds after exceeding `MAX_LOGIN_ATTEMPTS` (default: 5 minutes) |

> **Note:** At least one of `ADMIN_PASSWORD`, `ADMIN_PASSWORD_HASH`, or `API_KEY` must be set. Otherwise, `/` and `/api/*` will reject requests.

### Generating a Secret or Password Hash

```bash
# Generate a random SESSION_SECRET or API_KEY
python3 -c "import secrets; print(secrets.token_hex(32))"

# Generate a PBKDF2-SHA256 hash for ADMIN_PASSWORD_HASH
python3 -c "import server; print(server.make_password_hash('your-password'))"
```

## HTTP Endpoints

| Endpoint | Method | Auth Required | Description |
| :--- | :--- | :--- | :--- |
| `/` | `GET` | Yes (cookie / API key) | Interactive web dashboard |
| `/login` | `GET` | No | Admin sign-in page |
| `/login` | `POST` | No | Authenticate via form data or JSON (`username`, `password`) and set session cookie |
| `/api/logout` | `POST` | Yes | Invalidate the active session and clear the session cookie |
| `/healthz` | `GET` | No | Lightweight JSON health check (`status`, `uptime_sec`, `stress_running`, `timestamp`) |
| `/api/stats` | `GET` | Yes (cookie / API key) | JSON snapshot of system, CPU, memory, disk, network, thermal, GPU, Docker, and process metrics |
| `/api/stress` | `GET` | Yes (cookie / API key) | Starts a multi-process CPU stress test (`?seconds=60&workers=<n>`) |
| `/api/stress/stop` | `GET` | Yes (cookie / API key) | Stops active CPU stress worker processes early |

## Install & Run on a Server with Docker

1. **Install Docker & Docker Compose (Ubuntu/Debian):**
   ```bash
   sudo apt update
   sudo apt install -y ca-certificates curl
   curl -fsSL https://get.docker.com | sudo sh
   sudo usermod -aG docker $USER
   # Log out and back in (or run: newgrp docker) so group changes take effect
   docker --version && docker compose version
   ```

2. **Clone the repository:**
   ```bash
   git clone <your-repo-url> server-monitor
   cd server-monitor
   ```

3. **Create and configure `.env`:**
   ```bash
   nano .env
   ```
   Set strong values for `ADMIN_PASSWORD`, `API_KEY`, and `SESSION_SECRET`:
   ```env
   PORT=5001
   ADMIN_USER=admin
   ADMIN_PASSWORD=your-strong-password
   API_KEY=your-api-key
   SESSION_SECRET=your-random-hex-secret
   ```

4. **Build and start in detached mode:**
   ```bash
   docker compose up -d --build
   ```

5. **Verify it is running:**
   ```bash
   docker compose ps
   curl http://localhost:5001/healthz
   ```
   Open `http://<server-ip>:5001` (or your configured `PORT`) in a browser and sign in with `ADMIN_USER` and `ADMIN_PASSWORD`.

6. **Common management commands:**
   ```bash
   # View live logs
   docker compose logs -f

   # Update after pulling new code
   git pull
   docker compose up -d --build

   # Restart or stop
   docker compose restart
   docker compose down
   ```

> **Firewall tip:** If `ufw` is enabled, allow your configured port: `sudo ufw allow 5001/tcp`. For internet-facing servers, place it behind a reverse proxy (Nginx/Caddy) with HTTPS instead of exposing port `5001` directly.

## Install & Run on a Server with Python Virtual Environment (`venv`)

Requires **Python 3.10+**. No third-party packages are required (`requirements.txt` is empty), so the virtual environment keeps the setup isolated and ready for future dependencies.

1. **Install Python and `venv` (Ubuntu/Debian):**
   ```bash
   sudo apt update
   sudo apt install -y python3 python3-venv python3-pip git
   python3 --version
   ```

2. **Clone the repository and create a virtual environment:**
   ```bash
   git clone <your-repo-url> server-monitor
   cd server-monitor
   python3 -m venv .venv
   source .venv/bin/activate
   ```

3. **Install requirements (currently empty, safe to run):**
   ```bash
   pip install -r requirements.txt
   ```

4. **Create `.env` and load it into your shell:**
   ```bash
   nano .env
   ```
   ```env
   PORT=5001
   ADMIN_USER=admin
   ADMIN_PASSWORD=your-strong-password
   API_KEY=your-api-key
   SESSION_SECRET=your-random-hex-secret
   ```
   Export the variables and start the server:
   ```bash
   set -a && source .env && set +a
   python server.py
   ```

5. **Run persistently with `systemd` (recommended for servers):**
   Create `/etc/systemd/system/server-monitor.service`:
   ```ini
   [Unit]
   Description=Linux Server Telemetry & Stress Dashboard
   After=network.target

   [Service]
   Type=simple
   User=<your-linux-user>
   WorkingDirectory=/path/to/server-monitor
   EnvironmentFile=/path/to/server-monitor/.env
   ExecStart=/path/to/server-monitor/.venv/bin/python /path/to/server-monitor/server.py
   Restart=always
   RestartSec=5

   [Install]
   WantedBy=multi-user.target
   ```
   Enable and start the service:
   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now server-monitor
   sudo systemctl status server-monitor
   ```
   View logs or update later:
   ```bash
   sudo journalctl -u server-monitor -f
   # After git pull:
   sudo systemctl restart server-monitor
   ```

6. **Verify and test the API:**
   ```bash
   curl http://localhost:5001/healthz
   curl -H "X-API-Key: your-api-key" http://localhost:5001/api/stats
   ```
