# Linux Server Telemetry & Stress Dashboard

A zero-dependency Python web telemetry dashboard and CPU stress-testing tool for Linux/Ubuntu servers and laptops. It exposes real-time system, hardware, container, and runtime metrics in a browser alongside browser-triggered CPU stress and stop controls, protected by built-in authentication.

## Key Features

1. **Disk Read/Write I/O Throughput:** Tracks live block-device read/write speeds (`KB/s` or `MB/s`) from `/proc/diskstats` alongside root (`/`) and home storage usage.
2. **Thermal & Power Sensors:** Reads thermal zone temperatures (`/sys/class/thermal`) and power/battery status (`/sys/class/power_supply`) when exposed by the host.
3. **Per-Interface Network Breakdown:** Displays aggregate and per-interface RX/TX speeds plus packet error and drop counters from `/proc/net/dev`.
4. **Stress Test Controls & Health Endpoint:** Start or stop multi-worker CPU stress tests from the UI or API, and check service health via `/healthz`.
5. **Live Trend Sparklines & Threshold Alerts:** Plots live browser sparklines for RAM %, 1-minute load, and peak temperature, with customizable warning thresholds and visual alerts.
6. **Built-in Authentication & Rate Limiting:** Protects the dashboard and `/api/*` endpoints using signed session cookies (`HttpOnly`, `SameSite=Lax`), PBKDF2 password hashing support, `API_KEY` header auth, and per-IP login lockout. Fails closed if no credentials are configured.

Additional included views and metrics:
- **OS & Runtime Metadata:** Distro (`/etc/os-release`), kernel, architecture, hostname, resolved local IP, port, script path, Python version, uptime, and load averages (`1m`, `5m`, `15m`).
- **Memory, GPU, Docker & Processes:** RAM & Swap bars, `nvidia-smi` / DRM GPU telemetry, Docker container status/CPU/memory (when Docker CLI and daemon access are available), and a searchable top-processes table by RSS memory.
- **UI Controls:** Dark/light theme toggle, pause/resume live polling, and sign out.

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

## Running with Docker Compose

1. **Configure `.env`:**
   Replace the placeholder values for `ADMIN_PASSWORD`, `API_KEY`, and `SESSION_SECRET` in `.env`.

2. **Build and start in detached mode:**
   ```bash
   docker compose up -d --build
   ```

3. **Check status and logs:**
   ```bash
   docker compose ps
   docker compose logs -f
   ```

4. **Stop the container:**
   ```bash
   docker compose down
   ```

5. **Access the dashboard:**
   Open `http://localhost:5001` (or your configured `PORT`) in a browser and sign in with `ADMIN_USER` and `ADMIN_PASSWORD`.

## Running Locally (Without Docker)

No third-party packages are required (`requirements.txt` is empty).

```bash
export PORT=5001
export ADMIN_USER=admin
export ADMIN_PASSWORD="your-strong-password"
export API_KEY="your-api-key"
export SESSION_SECRET="your-random-hex-secret"

python3 server.py
```

Example authenticated API request:

```bash
curl -H "X-API-Key: your-api-key" http://localhost:5001/api/stats
```
