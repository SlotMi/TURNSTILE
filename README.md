# 🛡️ Boterdrop Solver v2.0

> High-performance, stealth asynchronous solver API for **Cloudflare Turnstile**, **Cloudflare Clearance (cf_clearance)**, **AWS WAF (aws-waf-token)**, and **Google reCAPTCHA v3** powered by **Camoufox** (stealth anti-detect browser engine) and **FastAPI**.

---

## ✨ Features

- ⚡ **Asynchronous & Concurrent**: Multi-threaded browser pool with automatic resource pooling and scheduled memory reclamation.
- 🧩 **Multi-Engine Captcha & WAF Resolution**:
  - **Cloudflare Turnstile**: Automated widget detection, interaction, and token extraction.
  - **Cloudflare Clearance**: Solves "Just a moment..." challenges and returns `cf_clearance` cookies alongside matching `User-Agent`.
  - **AWS WAF Token**: Bypasses AWS WAF captchas and extracts `aws-waf-token` with automatic CloudFront block detection and proxy failover.
  - **Google reCAPTCHA v3**: Headless Chromium execution with script injection & action execution.
- 🔒 **API Key Authentication**: Protect your endpoints via `X-Api-Key` header or query parameter.
- 🚦 **Sliding Window Rate Limiting**: Built-in per-IP rate limiter to prevent spam or runaway workers.
- ⚡ **Token Caching**: 90-second reuse cache for identical targets (`?use_cache=true`).
- 🔄 **Smart Proxy Rotation & Failover**: Automatic proxy rotation with support for HTTP, HTTPS, and SOCKS5 (with/without user authentication).
- 📊 **Real-time Metrics & Monitoring**: Built-in `/stats` and `/health` endpoints.
- 🛠️ **Debug Snapshots**: Automatic screenshot and DOM error dumps when challenges fail.

---

## 🚀 Installation & Requirements

### 1. Requirements
- Python 3.9+
- Linux (Ubuntu/Debian recommended) or Windows 10/11
- (Linux Headless VPS) `xvfb` if running with `headless: false`

### 2. Setup Virtual Environment & Install Dependencies

```bash
git clone https://github.com/SoftwaresHug/TURNSTILE.git
cd TURNSTILE

python -m venv venv
# On Linux/macOS:
source venv/bin/activate
# On Windows:
.\venv\Scripts\activate

pip install fastapi uvicorn camoufox[fetch] loguru psutil playwright
python -m camoufox fetch
playwright install chromium
```

---

## ⚙️ Configuration (`config.json`)

The server configuration can be customized via `config.json` or through the interactive startup CLI wizard:

```json
{
    "headless": true,
    "thread": 5,
    "page_count": 2,
    "proxy_support": false,
    "proxy_file": "proxies.txt",
    "host": "0.0.0.0",
    "port": 8000,
    "debug": false,
    "cleanup_interval_minutes": 10,
    "api_key": "",
    "rate_limit": 60,
    "enable_cache": false,
    "allowed_origins": ["*"],
    "max_retries": 2
}
```

### Config Options:
| Option | Type | Default | Description |
|---|---|---|---|
| `headless` | bool | `true` | Run browser in background |
| `thread` | int | `5` | Number of browser instances |
| `page_count` | int | `2` | Number of concurrent pages per instance |
| `proxy_support`| bool | `false` | Enable/disable proxy rotation |
| `proxy_file` | str | `proxies.txt` | Path to proxy list file |
| `host` | str | `0.0.0.0` | Bind host |
| `port` | int | `8000` | Bind port |
| `debug` | bool | `false` | Enable verbose debug logging |
| `cleanup_interval_minutes` | int | `10` | Auto-recycle browser contexts to free RAM |
| `api_key` | str | `""` | Require authentication (leave empty to disable) |
| `rate_limit` | int | `60` | Max requests per minute per IP |
| `enable_cache` | bool | `false` | Enable short-lived token caching |
| `max_retries` | int | `2` | Max challenge retry rounds |

---

## 🌐 Running the Server

```bash
python api_server.py
```

---

## 📡 API Endpoints

### 1. Cloudflare Turnstile
- **Method**: `GET /turnstile`
- **Params**:
  - `url`: Target webpage URL
  - `sitekey`: Cloudflare sitekey
  - `action`: (Optional) Action parameter
  - `cdata`: (Optional) Custom data parameter
  - `use_cache`: (Optional, bool) Return cached result if fresh

**Response (202 Accepted)**:
```json
{
  "task_id": "7f8b9e10-1234-4567-89ab-cdef01234567",
  "status": "accepted",
  "poll_url": "/result?id=7f8b9e10-1234-4567-89ab-cdef01234567"
}
```

---

### 2. Cloudflare Clearance (`cf_clearance`)
- **Method**: `GET /clearance`
- **Params**:
  - `url`: Target URL requiring Cloudflare clearance
  - `timeout`: (Optional, int) Seconds to wait (default `30`)

---

### 3. AWS WAF Token
- **Method**: `GET /aws-token`
- **Params**:
  - `url`: Target URL protected by AWS WAF
  - `timeout`: (Optional, int) Seconds to wait (default `30`)

---

### 4. Google reCAPTCHA v3
- **Method**: `GET` or `POST /recaptchaV3`
- **Params**:
  - `url`: Target domain / URL
  - `sitekey`: Google reCAPTCHA sitekey
  - `action`: Action name (default `submit`)

---

### 5. Fetch Task Result
- **Method**: `GET /result?id=<task_id>`
- **Returns**:
  - `202 Accepted`: Still processing
  - `200 OK`: Completed successfully with solved token or cookie data
  - `408 Request Timeout`: Timed out
  - `422 Unprocessable Entity`: Captcha failed

**Example Success Response**:
```json
{
  "status": "success",
  "elapsed_time": 3.42,
  "value": "0.X3c9...[turnstile_token]...",
  "solver": "turnstile"
}
```

---

### 6. Health & Stats
- **Health Check**: `GET /health` (Public)
- **Live Statistics**: `GET /stats` (Authenticated if `api_key` configured)
- **Clear Cache**: `DELETE /cache`

---

## 🐍 Python Client Example

```python
import time
import requests

API_URL = "http://127.0.0.1:8000"
HEADERS = {"X-Api-Key": "YOUR_KEY_IF_ENABLED"}

# 1. Submit Turnstile Task
resp = requests.get(
    f"{API_URL}/turnstile",
    params={
        "url": "https://example.com/login",
        "sitekey": "0x4AAAAAAAx-XXXXXXXX"
    },
    headers=HEADERS
).json()

task_id = resp["task_id"]
print(f"Task submitted: {task_id}")

# 2. Poll for Result
while True:
    result = requests.get(f"{API_URL}/result", params={"id": task_id}).json()
    if result.get("status") == "success":
        print(f"Token obtained in {result['elapsed_time']}s:")
        print(result["value"])
        break
    elif result.get("status") == "error":
        print("Failed to solve:", result)
        break
    time.sleep(0.5)
```

---

## 🔒 Security & Best Practices

1. **Keep proxies fresh**: Fill `proxies.txt` with reliable datacenter or residential proxies to prevent rate-limiting by Cloudflare or AWS CloudFront.
2. **Set an API Key** in `config.json` when deploying to public VPS instances.
3. **Adjust threads**: Keep `thread * page_count` within your available RAM capacity (~300MB per slot estimated).

---

## 📜 License
MIT License.
