import json
import os
import sys
import time
import uuid
import asyncio
import hashlib
import hmac
import secrets
from collections import defaultdict
from typing import Optional
from datetime import datetime, timezone

from fastapi import FastAPI, Query, HTTPException, Request, Header, Depends
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from loguru import logger
from camoufox import DefaultAddons
from camoufox.async_api import AsyncCamoufox
import uvicorn

# Windows compatibility
if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())


# ──────────────────────────────────────────────
#  RATE LIMITER
# ──────────────────────────────────────────────

class RateLimiter:
    """Simple in-memory sliding-window rate limiter per IP."""

    def __init__(self, max_requests: int = 60, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window = window_seconds
        self._store: dict[str, list] = defaultdict(list)

    def is_allowed(self, ip: str) -> bool:
        now = time.time()
        window_start = now - self.window
        timestamps = self._store[ip]
        # Prune old entries
        self._store[ip] = [t for t in timestamps if t > window_start]
        if len(self._store[ip]) >= self.max_requests:
            return False
        self._store[ip].append(now)
        return True

    def remaining(self, ip: str) -> int:
        now = time.time()
        window_start = now - self.window
        count = sum(1 for t in self._store[ip] if t > window_start)
        return max(0, self.max_requests - count)


# ──────────────────────────────────────────────
#  STATS TRACKER
# ──────────────────────────────────────────────

class StatsTracker:
    def __init__(self):
        self.total_requests = 0
        self.success_count = 0
        self.error_count = 0
        self.timeout_count = 0
        self.start_time = time.time()
        self.solver_stats: dict[str, dict] = {
            "turnstile": {"total": 0, "success": 0, "error": 0, "avg_time": 0.0, "_times": []},
            "clearance": {"total": 0, "success": 0, "error": 0, "avg_time": 0.0, "_times": []},
            "aws-token": {"total": 0, "success": 0, "error": 0, "avg_time": 0.0, "_times": []},
            "recaptchaV3": {"total": 0, "success": 0, "error": 0, "avg_time": 0.0, "_times": []},
        }

    def record(self, solver: str, status: str, elapsed: float):
        self.total_requests += 1
        s = self.solver_stats.get(solver)
        if s is None:
            return
        s["total"] += 1
        if status == "success":
            self.success_count += 1
            s["success"] += 1
        elif status == "timeout":
            self.timeout_count += 1
            s["error"] += 1
        else:
            self.error_count += 1
            s["error"] += 1
        s["_times"].append(elapsed)
        if len(s["_times"]) > 500:
            s["_times"] = s["_times"][-500:]
        s["avg_time"] = round(sum(s["_times"]) / len(s["_times"]), 3) if s["_times"] else 0.0

    def snapshot(self) -> dict:
        uptime = round(time.time() - self.start_time, 1)
        hours, rem = divmod(int(uptime), 3600)
        mins, secs = divmod(rem, 60)
        return {
            "uptime": f"{hours}h {mins}m {secs}s",
            "uptime_seconds": uptime,
            "total_requests": self.total_requests,
            "success": self.success_count,
            "error": self.error_count,
            "timeout": self.timeout_count,
            "success_rate": (
                round(self.success_count / self.total_requests * 100, 2)
                if self.total_requests else 0
            ),
            "solvers": {
                k: {kk: vv for kk, vv in v.items() if kk != "_times"}
                for k, v in self.solver_stats.items()
            },
        }


# ──────────────────────────────────────────────
#  TOKEN CACHE
# ──────────────────────────────────────────────

class TokenCache:
    """
    Optional short-lived cache: if the same (sitekey, url) was solved recently
    we can return the cached token immediately (useful for high-volume scenarios).
    Turnstile tokens are valid ~2 minutes, so we cache for TOKEN_TTL seconds.
    """
    TOKEN_TTL = 90  # seconds

    def __init__(self):
        self._store: dict[str, dict] = {}

    def _key(self, solver: str, url: str, sitekey: str) -> str:
        raw = f"{solver}:{url}:{sitekey}".encode()
        return hashlib.sha256(raw).hexdigest()[:16]

    def get(self, solver: str, url: str, sitekey: str) -> Optional[dict]:
        k = self._key(solver, url, sitekey)
        entry = self._store.get(k)
        if entry and time.time() - entry["ts"] < self.TOKEN_TTL:
            return entry["data"]
        if entry:
            del self._store[k]
        return None

    def set(self, solver: str, url: str, sitekey: str, data: dict):
        k = self._key(solver, url, sitekey)
        self._store[k] = {"ts": time.time(), "data": data}

    def prune(self):
        now = time.time()
        expired = [k for k, v in self._store.items() if now - v["ts"] >= self.TOKEN_TTL]
        for k in expired:
            del self._store[k]


# ──────────────────────────────────────────────
#  MAIN SERVER
# ──────────────────────────────────────────────

class ClearanceAPIServer:
    """
    Upgraded Boterdrop Solver v2.0:
      GET  /turnstile    → Cloudflare Turnstile token
      GET  /clearance    → cf_clearance cookie (bypass Cloudflare WAF)
      GET  /aws-token    → aws-waf-token cookie (bypass AWS WAF)
      GET  /recaptchaV3  → Google reCAPTCHA v3 token
      POST /recaptchaV3  → same, via POST body
      GET  /result       → poll task result by id
      GET  /health       → health check + pool status
      GET  /stats        → live performance statistics
      DELETE /cache      → flush token cache
    """

    HTML_TEMPLATE = """
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>Boterdrop Solver</title>
        <script src="https://challenges.cloudflare.com/turnstile/v0/api.js?onload=onloadTurnstileCallback" async="" defer=""></script>
    </head>
    <body>
        <!-- cf turnstile -->
        <p id="ip-display"></p>
    </body>
    </html>
    """

    def __init__(
        self,
        headless: bool,
        thread: int,
        page_count: int,
        proxy_support: bool,
        proxy_file: str = "proxies.txt",
        cleanup_interval_minutes: int = 10,
        api_key: str = "",
        rate_limit: int = 60,
        enable_cache: bool = False,
        allowed_origins: list = None,
        max_retries: int = 2,
    ):
        self.app = FastAPI(
            title="Boterdrop Solver API",
            description="High-performance CAPTCHA solving server",
            version="2.0.0",
        )
        self.headless = headless
        self.thread_count = thread
        self.page_count = page_count
        self.proxy_support = proxy_support
        self.proxy_file = proxy_file
        self.cleanup_interval_minutes = cleanup_interval_minutes
        self.api_key = api_key
        self.enable_cache = enable_cache
        self.max_retries = max(1, max_retries)

        self.page_pool = asyncio.Queue()
        self.browser_args = [
            "--no-sandbox",
            "--disable-setuid-sandbox",
        ]
        self.camoufox = None
        self.browser = None
        self.results = {}
        self.contexts = []
        self.proxies = []
        self._proxy_index = 0
        self.max_task_num = self.thread_count * self.page_count

        # Sub-systems
        self.rate_limiter = RateLimiter(max_requests=rate_limit, window_seconds=60)
        self.stats = StatsTracker()
        self.cache = TokenCache()

        # CORS
        origins = allowed_origins if allowed_origins else ["*"]
        self.app.add_middleware(
            CORSMiddleware,
            allow_origins=origins,
            allow_credentials=True,
            allow_methods=["*"],
            allow_headers=["*"],
        )

        # Events
        self.app.add_event_handler("startup", self._startup)
        self.app.add_event_handler("shutdown", self._shutdown)

        # Routes
        self.app.get("/turnstile")(self.process_turnstile)
        self.app.get("/clearance")(self.process_clearance)
        self.app.get("/result")(self.get_result)
        self.app.get("/aws-token")(self.process_aws_token)
        self.app.get("/recaptchaV3")(self.process_recaptcha)
        self.app.post("/recaptchaV3")(self.process_recaptcha)
        self.app.get("/health")(self.health_check)
        self.app.get("/stats")(self.get_stats)
        self.app.delete("/cache")(self.flush_cache)

    # ──────────────────────────────────────────────
    #  AUTH HELPERS
    # ──────────────────────────────────────────────

    def _check_auth(self, request: Request, x_api_key: Optional[str]) -> bool:
        """Return True if auth passes (or auth is disabled)."""
        if not self.api_key:
            return True
        provided = x_api_key or request.query_params.get("api_key", "")
        return hmac.compare_digest(provided, self.api_key)

    def _require_auth(self, request: Request, x_api_key: Optional[str] = Header(None)):
        if not self._check_auth(request, x_api_key):
            raise HTTPException(
                status_code=401,
                detail={"status": "error", "error": "Invalid or missing API key"},
            )

    def _check_rate_limit(self, request: Request):
        ip = request.client.host if request.client else "unknown"
        if not self.rate_limiter.is_allowed(ip):
            raise HTTPException(
                status_code=429,
                detail={"status": "error", "error": "Rate limit exceeded. Try again later."},
            )

    # ──────────────────────────────────────────────
    #  PROXY
    # ──────────────────────────────────────────────

    def _load_proxies(self):
        if not self.proxy_support:
            return
        if not os.path.isfile(self.proxy_file):
            logger.warning(f"proxy_support active but '{self.proxy_file}' not found.")
            return
        with open(self.proxy_file) as f:
            lines = [ln.strip() for ln in f if ln.strip() and not ln.startswith("#")]
        self.proxies = lines
        logger.info(f"Loaded {len(self.proxies)} proxies from '{self.proxy_file}'")

    def _next_proxy(self):
        if not self.proxies:
            return None
        proxy = self.proxies[self._proxy_index % len(self.proxies)]
        self._proxy_index += 1
        return proxy

    async def _create_context_with_proxy(self, proxy: str = None):
        if not proxy:
            return await self.browser.new_context()
        from urllib.parse import urlparse
        parsed = urlparse(proxy)
        if not parsed.scheme or not parsed.hostname:
            logger.warning(f"Invalid proxy format: {proxy}")
            return await self.browser.new_context()
        server = f"{parsed.scheme}://{parsed.hostname}:{parsed.port}"
        if parsed.username and parsed.password:
            return await self.browser.new_context(
                proxy={"server": server, "username": parsed.username, "password": parsed.password}
            )
        return await self.browser.new_context(proxy={"server": server})

    # ──────────────────────────────────────────────
    #  BROWSER LIFECYCLE
    # ──────────────────────────────────────────────

    async def _startup(self):
        logger.info("Initializing browser...")
        try:
            await self._initialize_browser()
        except Exception as e:
            logger.error(f"Initialization failed: {e}")
            raise

    async def _shutdown(self):
        logger.info("Closing browser...")
        try:
            await self.browser.close()
        except Exception as e:
            logger.warning(f"Error closing browser: {e}")
        logger.success("Browser closed successfully")

    async def _initialize_browser(self):
        self._load_proxies()
        self.camoufox = AsyncCamoufox(
            headless=self.headless,
            exclude_addons=[DefaultAddons.UBO],
            args=self.browser_args,
        )
        self.browser = await self.camoufox.start()
        await self._build_page_pool()
        logger.success(f"Pool ready: {self.page_pool.qsize()} pages")
        asyncio.create_task(self._cleanup_results())
        asyncio.create_task(self._periodic_cleanup(self.cleanup_interval_minutes))
        asyncio.create_task(self._cache_pruner())

    async def _build_page_pool(self):
        self.contexts = []
        self._proxy_index = 0
        for _ in range(self.thread_count):
            proxy = self._next_proxy() if self.proxy_support else None
            context = await self._create_context_with_proxy(proxy)
            self.contexts.append(context)
            for _ in range(self.page_count):
                page = await context.new_page()
                await self.page_pool.put((page, context))

    async def _cache_pruner(self):
        while True:
            await asyncio.sleep(120)
            self.cache.prune()

    async def _cleanup_results(self):
        while True:
            await asyncio.sleep(300)
            now = time.time()
            to_delete = []
            to_timeout = []
            for tid, res in list(self.results.items()):
                if not isinstance(res, dict):
                    continue
                age = now - res.get("start_time", now)
                status = res.get("status", "")
                if status == "process":
                    if age > 300:
                        to_timeout.append(tid)
                else:
                    if age > 600:
                        to_delete.append(tid)
            for tid in to_timeout:
                if self.results.get(tid, {}).get("status") == "process":
                    start_t = self.results[tid].get("start_time", now)
                    elapsed = round(now - start_t, 3)
                    self.results[tid] = {
                        "status": "error",
                        "elapsed_time": elapsed,
                        "value": "timeout",
                        "message": "Task timeout: did not complete within 300 seconds",
                        "start_time": start_t,
                    }
                    self.stats.record("unknown", "timeout", elapsed)
            if to_timeout:
                logger.warning(f"[Cleanup] {len(to_timeout)} tasks marked as timeout (process > 300s)")
            for tid in to_delete:
                self.results.pop(tid, None)
            if to_delete:
                logger.info(f"[Cleanup] Removed {len(to_delete)} expired results (> 10 min)")

    async def _periodic_cleanup(self, interval_minutes: int = 10):
        DRAIN_TIMEOUT = 60

        while True:
            await asyncio.sleep(interval_minutes * 60)
            logger.info(f"[Cleanup] Starting FORCED cleanup (interval: {interval_minutes} min)...")

            collected = []
            try:
                while True:
                    item = self.page_pool.get_nowait()
                    collected.append(item)
            except asyncio.QueueEmpty:
                pass

            busy_count = self.max_task_num - len(collected)

            if busy_count > 0:
                logger.info(f"[Cleanup] Waiting for {busy_count} busy pages (max {DRAIN_TIMEOUT}s)...")
                deadline = time.time() + DRAIN_TIMEOUT
                while len(collected) < self.max_task_num and time.time() < deadline:
                    try:
                        remaining = deadline - time.time()
                        if remaining <= 0:
                            break
                        item = await asyncio.wait_for(self.page_pool.get(), timeout=remaining)
                        collected.append(item)
                    except asyncio.TimeoutError:
                        break

                still_busy = self.max_task_num - len(collected)
                if still_busy > 0:
                    logger.warning(f"[Cleanup] {still_busy} pages still busy after timeout, forcing restart")

            logger.info(f"[Cleanup] Full context restart ({len(collected)}/{self.max_task_num} pages collected)...")

            old_contexts = list(self.contexts)
            self.contexts = []

            for page, _ in collected:
                try:
                    await page.close()
                except Exception:
                    pass

            for context in old_contexts:
                try:
                    await context.close()
                except Exception:
                    pass

            stale = []
            try:
                while True:
                    stale.append(self.page_pool.get_nowait())
            except asyncio.QueueEmpty:
                pass
            if stale:
                logger.info(f"[Cleanup] Closing {len(stale)} stale pages from pool")
                for stale_page, _ in stale:
                    try:
                        await stale_page.close()
                    except Exception:
                        pass

            try:
                await self._build_page_pool()
                logger.success(f"[Cleanup] Full restart done, {self.page_pool.qsize()} pages ready")
            except Exception as e:
                logger.error(f"[Cleanup] Failed to rebuild pool: {e}, trying browser restart...")
                try:
                    try:
                        await self.browser.close()
                    except Exception:
                        pass
                    self.browser = await self.camoufox.start()
                    await self._build_page_pool()
                    logger.success(f"[Cleanup] Browser restarted, {self.page_pool.qsize()} pages ready")
                except Exception as e2:
                    logger.error(f"[Cleanup] FATAL: Browser restart failed: {e2}")

    # ──────────────────────────────────────────────
    #  DEBUG HELPERS
    # ──────────────────────────────────────────────

    async def _save_debug_on_fail(self, page, task_id: str, round_num: int, url: str):
        try:
            debug_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "debug_logs")
            os.makedirs(debug_dir, exist_ok=True)
            ts = time.strftime("%Y%m%d_%H%M%S")
            prefix = os.path.join(debug_dir, f"{ts}_{task_id[:8]}_r{round_num}")

            try:
                await page.screenshot(path=f"{prefix}.png", full_page=True)
            except Exception as e:
                logger.debug(f"[Debug] Screenshot failed: {e}")

            info = {}
            try:
                info["title"] = await page.title()
            except Exception:
                info["title"] = "N/A"
            try:
                info["url"] = page.url
            except Exception:
                info["url"] = "N/A"
            try:
                info["turnstile_widget_exists"] = await page.locator("//div[@class='cf-turnstile']").count() > 0
            except Exception:
                info["turnstile_widget_exists"] = "N/A"
            try:
                info["cf_response_value"] = await page.input_value("[name=cf-turnstile-response]", timeout=500)
            except Exception:
                info["cf_response_value"] = "not found"
            try:
                info["js_errors"] = await page.evaluate("() => window.__debugErrors || []")
            except Exception:
                info["js_errors"] = []
            try:
                info["html_snippet"] = await page.inner_html("body")
            except Exception:
                info["html_snippet"] = "N/A"

            info.update({"task_id": task_id, "target_url": url, "round": round_num, "timestamp": ts})

            with open(f"{prefix}.json", "w", encoding="utf-8") as f:
                json.dump(info, f, indent=2, ensure_ascii=False)

            logger.info(f"[Debug] Saved: {prefix}.png + .json")
        except Exception as e:
            logger.warning(f"[Debug] Failed to save debug: {e}")

    # ──────────────────────────────────────────────
    #  TURNSTILE SOLVER
    # ──────────────────────────────────────────────

    async def _solve_turnstile(self, task_id: str, url: str, sitekey: str,
                                action: str = None, cdata: str = None):
        start_time = time.time()
        page, context = await self.page_pool.get()
        try:
            url_with_slash = url if url.endswith("/") else url + "/"
            turnstile_div = (
                f'<div class="cf-turnstile" style="background:white;" data-sitekey="{sitekey}"'
                + (f' data-action="{action}"' if action else "")
                + (f' data-cdata="{cdata}"' if cdata else "")
                + "></div>"
            )
            page_data = self.HTML_TEMPLATE.replace("<!-- cf turnstile -->", turnstile_div)

            for round_num in range(1, self.max_retries + 1):
                if round_num > 1:
                    logger.info(f"[Turnstile] Round {round_num}: reloading — {task_id}")
                    if self.proxy_support and self.proxies:
                        proxy = self._next_proxy()
                        try:
                            new_context = await self._create_context_with_proxy(proxy)
                            new_page = await new_context.new_page()
                            try:
                                await page.close()
                            except Exception:
                                pass
                            try:
                                await context.close()
                            except Exception:
                                pass
                            page, context = new_page, new_context
                            logger.info(f"[Turnstile] Proxy rotated: {proxy} — {task_id}")
                        except Exception as e:
                            logger.warning(f"[Turnstile] Failed to rotate proxy: {e}")

                try:
                    await page.evaluate(
                        "() => { window.__debugErrors = []; window.onerror = (m,s,l,c,e) => { window.__debugErrors.push({msg:m,src:s,line:l,col:c}); }; }"
                    )
                except Exception:
                    pass

                try:
                    await page.unroute_all()
                except Exception:
                    pass

                await page.route(url_with_slash, lambda route: route.fulfill(body=page_data, status=200))
                await page.goto(url_with_slash)
                await page.eval_on_selector("//div[@class='cf-turnstile']", "el => el.style.width = '70px'")

                solved = False
                for attempt in range(80):  # 80 × 0.3s ≈ 24s timeout
                    try:
                        value = await page.input_value("[name=cf-turnstile-response]", timeout=400)
                        if value == "":
                            await page.locator("//div[@class='cf-turnstile']").click(timeout=400)
                            await asyncio.sleep(0.3)
                        else:
                            elapsed = round(time.time() - start_time, 3)
                            self.results[task_id] = {
                                "status": "success",
                                "elapsed_time": elapsed,
                                "value": value,
                                "solver": "turnstile",
                            }
                            self.stats.record("turnstile", "success", elapsed)
                            if self.enable_cache:
                                self.cache.set("turnstile", url, sitekey, {"value": value})
                            logger.info(f"[Turnstile] Solved (round {round_num}) — {task_id} ({elapsed}s)")
                            solved = True
                            return
                    except Exception as e:
                        logger.debug(f"[Turnstile] Round {round_num} attempt {attempt + 1} failed: {e}")

                if not solved:
                    logger.warning(
                        f"[Turnstile] Round {round_num} failed — {task_id}, "
                        f"{'retrying...' if round_num < self.max_retries else 'giving up'}"
                    )
                    await self._save_debug_on_fail(page, task_id, round_num, url_with_slash)

            elapsed = round(time.time() - start_time, 3)
            self.results[task_id] = {"status": "error", "elapsed_time": elapsed, "value": "captcha_fail"}
            self.stats.record("turnstile", "error", elapsed)
            logger.warning(f"[Turnstile] Failed after {self.max_retries} rounds — {task_id}")
        except Exception as e:
            elapsed = round(time.time() - start_time, 3)
            self.results[task_id] = {"status": "error", "elapsed_time": elapsed, "value": "captcha_fail"}
            self.stats.record("turnstile", "error", elapsed)
            logger.error(f"[Turnstile] Exception — {task_id}: {e}")
        finally:
            try:
                await page.unroute_all()
            except Exception:
                pass
            if context in self.contexts:
                await self.page_pool.put((page, context))
            else:
                logger.info(f"[Turnstile] Page discarded (context restarted by cleanup) — {task_id}")

    # ──────────────────────────────────────────────
    #  CF_CLEARANCE SOLVER
    # ──────────────────────────────────────────────

    async def _solve_clearance(self, task_id: str, url: str, timeout: int = 30):
        start_time = time.time()
        page, context = await self.page_pool.get()
        try:
            user_agent = await page.evaluate("navigator.userAgent")
            logger.info(f"[Clearance] Navigating to {url} — {task_id}")
            await page.goto(url, wait_until="domcontentloaded", timeout=timeout * 1000)

            deadline = time.time() + timeout
            cf_clearance = None
            while time.time() < deadline:
                title = await page.title()
                cookies = await context.cookies()
                cf_cookie = next((c for c in cookies if c["name"] == "cf_clearance"), None)
                if cf_cookie and "just a moment" not in title.lower():
                    cf_clearance = cf_cookie["value"]
                    break
                await asyncio.sleep(1)

            elapsed = round(time.time() - start_time, 3)

            if cf_clearance:
                all_cookies = await context.cookies()
                cookie_header = "; ".join(f"{c['name']}={c['value']}" for c in all_cookies)
                self.results[task_id] = {
                    "status": "success",
                    "elapsed_time": elapsed,
                    "cf_clearance": cf_clearance,
                    "user_agent": user_agent,
                    "cookies": cookie_header,
                    "solver": "clearance",
                }
                self.stats.record("clearance", "success", elapsed)
                logger.success(f"[Clearance] Success — {task_id} ({elapsed}s)")
            else:
                title = await page.title()
                self.results[task_id] = {
                    "status": "error",
                    "elapsed_time": elapsed,
                    "value": "clearance_fail",
                    "message": f"cf_clearance not found after {timeout}s. Page title: '{title}'",
                }
                self.stats.record("clearance", "error", elapsed)
                logger.warning(f"[Clearance] Failed — {task_id}")

        except Exception as e:
            elapsed = round(time.time() - start_time, 3)
            self.results[task_id] = {"status": "error", "elapsed_time": elapsed, "value": str(e)}
            self.stats.record("clearance", "error", elapsed)
            logger.error(f"[Clearance] Exception — {task_id}: {e}")
        finally:
            try:
                await context.clear_cookies()
            except Exception:
                pass
            try:
                await page.goto("about:blank")
            except Exception:
                pass
            if context in self.contexts:
                await self.page_pool.put((page, context))
            else:
                logger.info(f"[Clearance] Page discarded (context restarted) — {task_id}")

    # ──────────────────────────────────────────────
    #  AWS WAF TOKEN SOLVER
    # ──────────────────────────────────────────────

    _CLOUDFRONT_BLOCK_TITLES = [
        "error: the request could not be satisfied",
        "403 forbidden",
        "access denied",
        "request blocked",
    ]

    def _is_cloudfront_blocked(self, title: str) -> bool:
        t = title.lower().strip()
        return any(kw in t for kw in self._CLOUDFRONT_BLOCK_TITLES)

    async def _solve_aws_token(self, task_id: str, url: str, timeout: int = 30):
        start_time = time.time()
        page, context = await self.page_pool.get()
        _temp_context = None

        async def _navigate_and_poll(p, ctx, attempt_label: str):
            response_status = None
            final_url = url
            try:
                remaining_timeout = max(5, int(timeout - (time.time() - start_time))) * 1000
                resp = await p.goto(url, wait_until="domcontentloaded", timeout=remaining_timeout)
                response_status = resp.status if resp else None
                final_url = p.url
                logger.debug(f"[AWS-Token][{attempt_label}] HTTP {response_status} | URL: {final_url}")
            except Exception as nav_err:
                logger.debug(f"[AWS-Token][{attempt_label}] goto() error: {nav_err}")

            try:
                title_now = await p.title()
                logger.debug(f"[AWS-Token][{attempt_label}] Title: '{title_now}'")
                if self._is_cloudfront_blocked(title_now):
                    logger.warning(f"[AWS-Token][{attempt_label}] 🚫 CLOUDFRONT BLOCK: '{title_now}'")
                    return None, title_now, final_url, response_status, 0, True
            except Exception:
                title_now = ""

            deadline_poll = time.time() + max(1, timeout - (time.time() - start_time))
            waf_cookie = None
            poll_count = 0
            while time.time() < deadline_poll:
                poll_count += 1
                cookies = await ctx.cookies()
                cookie_names = [c["name"] for c in cookies]
                logger.debug(f"[AWS-Token][{attempt_label}] Poll #{poll_count} | Cookies: {cookie_names}")

                waf_cookie = next((c for c in cookies if c["name"] == "aws-waf-token"), None)
                if waf_cookie:
                    logger.debug(f"[AWS-Token][{attempt_label}] ✅ aws-waf-token found at poll #{poll_count}")
                    break

                if poll_count % 5 == 0:
                    try:
                        cur_title = await p.title()
                        cur_url = p.url
                        logger.debug(f"[AWS-Token][{attempt_label}] [5s] Title: '{cur_title}' | URL: {cur_url}")
                        if self._is_cloudfront_blocked(cur_title):
                            logger.warning(f"[AWS-Token][{attempt_label}] 🚫 Block during polling: '{cur_title}'")
                            return None, cur_title, cur_url, response_status, poll_count, True
                    except Exception:
                        pass

                await asyncio.sleep(1)

            try:
                final_title = await p.title()
            except Exception:
                final_title = title_now

            return waf_cookie, final_title, final_url, response_status, poll_count, False

        try:
            logger.info(f"[AWS-Token] Navigating to {url} — {task_id}")
            logger.debug(f"[AWS-Token] Timeout: {timeout}s | proxy_support: {self.proxy_support} | proxies: {len(self.proxies)}")

            waf_cookie, title, final_url, http_status, polls, was_blocked = await _navigate_and_poll(page, context, "no-proxy")

            if was_blocked or (not waf_cookie):
                if was_blocked:
                    logger.warning(f"[AWS-Token] IP blocked by CloudFront. Trying proxy... ({len(self.proxies)} available)")

                if self.proxies:
                    proxy_str = self._next_proxy()
                    logger.info(f"[AWS-Token] Retry with proxy: {proxy_str}")
                    try:
                        _temp_context = await self._create_context_with_proxy(proxy_str)
                        proxy_page = await _temp_context.new_page()
                        try:
                            w2, t2, u2, s2, p2, b2 = await _navigate_and_poll(proxy_page, _temp_context, f"proxy:{proxy_str}")
                            if w2:
                                waf_cookie, title, final_url, http_status, polls = w2, t2, u2, s2, p2
                                logger.info(f"[AWS-Token] ✅ Proxy bypassed CloudFront block")
                            else:
                                logger.warning(f"[AWS-Token] Proxy also failed. Title: '{t2}' | blocked: {b2}")
                        finally:
                            try:
                                await proxy_page.close()
                            except Exception:
                                pass
                    except Exception as proxy_err:
                        logger.error(f"[AWS-Token] Failed to create proxy context: {proxy_err}")
                else:
                    if was_blocked:
                        logger.error(
                            "[AWS-Token] 🚫 IP blocked by CloudFront and no proxies available!\n"
                            "         → Enable proxy_support=true in config.json and fill proxies.txt"
                        )

            elapsed = round(time.time() - start_time, 3)

            if waf_cookie:
                try:
                    all_cookies = await context.cookies() if not _temp_context else await _temp_context.cookies()
                except Exception:
                    all_cookies = []
                cookie_header = "; ".join(f"{c['name']}={c['value']}" for c in all_cookies)
                try:
                    user_agent = await page.evaluate("navigator.userAgent")
                except Exception:
                    user_agent = "unknown"
                self.results[task_id] = {
                    "status": "success",
                    "elapsed_time": elapsed,
                    "aws_waf_token": waf_cookie["value"],
                    "cookies": cookie_header,
                    "user_agent": user_agent,
                    "solver": "aws-token",
                }
                self.stats.record("aws-token", "success", elapsed)
                logger.success(f"[AWS-Token] Success — {task_id} ({elapsed}s)")
            else:
                try:
                    fail_title = title
                    fail_url = final_url
                    cookie_dump = {}
                    try:
                        remaining_cookies = await context.cookies()
                        cookie_dump = {c["name"]: c["value"][:40] for c in remaining_cookies}
                    except Exception:
                        pass

                    logger.warning(f"[AWS-Token] Failed — {task_id} | Title: '{fail_title}' | URL: {fail_url}")
                    logger.debug(f"[AWS-Token] Total polls: {polls} | elapsed: {elapsed}s | HTTP: {http_status}")
                    logger.debug(f"[AWS-Token] Cookies at failure: {cookie_dump}")

                    try:
                        debug_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "debug_logs")
                        os.makedirs(debug_dir, exist_ok=True)
                        ts = time.strftime("%Y%m%d_%H%M%S")
                        shot_path = os.path.join(debug_dir, f"{ts}_{task_id[:8]}_aws_fail.png")
                        await page.screenshot(path=shot_path, full_page=True)
                        logger.debug(f"[AWS-Token] Screenshot: {shot_path}")
                    except Exception as ss_err:
                        logger.debug(f"[AWS-Token] Screenshot failed: {ss_err}")

                    block_note = " (IP blocked by CloudFront — use proxy!)" if was_blocked else ""
                    self.results[task_id] = {
                        "status": "error",
                        "elapsed_time": elapsed,
                        "value": "waf_fail",
                        "message": (
                            f"aws-waf-token not found after {elapsed}s "
                            f"({polls} polls). HTTP {http_status}. "
                            f"Title: '{fail_title}'{block_note}"
                        ),
                    }
                    self.stats.record("aws-token", "error", elapsed)
                except Exception as diag_err:
                    logger.debug(f"[AWS-Token] Diagnosis failed: {diag_err}")
                    self.results[task_id] = {
                        "status": "error",
                        "elapsed_time": elapsed,
                        "value": "waf_fail",
                        "message": f"aws-waf-token not found after {timeout}s",
                    }
                    self.stats.record("aws-token", "error", elapsed)

        except Exception as e:
            elapsed = round(time.time() - start_time, 3)
            self.results[task_id] = {"status": "error", "elapsed_time": elapsed, "value": str(e)}
            self.stats.record("aws-token", "error", elapsed)
            logger.error(f"[AWS-Token] Exception — {task_id}: {e}")
        finally:
            if _temp_context is not None:
                try:
                    await _temp_context.close()
                except Exception:
                    pass
            try:
                await context.clear_cookies()
            except Exception:
                pass
            try:
                await page.goto("about:blank")
            except Exception:
                pass
            if context in self.contexts:
                await self.page_pool.put((page, context))
            else:
                logger.info(f"[AWS-Token] Page discarded (context restarted) — {task_id}")

    # ──────────────────────────────────────────────
    #  RECAPTCHA V3 SOLVER
    # ──────────────────────────────────────────────

    async def _solve_recaptcha(self, task_id: str, url: str, sitekey: str, action: str):
        start_time = time.time()
        browser = None
        playwright = None
        try:
            from playwright.async_api import async_playwright
            playwright = await async_playwright().start()

            proxy_args = None
            if self.proxy_support and self.proxies:
                proxy_str = self._next_proxy()
                if proxy_str:
                    from urllib.parse import urlparse
                    parsed = urlparse(proxy_str)
                    if parsed.scheme and parsed.hostname:
                        server = f"{parsed.scheme}://{parsed.hostname}:{parsed.port}"
                        if parsed.username and parsed.password:
                            proxy_args = {"server": server, "username": parsed.username, "password": parsed.password}
                        else:
                            proxy_args = {"server": server}

            logger.info(f"[reCAPTCHA] Setting up Chromium browser — {task_id}")
            browser = await playwright.chromium.launch(
                headless=self.headless,
                args=self.browser_args + ["--disable-gpu", "--disable-dev-shm-usage"],
            )

            context = await browser.new_context(
                user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
                viewport={"width": 1280, "height": 720},
                proxy=proxy_args,
            )
            page = await context.new_page()

            async def block_resources(route):
                req_type = route.request.resource_type
                if req_type in ["image", "media", "font"]:
                    try:
                        await route.abort()
                    except Exception:
                        pass
                else:
                    try:
                        await route.continue_()
                    except Exception:
                        pass

            await page.route("**/*", block_resources)

            logger.info(f"[reCAPTCHA] Opening URL: {url} — {task_id}")
            await page.goto(url, wait_until="domcontentloaded", timeout=30000)

            logger.info(f"[reCAPTCHA] Checking for reCAPTCHA script — {task_id}")

            has_recaptcha = False
            try:
                await page.wait_for_function(
                    """() => {
                        return typeof grecaptcha !== 'undefined' && typeof grecaptcha.execute === 'function';
                    }""",
                    timeout=15000,
                )
                has_recaptcha = True
            except Exception:
                pass

            if not has_recaptcha:
                logger.info(f"[reCAPTCHA] Script not detected, injecting api.js manually — {task_id}")
                inject_js = """(key) => {
                    return new Promise((res, rej) => {
                        const s = document.createElement('script');
                        s.src = 'https://www.google.com/recaptcha/api.js?render=' + key;
                        s.onload = () => {
                            const i = setInterval(() => {
                                if (typeof grecaptcha !== 'undefined' && typeof grecaptcha.execute === 'function') {
                                    clearInterval(i);
                                    res(true);
                                }
                            }, 100);
                            setTimeout(() => { clearInterval(i); rej(new Error("Timeout injecting reCAPTCHA script")); }, 10000);
                        };
                        s.onerror = () => rej(new Error("Failed to load reCAPTCHA script"));
                        document.head.appendChild(s);
                    });
                }"""
                await page.evaluate(inject_js, sitekey)
                logger.info(f"[reCAPTCHA] Script injected manually — {task_id}")
            else:
                logger.info(f"[reCAPTCHA] Script already present on page — {task_id}")

            logger.info(f"[reCAPTCHA] Executing grecaptcha.execute (action: '{action}') — {task_id}")
            solve_js = """([key, act]) => {
                return new Promise((res, rej) => {
                    grecaptcha.ready(() => {
                        grecaptcha.execute(key, { action: act })
                            .then(res)
                            .catch(err => rej(new Error(err.message || "Failed to get token")));
                    });
                });
            }"""
            token = await page.evaluate(solve_js, [sitekey, action])

            elapsed = round(time.time() - start_time, 3)
            self.results[task_id] = {
                "status": "success",
                "elapsed_time": elapsed,
                "value": token,
                "solver": "recaptchaV3",
            }
            self.stats.record("recaptchaV3", "success", elapsed)
            logger.success(f"[reCAPTCHA] Solved — {task_id} ({elapsed}s)")

        except Exception as e:
            elapsed = round(time.time() - start_time, 3)
            self.results[task_id] = {
                "status": "error",
                "elapsed_time": elapsed,
                "value": "captcha_fail",
                "message": f"Failed to solve reCAPTCHA: {str(e)}",
            }
            self.stats.record("recaptchaV3", "error", elapsed)
            logger.error(f"[reCAPTCHA] Exception — {task_id}: {e}")
        finally:
            if browser:
                try:
                    await browser.close()
                except Exception:
                    pass
            if playwright:
                try:
                    await playwright.stop()
                except Exception:
                    pass

    # ──────────────────────────────────────────────
    #  ENDPOINTS
    # ──────────────────────────────────────────────

    async def process_turnstile(
        self,
        request: Request,
        url: str = Query(...),
        sitekey: str = Query(...),
        action: str = Query(None),
        cdata: str = Query(None),
        use_cache: bool = Query(False, description="Return cached token if available"),
        x_api_key: Optional[str] = Header(None),
    ):
        self._require_auth(request, x_api_key)
        self._check_rate_limit(request)

        if not url or not sitekey:
            raise HTTPException(status_code=400, detail={"status": "error", "error": "Parameters 'url' and 'sitekey' are required"})

        # Cache hit
        if use_cache and self.enable_cache:
            cached = self.cache.get("turnstile", url, sitekey)
            if cached:
                logger.info(f"[Turnstile] Cache hit for sitekey={sitekey[:8]}...")
                return JSONResponse(content={"status": "success", "source": "cache", **cached}, status_code=200)

        if self.page_pool.qsize() == 0:
            return JSONResponse(content={"status": "error", "error": "Server busy, try again later"}, status_code=429)

        task_id = str(uuid.uuid4())
        self.results[task_id] = {"status": "process", "message": "solving turnstile", "start_time": time.time()}
        try:
            asyncio.create_task(self._solve_turnstile(task_id, url, sitekey, action, cdata))
            return JSONResponse(
                content={"task_id": task_id, "status": "accepted", "poll_url": f"/result?id={task_id}"},
                status_code=202,
            )
        except Exception as e:
            self.results.pop(task_id, None)
            return JSONResponse(content={"status": "error", "message": str(e)}, status_code=500)

    async def process_clearance(
        self,
        request: Request,
        url: str = Query(..., description="Target URL protected by Cloudflare"),
        timeout: int = Query(30, description="Max wait time in seconds (default: 30)"),
        x_api_key: Optional[str] = Header(None),
    ):
        self._require_auth(request, x_api_key)
        self._check_rate_limit(request)

        if not url:
            raise HTTPException(status_code=400, detail={"status": "error", "error": "Parameter 'url' is required"})

        if self.page_pool.qsize() == 0:
            return JSONResponse(content={"status": "error", "error": "Server busy, try again later"}, status_code=429)

        task_id = str(uuid.uuid4())
        self.results[task_id] = {"status": "process", "message": "solving clearance", "start_time": time.time()}
        try:
            asyncio.create_task(self._solve_clearance(task_id, url, timeout))
            return JSONResponse(
                content={"task_id": task_id, "status": "accepted", "poll_url": f"/result?id={task_id}"},
                status_code=202,
            )
        except Exception as e:
            self.results.pop(task_id, None)
            return JSONResponse(content={"status": "error", "message": str(e)}, status_code=500)

    async def process_aws_token(
        self,
        request: Request,
        url: str = Query(..., description="Target URL (e.g. https://example.com/page)"),
        timeout: int = Query(30, description="Max wait time in seconds"),
        x_api_key: Optional[str] = Header(None),
    ):
        self._require_auth(request, x_api_key)
        self._check_rate_limit(request)

        if not url:
            raise HTTPException(status_code=400, detail={"status": "error", "error": "Parameter 'url' is required"})

        if self.page_pool.qsize() == 0:
            return JSONResponse(content={"status": "error", "error": "Server busy, try again later"}, status_code=429)

        task_id = str(uuid.uuid4())
        self.results[task_id] = {"status": "process", "message": "fetching aws-waf-token", "start_time": time.time()}
        try:
            asyncio.create_task(self._solve_aws_token(task_id, url, timeout))
            return JSONResponse(
                content={"task_id": task_id, "status": "accepted", "poll_url": f"/result?id={task_id}"},
                status_code=202,
            )
        except Exception as e:
            self.results.pop(task_id, None)
            return JSONResponse(content={"status": "error", "message": str(e)}, status_code=500)

    async def process_recaptcha(
        self,
        request: Request,
        url: str = Query(..., description="Target URL using reCAPTCHA v3"),
        sitekey: str = Query(..., description="reCAPTCHA v3 site key"),
        action: str = Query("submit", description="reCAPTCHA v3 action name"),
        x_api_key: Optional[str] = Header(None),
    ):
        self._require_auth(request, x_api_key)
        self._check_rate_limit(request)

        if not url or not sitekey:
            raise HTTPException(status_code=400, detail={"status": "error", "error": "Parameters 'url' and 'sitekey' are required"})

        task_id = str(uuid.uuid4())
        self.results[task_id] = {"status": "process", "message": "solving recaptcha v3", "start_time": time.time()}
        try:
            asyncio.create_task(self._solve_recaptcha(task_id, url, sitekey, action))
            return JSONResponse(
                content={"task_id": task_id, "status": "accepted", "poll_url": f"/result?id={task_id}"},
                status_code=202,
            )
        except Exception as e:
            self.results.pop(task_id, None)
            return JSONResponse(content={"status": "error", "message": str(e)}, status_code=500)

    async def get_result(self, task_id: str = Query(..., alias="id")):
        if not task_id:
            return JSONResponse(content={"status": "error", "message": "Parameter id is required"}, status_code=400)
        if task_id not in self.results:
            return JSONResponse(content={"status": "error", "message": "task_id invalid or expired"}, status_code=404)

        result = self.results[task_id]

        if result.get("status") == "process":
            start_time = result.get("start_time", time.time())
            age = time.time() - start_time
            if age > 300:
                self.results[task_id] = {
                    "status": "error",
                    "elapsed_time": round(age, 3),
                    "value": "timeout",
                    "message": "Task timeout",
                }
                result = self.results[task_id]
            else:
                return JSONResponse(
                    content={**result, "elapsed_time": round(age, 3)},
                    status_code=202,
                )

        result = self.results.pop(task_id)
        if result.get("status") == "success":
            status_code = 200
        elif result.get("value") == "timeout":
            status_code = 408
        else:
            status_code = 422
        return JSONResponse(content=result, status_code=status_code)

    async def health_check(self, request: Request):
        """Returns server health, pool status, and uptime."""
        pool_size = self.page_pool.qsize()
        busy = self.max_task_num - pool_size
        active_tasks = sum(
            1 for r in self.results.values()
            if isinstance(r, dict) and r.get("status") == "process"
        )
        return JSONResponse(content={
            "status": "ok",
            "version": "2.0.0",
            "pool": {
                "total": self.max_task_num,
                "available": pool_size,
                "busy": busy,
            },
            "active_tasks": active_tasks,
            "pending_results": len(self.results),
            "proxies_loaded": len(self.proxies),
            "cache_enabled": self.enable_cache,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })

    async def get_stats(self, request: Request, x_api_key: Optional[str] = Header(None)):
        """Returns live performance statistics (auth required if api_key is set)."""
        self._require_auth(request, x_api_key)
        return JSONResponse(content=self.stats.snapshot())

    async def flush_cache(self, request: Request, x_api_key: Optional[str] = Header(None)):
        """Flush the token cache (auth required)."""
        self._require_auth(request, x_api_key)
        self.cache._store.clear()
        logger.info("[Cache] Token cache flushed")
        return JSONResponse(content={"status": "ok", "message": "Cache flushed"})


def create_app(headless, thread, page_count, proxy_support, proxy_file="proxies.txt",
               cleanup_interval_minutes=10, api_key="", rate_limit=60,
               enable_cache=False, allowed_origins=None, max_retries=2) -> FastAPI:
    server = ClearanceAPIServer(
        headless=headless,
        thread=thread,
        page_count=page_count,
        proxy_support=proxy_support,
        proxy_file=proxy_file,
        cleanup_interval_minutes=cleanup_interval_minutes,
        api_key=api_key,
        rate_limit=rate_limit,
        enable_cache=enable_cache,
        allowed_origins=allowed_origins,
        max_retries=max_retries,
    )
    return server.app


# ──────────────────────────────────────────────
#  BANNER
# ──────────────────────────────────────────────
def _print_banner():
    banner = r"""
  ____        _                _
 | __ )  ___ | |_ ___ _ __ __| |_ __ ___  _ __
 |  _ \ / _ \| __/ _ \ '__/ _` | '__/ _ \| '_ \
 | |_) | (_) | ||  __/ | | (_| | | | (_) | |_) |
 |____/ \___/ \__\___|_|  \__,_|_|  \___/| .__/
  ____        _                          |_|
 / ___|  ___ | |_   _____ _ __
 \___ \ / _ \| \ \ / / _ \ '__| 
  ___) | (_) | |\ V /  __/ |    v2.0.0
 |____/ \___/|_| \_/ \___|_|
"""
    print("\033[95m" + banner + "\033[0m")
    print("  \033[90m github.com/najibyahya/Boterdrop-Solver\033[0m")
    print("  \033[36m New in v2.0: API key auth | Rate limiting | /health | /stats | Token cache | Retry config\033[0m")
    print()


# ──────────────────────────────────────────────
#  AUTO INSTALL
# ──────────────────────────────────────────────
def _auto_install():
    import subprocess
    PACKAGES = ["fastapi==0.95.2", "uvicorn", "camoufox[fetch]", "loguru", "psutil"]
    print("\n" + "═" * 52)
    print("  🔧  Checking required dependencies...")
    print("═" * 52)
    for pkg in PACKAGES:
        try:
            pkg_import = pkg.split("==")[0].split("[")[0]
            __import__(pkg_import)
            print(f"  ✅  {pkg} already installed")
        except ImportError:
            print(f"  📦  Installing {pkg}...")
            installed = False
            for extra in [[], ["--break-system-packages"]]:
                try:
                    subprocess.check_call(
                        [sys.executable, "-m", "pip", "install", pkg] + extra,
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    )
                    installed = True
                    break
                except subprocess.CalledProcessError:
                    continue
            print(f"  {'✅' if installed else '⚠️ Install failed'}  {pkg}")

    if not _camoufox_data_exists():
        print("  🌐  Downloading Camoufox browser data...")
        import subprocess
        subprocess.check_call([sys.executable, "-m", "camoufox", "fetch"])
        print("  ✅  Camoufox downloaded")
    print("═" * 52 + "\n")


def _camoufox_data_exists():
    d1 = os.path.join(os.path.expanduser("~"), ".camoufox")
    d2 = os.path.join(os.path.expanduser("~"), ".cache", "camoufox")
    return (os.path.isdir(d1) and bool(os.listdir(d1))) or (os.path.isdir(d2) and bool(os.listdir(d2)))


def _check_xvfb(headless: bool):
    if sys.platform == "win32" or headless:
        return
    import shutil, subprocess
    if os.environ.get("DISPLAY", ""):
        print("  ✅  DISPLAY detected, GUI can run")
        return
    print("═" * 52)
    print("  ⚠️   headless=false on VPS without DISPLAY detected")
    if not shutil.which("xvfb-run"):
        print("  📦  Installing Xvfb...")
        try:
            subprocess.check_call(
                ["apt-get", "install", "-y", "xvfb"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            print("  ✅  Xvfb installed")
        except Exception:
            print("  ❌  Failed. Run manually: sudo apt-get install -y xvfb")
    print()
    print("  🚨  Run with:")
    print("       xvfb-run -a python3 api_server.py")
    print()
    print("  ℹ️   Or set headless=true in config.json")
    print("═" * 52)
    sys.exit(1)


# ──────────────────────────────────────────────
#  CONFIG
# ──────────────────────────────────────────────
CONFIG_PATH = "config.json"
CONFIG_DEFAULTS = {
    "headless": True,
    "thread": 2,
    "page_count": 1,
    "proxy_support": False,
    "proxy_file": "proxies.txt",
    "host": "0.0.0.0",
    "port": 8000,
    "debug": False,
    "cleanup_interval_minutes": 10,
    # v2.0 new settings
    "api_key": "",
    "rate_limit": 60,
    "enable_cache": False,
    "allowed_origins": ["*"],
    "max_retries": 2,
}


def _load_config() -> dict:
    try:
        with open(CONFIG_PATH) as f:
            return {**CONFIG_DEFAULTS, **json.load(f)}
    except FileNotFoundError:
        print(f"  ⚠️  {CONFIG_PATH} not found, using defaults\n")
        return dict(CONFIG_DEFAULTS)
    except json.JSONDecodeError as e:
        print(f"  ❌  Invalid {CONFIG_PATH}: {e}\n")
        return dict(CONFIG_DEFAULTS)


def _save_config(cfg: dict):
    with open(CONFIG_PATH, "w") as f:
        json.dump(cfg, f, indent=4)
    print(f"\n  💾  Config saved to {CONFIG_PATH}")


def _parse_value(key, raw, current):
    raw = raw.strip()
    if not raw:
        return current
    if isinstance(current, bool):
        return raw.lower() in ("true", "1", "y", "yes")
    if isinstance(current, int):
        try:
            return int(raw)
        except ValueError:
            return current
    return raw


def _show_config_summary(cfg: dict):
    print("═" * 60)
    print("  ⚙️   ACTIVE CONFIGURATION")
    print("═" * 60)
    labels = {
        "headless":                  ("Headless mode",                    "bool"),
        "thread":                    ("Browser instances",                 "int"),
        "page_count":                ("Pages per instance",                "int"),
        "proxy_support":             ("Proxy support",                     "bool"),
        "host":                      ("Server host",                       "str"),
        "port":                      ("Server port",                       "int"),
        "debug":                     ("Debug mode",                        "bool"),
        "cleanup_interval_minutes":  ("Cleanup interval (min)",            "int"),
        "api_key":                   ("API key (blank = disabled)",        "str"),
        "rate_limit":                ("Rate limit (req/min)",              "int"),
        "enable_cache":              ("Token cache",                       "bool"),
        "max_retries":               ("Max solve retries",                 "int"),
    }
    for i, (key, (label, _)) in enumerate(labels.items(), 1):
        val = cfg.get(key)
        display = "***" if key == "api_key" and val else val
        print(f"  [{i:>2}] {label:<40} : {display}")
    print("═" * 60)


def _interactive_config(cfg: dict) -> dict:
    _show_config_summary(cfg)
    print()
    ans = input("  ▶  Continue? [Enter/Y = yes  |  N = change] : ").strip().lower()
    if ans not in ("n", "no"):
        return cfg

    field_order = [
        "headless", "thread", "page_count", "proxy_support", "host", "port",
        "debug", "cleanup_interval_minutes", "api_key", "rate_limit", "enable_cache", "max_retries",
    ]
    labels = {
        "headless":                 "Headless mode (true/false)",
        "thread":                   "Number of threads",
        "page_count":               "Pages per instance",
        "proxy_support":            "Proxy support (true/false)",
        "host":                     "Server host",
        "port":                     "Server port",
        "debug":                    "Debug mode (true/false)",
        "cleanup_interval_minutes": "Cleanup interval (minutes)",
        "api_key":                  "API key (leave blank to disable)",
        "rate_limit":               "Rate limit (requests/minute)",
        "enable_cache":             "Token cache (true/false)",
        "max_retries":              "Max solve retries",
    }
    print("\n  ✏️   Press Enter to keep current value")
    print("─" * 60)
    new_cfg = dict(cfg)
    for key in field_order:
        raw = input(f"  {labels[key]} [{cfg.get(key)}] : ")
        new_cfg[key] = _parse_value(key, raw, cfg.get(key))

    print()
    _show_config_summary(new_cfg)
    if input("\n  💾  Save? [Y/Enter = yes  |  N = no] : ").strip().lower() not in ("n", "no"):
        _save_config(new_cfg)
    return new_cfg


def _check_port(cfg: dict) -> dict:
    import socket
    while True:
        port = cfg.get("port", 8000)
        host = cfg.get("host", "0.0.0.0")
        bind = "127.0.0.1" if host == "0.0.0.0" else host
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(1)
            in_use = s.connect_ex((bind, port)) == 0
        if not in_use:
            print(f"  ✅  Port {port} available")
            print("═" * 60 + "\n")
            break
        print(f"  ❌  Port {port} already in use!")
        try:
            new_port = int(input(f"  🔁  Alternative port : ").strip())
            cfg = dict(cfg)
            cfg["port"] = new_port
            if input(f"  💾  Save port {new_port}? [Y/Enter] : ").strip().lower() not in ("n", "no"):
                _save_config(cfg)
        except ValueError:
            print("  ⚠️  Invalid input")
    return cfg


def _check_system(cfg: dict):
    import psutil
    cpu_count = os.cpu_count() or 1
    cpu_usage = psutil.cpu_percent(interval=1)
    ram = psutil.virtual_memory()
    ram_total = ram.total / 1024**3
    ram_free = ram.available / 1024**3
    ram_pct = ram.percent
    thread = cfg.get("thread", 2)
    page_count = cfg.get("page_count", 1)
    total = thread * page_count
    est_ram = total * 0.3
    print("═" * 60)
    print("  💻  SYSTEM INFO")
    print("═" * 60)
    print(f"  🖥️  CPU  : {cpu_count} cores | usage {cpu_usage:.1f}%")
    print(f"  🧠  RAM  : {ram_total:.1f} GB | free {ram_free:.1f} GB ({ram_pct:.1f}%)")
    print(f"  📋  Config: {thread} threads × {page_count} pages = {total} slots")
    print(f"  📊  Est. browser RAM: ±{est_ram:.1f} GB")
    print("─" * 60)
    issues = []
    if thread > cpu_count:
        issues.append(f"  ⚠️  threads ({thread}) > CPU cores ({cpu_count})")
    if est_ram > ram_free * 0.85:
        issues.append(f"  ⚠️  Est. RAM ({est_ram:.1f} GB) approaching free RAM ({ram_free:.1f} GB)")
    if cpu_usage > 80:
        issues.append(f"  ⚠️  High CPU ({cpu_usage:.1f}%)")
    if issues:
        print("  ❌  Warnings:")
        for i in issues:
            print(i)
    else:
        print("  ✅  Config matches system resources")
    print("═" * 60 + "\n")


# ──────────────────────────────────────────────
#  ENTRY POINT
# ──────────────────────────────────────────────
if __name__ == "__main__":
    _print_banner()
    _auto_install()
    config = _load_config()
    config = _interactive_config(config)
    _check_xvfb(config.get("headless", True))

    print()
    print("═" * 60)
    print("  🔍  CHECKING PORT & SYSTEM RESOURCES")
    print("═" * 60)
    log_level = "DEBUG" if config.get("debug", False) else "INFO"
    logger.remove()
    logger.add(sys.stderr, level=log_level)
    logger.info(f"Log level: {log_level}")

    _check_system(config)
    config = _check_port(config)

    if config.get("api_key"):
        logger.info("API key authentication: ENABLED")
    else:
        logger.warning("API key authentication: DISABLED (set api_key in config.json to enable)")

    print("═" * 60)
    print("  🚀  Starting Boterdrop Solver v2.0...")
    print("═" * 60 + "\n")

    app = create_app(
        headless=config["headless"],
        thread=config["thread"],
        page_count=config["page_count"],
        proxy_support=config["proxy_support"],
        proxy_file=config.get("proxy_file", "proxies.txt"),
        cleanup_interval_minutes=config.get("cleanup_interval_minutes", 10),
        api_key=config.get("api_key", ""),
        rate_limit=config.get("rate_limit", 60),
        enable_cache=config.get("enable_cache", False),
        allowed_origins=config.get("allowed_origins", ["*"]),
        max_retries=config.get("max_retries", 2),
    )
    uvicorn.run(app, host=config["host"], port=config["port"])
