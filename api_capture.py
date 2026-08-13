#!/usr/bin/env python3
import argparse
import atexit
import json
import os
import re
import signal
import socket
import subprocess
import sys
import threading
import time
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from urllib.parse import quote, unquote, urlparse

try:
    import websocket
except ImportError:
    print("Can cai: pip install websocket-client")
    sys.exit(1)


WIN = sys.platform.startswith("win")


def _enable_ansi():
    if not WIN:
        return
    try:
        import ctypes
        from ctypes import wintypes
        kernel32 = ctypes.windll.kernel32
        ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
        for handle_id in (-11, -12):
            handle = kernel32.GetStdHandle(handle_id)
            mode = wintypes.DWORD()
            if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                kernel32.SetConsoleMode(handle, mode.value | ENABLE_VIRTUAL_TERMINAL_PROCESSING)
    except Exception:
        pass


_enable_ansi()


BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
BLUE = "\033[94m"
CYAN = "\033[96m"
MAGENTA = "\033[95m"
RESET = "\033[0m"
BRIGHT_BLACK = "\033[90m"


def _safe(text):
    if not isinstance(text, str):
        text = str(text)
    return text.replace("\x1b", "").replace("\r", " ").replace("\n", " ")


def _normalize_url(url):
    if not url:
        return None
    parsed = urlparse(url)
    if parsed.scheme:
        return url
    return f"https://{url}"


def _proxy_redacted_for_log(proxy_url):
    if not proxy_url:
        return ""
    try:
        p = urlparse(proxy_url)
        h = p.hostname or ""
        po = p.port
        ps = f":{po}" if po else ""
        if p.username is not None:
            return f"{p.scheme}://***:***@{h}{ps}"
        return proxy_url
    except Exception:
        return "[proxy]"


def _parse_proxy_spec(raw, default_scheme="http"):
    if not raw:
        return None
    s = str(raw).strip()
    if not s:
        return None
    ds = (default_scheme or "http").lower().split("://")[0].split("/")[0]
    if ds not in ("http", "https", "socks4", "socks5", "socks"):
        ds = "http"
    if ds == "socks":
        ds = "socks5"
    low = s.lower()
    for pfx in ("http://", "https://", "socks5://", "socks4://", "socks://"):
        if low.startswith(pfx):
            return s
    if "@" in s and "://" not in s:
        trial = f"{ds}://{s}"
        p = urlparse(trial)
        if p.hostname:
            return trial
    nc = s.count(":")
    if nc >= 3:
        host, port, user, password = s.rsplit(":", 3)
        if port.isdigit() and host and user is not None:
            uq = quote(str(user), safe="")
            pq = quote(str(password), safe="")
            return f"{ds}://{uq}:{pq}@{host}:{port}"
    if nc == 1:
        host, port = s.split(":", 1)
        if port.isdigit() and host:
            return f"{ds}://{host}:{port}"
    if s.startswith("[") and "]:" in s:
        br = s.index("]:") + 2
        host6, rest = s[:br], s[br:]
        if rest.isdigit():
            return f"{ds}://{host6}:{rest}"
    return None


def _base_domain(hostname):
    parts = [p for p in (hostname or "").lower().split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    return ".".join(parts[-2:])


def _host_matches_domain(host, root_domain):
    host = (host or "").lower()
    root = (root_domain or "").lower()
    return bool(root) and (host == root or host.endswith(f".{root}"))


def _truncate_text(text, max_bytes):
    if text is None:
        return None, False
    raw = text.encode("utf-8", errors="ignore")
    if len(raw) <= max_bytes:
        return text, False
    clipped = raw[:max_bytes]
    return clipped.decode("utf-8", errors="ignore"), True


def _truncate_base64(text, max_bytes):
    if text is None:
        return None, False
    max_chars = ((max_bytes + 2) // 3) * 4
    if len(text) <= max_chars:
        return text, False
    return text[:max_chars], True


def _extract_cookie_header(headers):
    if not isinstance(headers, dict):
        return ""
    for key, value in headers.items():
        if str(key).lower() == "cookie":
            return str(value)
    return ""


def _extract_set_cookie(headers):
    if not isinstance(headers, dict):
        return None
    for key, value in headers.items():
        if str(key).lower() == "set-cookie":
            return value
    return None


CDP_DEFAULT_PORT = 9222
DEFAULT_OUTPUT_DIR = Path("captured_requests")
DEFAULT_MAX_BODY_BYTES = 2 * 1024 * 1024
SESSION_START = datetime.now().strftime("%Y%m%d_%H%M%S")


class Color:
    RED = RED
    GREEN = GREEN
    YELLOW = YELLOW
    BLUE = BLUE
    CYAN = CYAN
    MAGENTA = MAGENTA
    BOLD = BOLD
    DIM = DIM
    RESET = RESET
    BRIGHT_BLACK = BRIGHT_BLACK


C = Color()


class Log:
    _lock = threading.Lock()
    _file = None

    @classmethod
    def set_file(cls, f):
        cls._file = f

    @classmethod
    def _write(cls, line):
        ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        with cls._lock:
            sys.stdout.write(f"{C.DIM}{ts}{C.RESET}  {line}\n")
            sys.stdout.flush()
            if cls._file:
                cls._file.write(f"[{ts}] {_safe(line)}\n")
                cls._file.flush()

    @classmethod
    def info(cls, msg):
        cls._write(f"{C.BLUE}[INFO]{C.RESET} {msg}")

    @classmethod
    def ok(cls, msg):
        cls._write(f"{C.GREEN}[ OK ]{C.RESET} {msg}")

    @classmethod
    def warn(cls, msg):
        cls._write(f"{C.YELLOW}[WARN]{C.RESET} {msg}")

    @classmethod
    def error(cls, msg):
        cls._write(f"{C.RED}[ERRR]{C.RESET} {msg}")

    @classmethod
    def step(cls, msg):
        cls._write(f"{C.CYAN}[STEP]{C.RESET} {msg}")

    @classmethod
    def record(cls, method, url, status=None):
        short = _shorten_url(url)
        sc = _status_color(status) if status else C.BRIGHT_BLACK
        status_str = f"  {sc}{status}{C.RESET}" if status else ""
        cls._write(
            f"{C.BRIGHT_BLACK}{method:8}{C.RESET}"
            f"  {C.CYAN}{short}{C.RESET}"
            f"{status_str}"
        )


def _shorten_url(url, max_len=90):
    if len(url) <= max_len:
        return url
    try:
        p = urlparse(url)
        base = f"{p.scheme}://{p.netloc}"
        path = unquote(p.path) if p.path else ""
        if path and len(url) > max_len:
            keep = max_len - len(base) - 8
            return f"{base}...{path[-keep:]}"
        return url[: max_len - 3] + "..."
    except Exception:
        return url[: max_len - 3] + "..."


def _status_color(code):
    if 200 <= code < 300:
        return C.GREEN
    if 300 <= code < 400:
        return C.CYAN
    if 400 <= code < 500:
        return C.YELLOW
    return C.RED


class RequestStore:
    def __init__(self):
        self._lock = threading.Lock()
        self._pending = {}
        self._records = []
        self._recording = False
        self._jsonl_fp = None
        self._target_url = None
        self._target_root_domain = None
        self._all_domains = False
        self._include = None
        self._exclude = None
        self._max_body_bytes = DEFAULT_MAX_BODY_BYTES
        self._method_counts = defaultdict(int)
        self._error_count = 0
        self._started_at = None
        self._ended_at = None
        self._diag_counts = defaultdict(int)
        self._diag_filtered_domains = defaultdict(int)

    def configure(self, target_url, all_domains=False, include_pattern=None, exclude_pattern=None, max_body_bytes=DEFAULT_MAX_BODY_BYTES):
        self._target_url = target_url
        host = (urlparse(target_url).hostname or "") if target_url else ""
        self._target_root_domain = _base_domain(host) if host else None
        self._all_domains = all_domains
        self._include = re.compile(include_pattern) if include_pattern else None
        self._exclude = re.compile(exclude_pattern) if exclude_pattern else None
        self._max_body_bytes = max_body_bytes
        self._diag_counts.clear()
        self._diag_filtered_domains.clear()

    def set_writer(self, fp):
        with self._lock:
            self._jsonl_fp = fp

    def set_recording(self, enabled):
        with self._lock:
            self._recording = bool(enabled)
            if enabled:
                self._started_at = datetime.now().isoformat(timespec="seconds")
                self._pending.clear()
            else:
                self._ended_at = datetime.now().isoformat(timespec="seconds")

    def _req_key(self, req_id, source_id=None):
        if source_id:
            return f"{source_id}:{req_id}"
        return str(req_id)

    def _url_filter_reason(self, url):
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            return "scheme"
        if not self._all_domains and self._target_root_domain:
            if not _host_matches_domain(parsed.hostname or "", self._target_root_domain):
                return "domain"
        if self._include and not self._include.search(url):
            return "include"
        if self._exclude and self._exclude.search(url):
            return "exclude"
        return None

    def start(self, params, source_id=None, source_meta=None):
        with self._lock:
            if not self._recording:
                return

        req = params.get("request", {})
        req_id = params.get("requestId")
        req_type = params.get("type")
        url = req.get("url", "")
        if not req_id or not url:
            return
        req_key = self._req_key(req_id, source_id=source_id)
        with self._lock:
            self._diag_counts["request_events_total"] += 1
        if req_type not in ("Fetch", "XHR"):
            with self._lock:
                self._diag_counts["drop_non_fetch_xhr"] += 1
            return
        with self._lock:
            self._diag_counts["fetch_xhr_seen"] += 1
        reason = self._url_filter_reason(url)
        if reason:
            with self._lock:
                self._diag_counts[f"drop_{reason}"] += 1
                host = urlparse(url).netloc
                if host:
                    self._diag_filtered_domains[host] += 1
            return

        now_unix = time.time()
        record = {
            "id": req_key,
            "request_id": req_id,
            "timestamp": datetime.now().isoformat(timespec="seconds"),
            "page_url": params.get("documentURL") or (source_meta or {}).get("url") or self._target_url or "about:blank",
            "source": source_meta or {},
            "resource_type": req_type,
            "request": {
                "url": url,
                "method": req.get("method", "GET"),
                "headers": dict(req.get("headers", {})),
                "payload": req.get("postData"),
            },
            "cookies": {
                "request_header": _extract_cookie_header(req.get("headers", {})),
                "associated": [],
                "response_set_cookie": None,
            },
            "response": {
                "status": None,
                "headers": {},
                "body": None,
                "base64Encoded": False,
                "truncated": False,
            },
            "timing": {
                "duration_ms": None,
            },
            "error": None,
            "_started_unix": now_unix,
        }
        with self._lock:
            if self._recording:
                self._pending[req_key] = record
                self._diag_counts["accepted"] += 1

    def update_request_extra(self, params, source_id=None):
        req_id = params.get("requestId")
        if not req_id:
            return
        req_key = self._req_key(req_id, source_id=source_id)
        with self._lock:
            rec = self._pending.get(req_key)
            if not rec:
                return
            headers = params.get("headers", {})
            if isinstance(headers, dict):
                rec["request"]["headers"].update(headers)
                if not rec["cookies"]["request_header"]:
                    rec["cookies"]["request_header"] = _extract_cookie_header(headers)
            assoc = params.get("associatedCookies", [])
            if isinstance(assoc, list):
                rec["cookies"]["associated"] = assoc

    def update_response(self, params, source_id=None):
        req_id = params.get("requestId")
        if not req_id:
            return
        req_key = self._req_key(req_id, source_id=source_id)
        with self._lock:
            rec = self._pending.get(req_key)
            if not rec:
                return
            response = params.get("response", {})
            headers = dict(response.get("headers", {}))
            rec["response"]["status"] = response.get("status")
            rec["response"]["headers"] = headers
            set_cookie = _extract_set_cookie(headers)
            if set_cookie is not None:
                rec["cookies"]["response_set_cookie"] = set_cookie

    def update_response_extra(self, params, source_id=None):
        req_id = params.get("requestId")
        if not req_id:
            return
        req_key = self._req_key(req_id, source_id=source_id)
        with self._lock:
            rec = self._pending.get(req_key)
            if not rec:
                return
            headers = params.get("headers", {})
            if isinstance(headers, dict):
                rec["response"]["headers"].update(headers)
                set_cookie = _extract_set_cookie(headers)
                if set_cookie is not None:
                    rec["cookies"]["response_set_cookie"] = set_cookie

    def has_pending(self, req_id, source_id=None):
        req_key = self._req_key(req_id, source_id=source_id)
        with self._lock:
            return req_key in self._pending

    def pending_ids(self):
        with self._lock:
            return list(self._pending.keys())

    def finalize_success(self, req_id, source_id=None, body_obj=None, body_err=None):
        req_key = self._req_key(req_id, source_id=source_id)
        with self._lock:
            rec = self._pending.pop(req_key, None)
        if not rec:
            return

        if body_obj:
            body = body_obj.get("body")
            encoded = bool(body_obj.get("base64Encoded", False))
            truncated = False
            if encoded:
                body, truncated = _truncate_base64(body, self._max_body_bytes)
            else:
                body, truncated = _truncate_text(body, self._max_body_bytes)
            rec["response"]["body"] = body
            rec["response"]["base64Encoded"] = encoded
            rec["response"]["truncated"] = truncated
        if body_err:
            rec["error"] = {"message": _safe(body_err)}

        self._finalize(rec)

    def finalize_failed(self, params, source_id=None):
        req_id = params.get("requestId")
        if not req_id:
            return
        req_key = self._req_key(req_id, source_id=source_id)
        with self._lock:
            rec = self._pending.pop(req_key, None)
        if not rec:
            return
        rec["error"] = {
            "message": params.get("errorText", "Loading failed"),
            "canceled": params.get("canceled"),
            "blocked_reason": params.get("blockedReason"),
            "cors_error_status": params.get("corsErrorStatus"),
        }
        if rec["response"]["status"] is None:
            rec["response"]["status"] = 0
        self._finalize(rec)

    def finalize_aborted_pending(self):
        pending_keys = self.pending_ids()
        for pending_key in pending_keys:
            with self._lock:
                rec = self._pending.pop(pending_key, None)
            if not rec:
                continue
            rec["error"] = {"message": "Stopped before request finished"}
            if rec["response"]["status"] is None:
                rec["response"]["status"] = 0
            self._finalize(rec)

    def finalize_pending_for_source(self, source_id):
        prefix = f"{source_id}:"
        with self._lock:
            keys = [k for k in self._pending if k.startswith(prefix)]
            self._diag_counts["flush_on_target_detach"] += len(keys)
        for k in keys:
            with self._lock:
                rec = self._pending.pop(k, None)
            if not rec:
                continue
            if rec["response"]["status"] is None:
                rec["error"] = {"message": "Tab/window closed before response", "detached": True}
                rec["response"]["status"] = 0
            elif not rec.get("error"):
                rec["error"] = {
                    "message": "Tab closed before response body could be read",
                    "detached": True,
                }
            self._finalize(rec)

    def _finalize(self, rec):
        ended = time.time()
        started = rec.pop("_started_unix", ended)
        rec["timing"]["duration_ms"] = int((ended - started) * 1000)

        method = rec["request"]["method"]
        status = rec["response"]["status"]
        is_error = bool(rec.get("error")) or (isinstance(status, (int, float)) and int(status) >= 400)

        with self._lock:
            self._records.append(rec)
            self._method_counts[method] += 1
            if is_error:
                self._error_count += 1
            fp = self._jsonl_fp
            idx = len(self._records)

        if fp:
            fp.write(json.dumps(rec, ensure_ascii=False) + "\n")
            fp.flush()

        Log.record(method, rec["request"]["url"], status=status)
        Log.info(f"stats -> total={idx} errors={self._error_count}")

    def get_records(self):
        with self._lock:
            return list(self._records)

    def summary(self):
        with self._lock:
            records = list(self._records)
            methods = dict(self._method_counts)
            errors = self._error_count
            started = self._started_at
            ended = self._ended_at or datetime.now().isoformat(timespec="seconds")

        domains = defaultdict(int)
        for rec in records:
            domains[urlparse(rec["request"]["url"]).netloc] += 1

        return {
            "session_id": SESSION_START,
            "target_url": self._target_url or "about:blank",
            "started_at": started,
            "ended_at": ended,
            "total_records": len(records),
            "total_errors": errors,
            "methods": methods,
            "domains": dict(sorted(domains.items(), key=lambda x: x[0])),
            "config": {
                "max_body_bytes": self._max_body_bytes,
                "all_domains": self._all_domains,
                "include_regex": self._include.pattern if self._include else None,
                "exclude_regex": self._exclude.pattern if self._exclude else None,
            },
            "diagnostics": self.diagnostics(),
        }

    def diagnostics(self):
        with self._lock:
            counts = dict(self._diag_counts)
            dropped_domains = dict(
                sorted(
                    self._diag_filtered_domains.items(),
                    key=lambda kv: kv[1],
                    reverse=True,
                )[:10]
            )
        return {
            "counts": counts,
            "top_filtered_domains": dropped_domains,
        }


store = RequestStore()


class CDPClient:
    def __init__(self, ws_url, name=None):
        self.ws_url = ws_url
        self.name = name or "page"
        self.ws = None
        self.running = False
        self._thread = None
        self._msg_id = 0
        self._pending = {}
        self._lock = threading.Lock()
        self._send_lock = threading.Lock()
        self._event_handler = None

    def connect(self):
        try:
            self.ws = websocket.create_connection(self.ws_url, timeout=15)
            try:
                self.ws.settimeout(None)
            except Exception:
                pass
            self.running = True
            self._thread = threading.Thread(target=self._loop, daemon=True)
            self._thread.start()
            return True
        except Exception as e:
            Log.error(f"Loi WebSocket: {e}")
            return False

    def set_event_handler(self, handler):
        self._event_handler = handler

    def _next_id(self):
        with self._lock:
            self._msg_id += 1
            return self._msg_id

    def send(self, method, params=None, wait=False, timeout=5):
        msg_id = self._next_id()
        msg = {"id": msg_id, "method": method}
        if params:
            msg["params"] = params

        waiter = None
        if wait:
            waiter = {"event": threading.Event(), "response": None}
            with self._lock:
                self._pending[msg_id] = waiter

        try:
            with self._send_lock:
                self.ws.send(json.dumps(msg))
            if not wait:
                return None
            if not waiter["event"].wait(timeout):
                with self._lock:
                    self._pending.pop(msg_id, None)
                raise TimeoutError(f"Timeout waiting for CDP response: {method}")
            resp = waiter["response"]
            if resp is None:
                return {}
            if "error" in resp:
                raise RuntimeError(f"CDP error {method}: {resp['error']}")
            return resp.get("result", {})
        except Exception as e:
            Log.error(f"Loi gui CDP: {e}")
            return None

    def _loop(self):
        try:
            while self.running:
                try:
                    data = self.ws.recv()
                    if not data:
                        continue
                    obj = json.loads(data)
                    if "id" in obj:
                        with self._lock:
                            waiter = self._pending.pop(obj["id"], None)
                        if waiter:
                            waiter["response"] = obj
                            waiter["event"].set()
                    elif "method" in obj and self._event_handler:
                        self._event_handler(obj["method"], obj.get("params", {}))
                except websocket.WebSocketTimeoutException:
                    continue
                except Exception as e:
                    if self.running:
                        Log.warn(f"CDP websocket closed for {self.name[:6]}: {_safe(e)}")
                    break
        finally:
            self.running = False

    def enable_network(self):
        try:
            r1 = self.send("Network.enable", wait=True)
            r2 = self.send("Log.enable", wait=True)
            if r1 is None or r2 is None:
                return False
            time.sleep(0.08)
            Log.ok("Network monitoring enabled")
            return True
        except Exception as e:
            Log.error(f"Khong bat duoc network monitor: {e}")
            return False

    def stop(self):
        self.running = False
        if self.ws:
            try:
                self.ws.close()
            except Exception:
                pass


class MultiTabCapture:
    def __init__(self, port, store, scan_interval_sec=0.12):
        self.port = port
        self.store = store
        self._scan_interval_sec = max(0.05, float(scan_interval_sec))
        self._lock = threading.Lock()
        self._clients = {}
        self._targets = {}
        self._running = False
        self._scan_thread = None

    def _source_meta(self, target_id):
        with self._lock:
            target = dict(self._targets.get(target_id) or {})
        return {
            "target_id": target_id,
            "title": target.get("title"),
            "url": target.get("url"),
        }

    def _fetch_body_worker(self, target_id, client, req_id):
        body_obj = None
        body_err = None
        try:
            body_obj = client.send("Network.getResponseBody", {"requestId": req_id}, wait=True, timeout=7)
        except Exception as e:
            body_err = str(e)
        self.store.finalize_success(req_id, source_id=target_id, body_obj=body_obj, body_err=body_err)

    def _on_event(self, target_id, client, method, params):
        source_meta = self._source_meta(target_id)
        if method == "Network.requestWillBeSent":
            self.store.start(params, source_id=target_id, source_meta=source_meta)
        elif method == "Network.requestWillBeSentExtraInfo":
            self.store.update_request_extra(params, source_id=target_id)
        elif method == "Network.responseReceived":
            self.store.update_response(params, source_id=target_id)
        elif method == "Network.responseReceivedExtraInfo":
            self.store.update_response_extra(params, source_id=target_id)
        elif method == "Network.loadingFinished":
            req_id = params.get("requestId")
            if req_id and self.store.has_pending(req_id, source_id=target_id):
                threading.Thread(
                    target=self._fetch_body_worker,
                    args=(target_id, client, req_id),
                    daemon=True,
                ).start()
        elif method == "Network.loadingFailed":
            self.store.finalize_failed(params, source_id=target_id)

    def _attach_target(self, target):
        target_id = target.get("id")
        ws_url = target.get("webSocketDebuggerUrl")
        if not target_id or not ws_url:
            return False

        client = CDPClient(ws_url, name=target_id)
        if not client.connect():
            return False

        client.set_event_handler(
            lambda method, params, tid=target_id, c=client: self._on_event(tid, c, method, params)
        )
        if not client.enable_network():
            client.stop()
            return False

        with self._lock:
            self._clients[target_id] = client
            self._targets[target_id] = {
                "title": target.get("title"),
                "url": target.get("url"),
            }
        Log.info(
            f"Attach tab[{target_id[:6]}]: title='{target.get('title', '')}' url='{target.get('url', '')}'"
        )
        return True

    def _detach_target(self, target_id):
        with self._lock:
            client = self._clients.pop(target_id, None)
            self._targets.pop(target_id, None)
        if client:
            client.stop()
            Log.info(f"Detach tab[{target_id[:6]}]")
        self.store.finalize_pending_for_source(target_id)

    def _sync_targets(self):
        targets = list_page_targets(self.port)
        live_ids = set()
        for target in targets:
            target_id = target.get("id")
            if not target_id:
                continue
            live_ids.add(target_id)
            dead_client = None
            with self._lock:
                existing = self._clients.get(target_id)
                if existing and not existing.running:
                    dead_client = self._clients.pop(target_id, None)
                    self._targets.pop(target_id, None)
                    existing = None
                if existing:
                    self._targets[target_id] = {
                        "title": target.get("title"),
                        "url": target.get("url"),
                    }
            if dead_client:
                dead_client.stop()
                Log.warn(f"CDP disconnected tab[{target_id[:6]}], dang attach lai...")
                self.store.finalize_pending_for_source(target_id)
            if not existing:
                self._attach_target(target)

        with self._lock:
            known_ids = list(self._clients.keys())
        for known_id in known_ids:
            if known_id not in live_ids:
                self._detach_target(known_id)

    def start(self):
        if self._running:
            return
        self._running = True
        self._sync_targets()
        self._scan_thread = threading.Thread(target=self._scan_loop, daemon=True)
        self._scan_thread.start()

    def _scan_loop(self):
        while self._running:
            try:
                self._sync_targets()
            except Exception as e:
                Log.warn(f"Target sync warning: {e}")
            time.sleep(self._scan_interval_sec)

    def active_client_count(self):
        with self._lock:
            return sum(1 for c in self._clients.values() if c.running)

    def stop(self):
        self._running = False
        if self._scan_thread:
            self._scan_thread.join(timeout=1)
        with self._lock:
            ids = list(self._clients.keys())
        for target_id in ids:
            self._detach_target(target_id)


def find_chrome_exe():
    if WIN:
        candidates = [
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            os.path.join(os.getenv("LOCALAPPDATA", ""), "Google", "Chrome", "Application", "chrome.exe"),
        ]
        for p in candidates:
            if os.path.isfile(p):
                return p
    return None


def get_chrome_user_data_dir():
    if WIN:
        base = os.getenv("LOCALAPPDATA", "")
        p = os.path.join(base, "Google", "Chrome", "User Data")
        if os.path.isdir(p):
            return p
    return None


def _http_get_json(url, timeout=5):
    import urllib.request
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    with opener.open(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def _http_put_json(url, timeout=5):
    import urllib.request
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(
        url,
        data=b"",
        method="PUT",
        headers={"Accept": "application/json"},
    )
    with opener.open(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def get_browser_debug_info(port, timeout=0.3):
    try:
        data = _http_get_json(f"http://127.0.0.1:{port}/json/version", timeout=timeout)
    except Exception:
        return None
    if data.get("webSocketDebuggerUrl"):
        return data
    return None


def is_port_open(port, host="127.0.0.1", timeout=0.25):
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def find_available_debug_port(preferred_port):
    seen = set()
    for p in [preferred_port, *range(9222, 9331), *range(9331, 9431)]:
        if p in seen:
            continue
        seen.add(p)
        if p > 0 and not is_port_open(p):
            return p
    return None


def find_active_debug_port(preferred_port):
    seen = set()
    quick_candidates = []

    def _add_port(p):
        if p and p > 0 and p not in seen:
            seen.add(p)
            quick_candidates.append(p)

    _add_port(preferred_port)
    for p in range(preferred_port - 3, preferred_port + 4):
        _add_port(p)
    for p in range(9222, 9231):
        _add_port(p)
    _add_port(9333)

    for p in quick_candidates:
        if get_browser_debug_info(p, timeout=0.2):
            return p

    for p in range(9222, 9331):
        if p in seen:
            continue
        if get_browser_debug_info(p, timeout=0.12):
            return p
    return None


def is_chrome_running():
    if not WIN:
        return False
    try:
        out = subprocess.check_output(
            ["tasklist", "/FI", "IMAGENAME eq chrome.exe"],
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="ignore",
        )
        return "chrome.exe" in out.lower()
    except Exception:
        return False


def get_isolated_user_data_dir():
    base = os.getenv("LOCALAPPDATA") or os.getenv("TEMP") or "."
    # Keep one dedicated profile so extensions and settings survive restarts.
    p = Path(base) / "ClawApiCaptureChromeDebug"
    p.mkdir(parents=True, exist_ok=True)
    return str(p)


def list_page_targets(port):
    try:
        targets = _http_get_json(f"http://127.0.0.1:{port}/json/list", timeout=3)
    except Exception:
        return []
    if not isinstance(targets, list):
        return []
    return [t for t in targets if isinstance(t, dict) and t.get("type") == "page"]


def open_new_tab(port, target_url):
    encoded = quote(target_url, safe=":/?&=#%")
    endpoint = f"http://127.0.0.1:{port}/json/new?{encoded}"
    try:
        return _http_put_json(endpoint, timeout=4)
    except Exception:
        pass
    try:
        return _http_get_json(endpoint, timeout=4)
    except Exception:
        return None


def choose_page_target(port, preferred_url=None):
    targets = list_page_targets(port)
    if not targets:
        return None
    if preferred_url:
        for t in reversed(targets):
            if t.get("url", "").startswith(preferred_url):
                if t.get("webSocketDebuggerUrl"):
                    return t
    for t in reversed(targets):
        if t.get("webSocketDebuggerUrl"):
            return t
    return None


def activate_page_target(port, target_id):
    if not target_id:
        return False
    try:
        _http_get_json(f"http://127.0.0.1:{port}/json/activate/{target_id}", timeout=2)
        return True
    except Exception:
        try:
            import urllib.request
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            req = urllib.request.Request(f"http://127.0.0.1:{port}/json/activate/{target_id}")
            with opener.open(req, timeout=2):
                pass
            return True
        except Exception:
            return False


def choose_page_ws_url(port, preferred_url=None):
    target = choose_page_target(port, preferred_url=preferred_url)
    if target:
        return target.get("webSocketDebuggerUrl")
    return None


def start_chrome_debug(port, startup_url, use_main_profile=True, proxy_url=None, proxy_bypass=None):
    chrome_exe = find_chrome_exe()
    if not chrome_exe:
        Log.error("Khong tim thay chrome.exe")
        return False
    if use_main_profile:
        user_data_dir = get_chrome_user_data_dir()
        if user_data_dir:
            Log.info(f"Dung user data: {user_data_dir}")
    else:
        user_data_dir = get_isolated_user_data_dir()
        Log.warn(f"Dung isolated user data (persistent): {user_data_dir}")
    try:
        args = [
            chrome_exe,
            f"--remote-debugging-port={port}",
            "--remote-debugging-address=127.0.0.1",
            f"--user-data-dir={user_data_dir}" if user_data_dir else "",
            "--profile-directory=Default" if (user_data_dir and use_main_profile) else "",
            "--remote-allow-origins=*",
            "--no-first-run",
            "--no-default-browser-check",
            "--new-window",
        ]
        if proxy_url:
            args.append(f"--proxy-server={proxy_url}")
            Log.info(f"Su dung proxy: {_proxy_redacted_for_log(proxy_url)}")
        if proxy_bypass:
            args.append(f"--proxy-bypass-list={proxy_bypass}")
            Log.info(f"Proxy bypass: {proxy_bypass}")
        args.append(startup_url or "about:blank")
        proc = subprocess.Popen([a for a in args if a], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception as e:
        Log.error(f"Khong mo duoc Chrome: {_safe(e)}")
        return False
    Log.info(f"Da khoi dong Chrome (port {port})...")
    for i in range(45):
        time.sleep(1)
        if get_browser_debug_info(port, timeout=1.0):
            Log.ok(f"Chrome san sang (port {port})")
            return True
        if proc.poll() is not None:
            Log.error(f"Chrome da thoat som (exit={proc.returncode}).")
            return False
    Log.error(f"Chrome da mo nhung khong thay CDP o port {port}. Hay thu --port khac neu port bi chiem.")
    return False


def _build_summary(entries, target_url, store_summary=None):
    if store_summary:
        return store_summary

    domains = defaultdict(int)
    methods = defaultdict(int)
    errors = 0
    for e in entries:
        req = e.get("request", {})
        resp = e.get("response", {})
        method = req.get("method", "GET")
        url = req.get("url", "")
        methods[method] += 1
        domains[urlparse(url).netloc] += 1
        status = resp.get("status")
        if e.get("error") or (isinstance(status, (int, float)) and int(status) >= 400):
            errors += 1

    return {
        "session_id": SESSION_START,
        "target_url": target_url or "about:blank",
        "started_at": None,
        "ended_at": datetime.now().isoformat(timespec="seconds"),
        "total_records": len(entries),
        "total_errors": errors,
        "methods": dict(methods),
        "domains": dict(sorted(domains.items(), key=lambda x: x[0])),
    }


def _save_json(entries, summary, output_dir):
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    fp = output_dir / "requests.json"
    with open(fp, "w", encoding="utf-8") as f:
        json.dump(
            {"summary": summary, "records": entries},
            f,
            indent=2,
            ensure_ascii=False,
        )
    return fp


def _save_markdown(entries, summary, output_dir):
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    fp = output_dir / "requests.md"
    with open(fp, "w", encoding="utf-8", errors="replace") as f:
        f.write(f"# API Capture Report\n\n")
        f.write(f"- Session: `{summary.get('session_id')}`\n")
        f.write(f"- Target: `{summary.get('target_url')}`\n")
        f.write(f"- Started: `{summary.get('started_at')}`\n")
        f.write(f"- Ended: `{summary.get('ended_at')}`\n")
        f.write(f"- Total records: `{summary.get('total_records')}`\n")
        f.write(f"- Total errors: `{summary.get('total_errors')}`\n\n")

        f.write("## HTTP Methods\n")
        for m, c in summary.get("methods", {}).items():
            f.write(f"- `{m}`: {c}\n")
        f.write("\n## Domains\n")
        for d, c in summary.get("domains", {}).items():
            f.write(f"- `{d}`: {c}\n")

        f.write("\n## Requests Detail\n\n")
        for i, e in enumerate(entries, 1):
            req = e.get("request", {})
            resp = e.get("response", {})
            f.write(f"### {i}. {req.get('method')} {req.get('url')}\n\n")
            f.write(f"- id: `{e.get('id')}`\n")
            f.write(f"- resource_type: `{e.get('resource_type')}`\n")
            f.write(f"- page_url: `{e.get('page_url')}`\n")
            f.write(f"- status: `{resp.get('status')}`\n")
            f.write(f"- duration_ms: `{e.get('timing', {}).get('duration_ms')}`\n")
            f.write(f"- truncated: `{resp.get('truncated')}`\n\n")

            f.write("#### Request Headers\n```json\n")
            f.write(json.dumps(req.get("headers", {}), ensure_ascii=False, indent=2))
            f.write("\n```\n\n")

            f.write("#### Payload\n```text\n")
            f.write((req.get("payload") or ""))
            f.write("\n```\n\n")

            f.write("#### Cookies\n```json\n")
            f.write(json.dumps(e.get("cookies", {}), ensure_ascii=False, indent=2))
            f.write("\n```\n\n")

            f.write("#### Response Headers\n```json\n")
            f.write(json.dumps(resp.get("headers", {}), ensure_ascii=False, indent=2))
            f.write("\n```\n\n")

            f.write("#### Response Body\n```text\n")
            f.write((resp.get("body") or ""))
            f.write("\n```\n\n")

            f.write("#### Error\n```json\n")
            f.write(json.dumps(e.get("error"), ensure_ascii=False, indent=2))
            f.write("\n```\n\n---\n\n")
    return fp


def _print_banner():
    print(f"\n{C.CYAN}{C.BOLD}  ============================================{C.RESET}")
    print(f"{C.CYAN}{C.BOLD}     API CATCHER  |  Chrome CDP Edition{C.RESET}")
    print(f"{C.CYAN}{C.BOLD}  ============================================{C.RESET}\n")


def _print_help():
    print(f"  {C.DIM}python api_capture.py [url] [options]{C.RESET}")
    print(f"  {C.DIM}Options:{C.RESET}")
    print(f"  {C.DIM}  --port N                Debug port (default: {CDP_DEFAULT_PORT}){C.RESET}")
    print(f"  {C.DIM}  --output DIR            Output directory (default: {DEFAULT_OUTPUT_DIR}){C.RESET}")
    print(f"  {C.DIM}  --max-body-bytes N      Body limit per response (default: {DEFAULT_MAX_BODY_BYTES}){C.RESET}")
    print(f"  {C.DIM}  --all-domains           Capture all domains (default behavior){C.RESET}")
    print(f"  {C.DIM}  --target-domain-only    Capture only target root domain{C.RESET}")
    print(f"  {C.DIM}  --include-regex PAT     Include URL regex{C.RESET}")
    print(f"  {C.DIM}  --exclude-regex PAT     Exclude URL regex{C.RESET}")
    print(f"  {C.DIM}  --isolated-profile      Use persistent profile separate from main Chrome{C.RESET}")
    print(f"  {C.DIM}  --scan-interval SEC     Poll /json/list interval (default: 0.12){C.RESET}")
    print(f"  {C.DIM}  --proxy SPEC           host:port | host:port:user:pass | user:pass@host:port{C.RESET}")
    print(f"  {C.DIM}                        | URL day du | duong dan file + --proxy-index{C.RESET}")
    print(f"  {C.DIM}  --proxy-type SCHEME    http|https|socks5|socks4 khi SPEC khong co scheme{C.RESET}")
    print(f"  {C.DIM}  --proxy-index N        Dong thu N trong file (mac dinh 1){C.RESET}")
    print(f"  {C.DIM}  --proxy-bypass LIST    localhost;*.local{C.RESET}\n")


def _parse_args():
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("url", nargs="?")
    parser.add_argument("--port", type=int, default=CDP_DEFAULT_PORT)
    parser.add_argument("--output", default=str(DEFAULT_OUTPUT_DIR))
    parser.add_argument("--max-body-bytes", type=int, default=DEFAULT_MAX_BODY_BYTES)
    parser.add_argument("--all-domains", action="store_true")
    parser.add_argument("--target-domain-only", action="store_true")
    parser.add_argument("--include-regex")
    parser.add_argument("--exclude-regex")
    parser.add_argument("--isolated-profile", action="store_true")
    parser.add_argument(
        "--scan-interval",
        type=float,
        default=0.12,
        help="Seconds between CDP target list polls (lower catches short-lived extension popups)",
    )
    parser.add_argument("--proxy")
    parser.add_argument(
        "--proxy-type",
        default="http",
        choices=("http", "https", "socks5", "socks4", "socks"),
    )
    parser.add_argument("--proxy-index", type=int, default=1, help="1-based line when --proxy is a file")
    parser.add_argument("--proxy-bypass")
    parser.add_argument("-h", "--help", action="store_true")
    return parser.parse_args()


def _wait_for_stop_event(stop_event):
    while not stop_event.is_set():
        try:
            cmd = input().strip().lower()
        except EOFError:
            Log.warn("Console input closed; capture van tiep tuc. Dung Ctrl+C de luu va thoat.")
            return
        except KeyboardInterrupt:
            stop_event.set()
            return
        if cmd in ("q", "quit", "stop", "s"):
            Log.info("Nhan lenh dung tu console.")
            stop_event.set()
            return
        if cmd:
            print("Dang ghi. Go q roi ENTER de dung va luu file.")


def main():
    opts = _parse_args()
    if opts.help:
        _print_help()
        return 0

    url = _normalize_url(opts.url)
    output_dir = Path(opts.output)
    output_dir.mkdir(parents=True, exist_ok=True)
    session_dir = output_dir / f"session_{SESSION_START}"
    session_dir.mkdir(parents=True, exist_ok=True)

    try:
        if opts.include_regex:
            re.compile(opts.include_regex)
        if opts.exclude_regex:
            re.compile(opts.exclude_regex)
    except re.error as e:
        Log.error(f"Regex khong hop le: {e}")
        return 1

    proxy_resolved = None
    if opts.proxy:
        ps = str(opts.proxy).strip()
        pth = None
        if ps.lower().startswith("file:"):
            q = urlparse(ps)
            pth = unquote(q.path or "")
            if WIN and len(pth) >= 3 and pth[0] == "/" and pth[2] == ":":
                pth = pth[1:]
        elif os.path.isfile(os.path.expanduser(ps)):
            pth = os.path.expanduser(ps)
        if pth:
            if not os.path.isfile(pth):
                Log.error(f"Khong doc duoc file proxy: {pth}")
                return 1
            want = max(1, int(opts.proxy_index or 1))
            line = None
            seen = 0
            with open(pth, encoding="utf-8", errors="replace") as pf:
                for ln in pf:
                    t = ln.strip()
                    if t and not t.startswith("#"):
                        seen += 1
                        if seen == want:
                            line = t
                            break
            if not line:
                Log.error(f"File proxy khong co dong hop le thu {want}")
                return 1
            ps = line
        proxy_resolved = _parse_proxy_spec(ps, default_scheme=opts.proxy_type)
        if not proxy_resolved:
            Log.error("Khong hieu dinh dang --proxy")
            return 1

    effective_all_domains = True
    if opts.target_domain_only:
        effective_all_domains = False
    if opts.all_domains:
        effective_all_domains = True

    _print_banner()
    print(f"  {C.DIM}Target:  {C.CYAN}{url or 'about:blank'}{C.RESET}")
    print(f"  {C.DIM}Port:    {C.CYAN}{opts.port}{C.RESET}")
    print(f"  {C.DIM}Output:  {C.CYAN}{output_dir}{C.RESET}")
    print(f"  {C.DIM}Session: {C.CYAN}{session_dir.name}{C.RESET}")
    print(f"  {C.DIM}Scope:   {C.CYAN}{'all domains' if effective_all_domains else 'target domain only'}{C.RESET}")
    if proxy_resolved:
        print(f"  {C.DIM}Proxy:   {C.CYAN}{_proxy_redacted_for_log(proxy_resolved)}{C.RESET}\n")
    else:
        print()

    state = "PREPARE_BROWSER"
    Log.info(f"State = {state}")
    Log.info("Dang quet nhanh cac CDP port...")

    active_port = find_active_debug_port(opts.port)
    if active_port:
        if active_port != opts.port:
            Log.warn(f"Phat hien Chrome debug o port {active_port}, se dung port nay")
        else:
            Log.ok(f"Phat hien Chrome debug o port {active_port}")
        if proxy_resolved:
            Log.warn("--proxy bo qua: Chrome debug da mo; dong het Chrome roi chay lai de ap dung proxy.")
        debug_port = active_port
    else:
        Log.step("Khong thay Chrome debug, dang mo Chrome...")
        launch_port = opts.port
        if is_port_open(launch_port):
            next_port = find_available_debug_port(launch_port)
            if not next_port:
                Log.error("Khong tim thay port trong de mo Chrome debug.")
                return 1
            Log.warn(f"Port {launch_port} dang bi chiem nhung khong phai CDP; chuyen sang port {next_port}.")
            launch_port = next_port
        use_main_profile = not opts.isolated_profile
        if use_main_profile and is_chrome_running():
            Log.warn("Chrome dang mo thuong, profile chinh co the bi lock.")
            Log.warn("Dang thu fallback sang isolated profile de bat debug.")
            use_main_profile = False

        if not start_chrome_debug(
            launch_port,
            url or "about:blank",
            use_main_profile=use_main_profile,
            proxy_url=proxy_resolved,
            proxy_bypass=opts.proxy_bypass,
        ):
            if use_main_profile:
                Log.warn("Thu lai voi isolated profile...")
                if not start_chrome_debug(
                    launch_port,
                    url or "about:blank",
                    use_main_profile=False,
                    proxy_url=proxy_resolved,
                    proxy_bypass=opts.proxy_bypass,
                ):
                    return 1
            else:
                return 1

        debug_port = find_active_debug_port(launch_port)
        if not debug_port:
            Log.error("Khong tim thay CDP endpoint sau khi mo Chrome.")
            Log.error("Neu ban can dung profile chinh, hay dong tat ca Chrome roi chay lai.")
            return 1

    selected_target = None
    if url:
        tab = open_new_tab(debug_port, url)
        if tab and tab.get("webSocketDebuggerUrl"):
            selected_target = tab
        else:
            selected_target = choose_page_target(debug_port, url)
    else:
        selected_target = choose_page_target(debug_port, None)

    if not selected_target:
        Log.error("Khong tim thay page target de attach CDP")
        return 1

    target_id = selected_target.get("id") if selected_target else None
    if activate_page_target(debug_port, target_id):
        time.sleep(0.2)
    if selected_target:
        Log.info(
            f"Dang focus tab: title='{selected_target.get('title', '')}' "
            f"url='{selected_target.get('url', '')}'"
        )

    log_file = session_dir / "capture_log.txt"
    jsonl_file = session_dir / "requests.jsonl"
    jsonl_fp = open(jsonl_file, "w", encoding="utf-8")
    log_fp = open(log_file, "w", encoding="utf-8")
    Log.set_file(log_fp)
    atexit.register(lambda: Log.set_file(None))

    store.configure(
        target_url=url,
        all_domains=effective_all_domains,
        include_pattern=opts.include_regex,
        exclude_pattern=opts.exclude_regex,
        max_body_bytes=opts.max_body_bytes,
    )
    store.set_writer(jsonl_fp)
    store.set_recording(False)

    multi = MultiTabCapture(debug_port, store, scan_interval_sec=opts.scan_interval)
    multi.start()
    if multi.active_client_count() == 0:
        Log.error("Khong attach duoc tab nao de monitor network.")
        jsonl_fp.close()
        log_fp.close()
        Log.set_file(None)
        return 1
    Log.ok(f"Dang monitor {multi.active_client_count()} tab/page")

    state = "WAIT_START"
    Log.info(f"State = {state}")
    print("Browser san sang. Ban thao tac thoai mai (click, login, cai extension).")
    print("Nhap y de bat dau ghi, n de thoat.")
    while True:
        try:
            choice = input("> ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            choice = "n"
        if choice in ("y", "n"):
            break
        print("Vui long nhap y hoac n.")

    if choice == "n":
        Log.warn("Da huy theo yeu cau (n).")
        multi.stop()
        jsonl_fp.close()
        log_fp.close()
        Log.set_file(None)
        try:
            jsonl_file.unlink(missing_ok=True)
        except Exception:
            pass
        try:
            log_file.unlink(missing_ok=True)
        except Exception:
            pass
        try:
            session_dir.rmdir()
        except Exception:
            pass
        return 0

    state = "RECORDING"
    Log.info(f"State = {state}")
    store.set_recording(True)
    stop_event = threading.Event()

    def _on_signal(signum, frame):
        stop_event.set()

    old_sigint = signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)

    print("\nDang ghi request realtime...")
    print("Go q roi ENTER de dung va luu file. Ctrl+C cung se luu.\n")
    stop_thread = threading.Thread(target=_wait_for_stop_event, args=(stop_event,), daemon=True)
    stop_thread.start()

    no_client_since = None
    try:
        while not stop_event.is_set():
            time.sleep(0.2)
            active_clients = multi.active_client_count()
            if active_clients == 0:
                if no_client_since is None:
                    no_client_since = time.time()
                    Log.warn("Tam thoi khong co tab nao attach CDP. Dang cho tab/page moi...")
            else:
                if no_client_since is not None:
                    waited = int((time.time() - no_client_since) * 1000)
                    Log.ok(f"Da attach lai tab/page. Tiep tuc capture (wait={waited}ms).")
                no_client_since = None
    except KeyboardInterrupt:
        stop_event.set()

    store.set_recording(False)
    time.sleep(0.5)
    store.finalize_aborted_pending()
    stop_thread.join(timeout=1)

    state = "STOP_AND_EXPORT"
    Log.info(f"State = {state}")
    time.sleep(0.5)

    multi.stop()
    signal.signal(signal.SIGINT, old_sigint)

    jsonl_fp.close()
    summary = _build_summary(store.get_records(), target_url=url, store_summary=store.summary())
    fp_json = _save_json(store.get_records(), summary, session_dir)
    fp_md = _save_markdown(store.get_records(), summary, session_dir)
    Log.set_file(None)
    log_fp.close()

    diag = summary.get("diagnostics", {}).get("counts", {})
    if summary.get("total_records", 0) == 0:
        if diag.get("request_events_total", 0) == 0:
            Log.warn("Khong nhan duoc network event nao tren tab dang attach.")
            Log.warn("Hay thao tac tren dung tab Chrome ma tool vua focus/mo.")
        elif diag.get("fetch_xhr_seen", 0) == 0:
            Log.warn("Co network event, nhung khong co Fetch/XHR (co the la WebSocket/Document).")
        elif diag.get("drop_domain", 0) > 0 and not effective_all_domains:
            Log.warn("Co Fetch/XHR nhung bi loc boi domain filter.")
            Log.warn("Thu chay them --all-domains de bat request domain ngoai.")
        elif diag.get("drop_include", 0) > 0:
            Log.warn("Co request nhung bi loai bo boi include-regex.")
        elif diag.get("drop_exclude", 0) > 0:
            Log.warn("Co request nhung bi loai bo boi exclude-regex.")

    Log.ok("HOAN TAT")
    print(f"  JSONL: {jsonl_file}")
    print(f"  JSON:  {fp_json}")
    print(f"  MD:    {fp_md}")
    print(f"  LOG:   {log_file}\n")
    try:
        from api_compiler import analyze_traffic, generate_r1zax_api_client
        records = store.get_records()
        if records:
            endpoints = analyze_traffic(records)
            out_code = session_dir / "api-client.js"
            generate_r1zax_api_client(endpoints, out_code)
            Log.ok(f"Tu dong bien dich {len(endpoints)} API endpoints sang R1zaX Client: {out_code}")
    except Exception as ex:
        Log.warn(f"Khong the tu dong bien dich R1zaX Client: {ex}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
