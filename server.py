#!/usr/bin/env python3
"""Trinity - sunucu (bağımlılıksız, yalnızca Python 3.9+ standart kütüphanesi)

- public/ klasörünü statik olarak sunar
- RHEL sunuculardan agentless (SSH) günlük log ve metrik toplar, kural motoru + GenAI (GPT) ile analiz eder
- GenAI bağlantısı arayüzden girilir: token servisi (TMS) → chat/completions (Ayarlar → GenAI bağlantısı)
  Bağlantı yoksa DEMO modunda kural motoru çalışır.

Çalıştırma:   python3 server.py     (ayarlar .env + data/*.json)
"""
from __future__ import annotations

import json
import mimetypes
import os
import re
import signal
import sys
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

from unixai.env import ROOT, env, load_env

load_env()

from unixai import (a2a, agent, live, oplog, tracing, analyzer, audit, auth, collector, connection, demo, diagnostics, genai, inventory,  # noqa: E402
                    logger, mcp_hub, morpheus, notify, prompts, runs, satellite, settings, shield, usage)
from unixai.errors import ApiError  # noqa: E402

PORT = int(env("PORT", "3000") or 3000)
HOST = env("HOST", "0.0.0.0")
PUBLIC_DIR = (ROOT / "public").resolve()
USER_HEADER = env("USER_HEADER").lower()
PUBLIC_ROUTES = {"POST /api/auth/login", "POST /api/auth/logout", "GET /api/auth/me", "GET /api/health"}
ADMIN_RE = re.compile(r"^/api/(limits|prompts|connection|settings|servers|runs|integrations|mcp|agent/settings|shields)(/|$)")
# Servisler arası erişim (MCP sunucusu, otomasyon): Authorization: Bearer <UNIXAI_API_TOKEN> (virgülle birden fazla, ≥16 karakter)
API_TOKENS = [t.strip() for t in env("UNIXAI_API_TOKEN").split(",") if len(t.strip()) >= 16]
# X-Forwarded-For yalnızca bu adreslerden gelirse dikkate alınır (önündeki nginx/haproxy); yoksa istemci IP'si taklit edilebilir
TRUSTED_PROXIES = {p.strip() for p in (env("TRUSTED_PROXIES", "127.0.0.1,::1") or "").split(",") if p.strip()}


def api_session(headers):
    import hashlib
    import hmac
    m = re.match(r"^Bearer\s+(.+)$", headers.get("authorization") or "", re.I)
    if not m or not API_TOKENS:
        return None
    given = hashlib.sha256(m.group(1).strip().encode()).digest()
    if any(hmac.compare_digest(given, hashlib.sha256(t.encode()).digest()) for t in API_TOKENS):
        return {"username": (headers.get("x-unixai-client") or "api")[:40], "displayName": "API", "isAdmin": True, "isApi": True}
    return None

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "same-origin",
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
                               "font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'",
}
MIME = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "application/javascript; charset=utf-8",
        ".json": "application/json; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png", ".ico": "image/x-icon"}


def mode() -> str:
    return "genai" if genai.is_configured() else "demo"


def is_admin_route(method: str, path: str) -> bool:
    return method != "GET" and bool(ADMIN_RE.match(path)) and path != "/api/connection/test"


def ssh_key_info() -> dict:
    s = settings.get()["ssh"]
    try:
        pub = Path(s["keyFile"] + ".pub").read_text(encoding="utf-8").strip()
    except OSError:
        pub = None
    return {
        "keyFile": s["keyFile"], "user": s["user"], "exists": Path(s["keyFile"]).exists(), "publicKey": pub,
        "generate": f'ssh-keygen -t rsa -b 4096 -N "" -f {s["keyFile"]}',
        "targetSetup": f'bash target-setup.sh "{pub}" <merkez_sunucu_ip>' if pub else None,
    }


def overview() -> dict:
    """Genel Bakış: envanter + son toplama sonuçları"""
    latest = runs.latest_by_server()
    inv = inventory.list_servers()
    names = list(dict.fromkeys([s["name"] for s in inv] + list(latest)))
    servers = []
    for name in names:
        i = next((s for s in inv if s["name"] == name), None)
        l = latest.get(name)
        servers.append({
            "name": name, "host": (i or {}).get("host") or (l or {}).get("host"), "tags": (i or {}).get("tags", []),
            "enabled": i["enabled"] if i else False, "inInventory": bool(i), "demo": not i and (l or {}).get("trigger") == "demo",
            "latest": {k: l.get(k) for k in ("runId", "collectedAt", "collect", "error", "score", "status", "engine", "findings", "actions",
                                              "p1", "headline", "aiError")} | {"summary": l.get("summary") or ""} if l else None,
        })
    last = runs.list_runs(1)
    return {"servers": servers, "fleet": runs.latest_fleet(), "lastRun": last[0] if last else None, "scheduler": runs.scheduler_status(), "mode": mode()}


def chat_context(ctx):
    """Sohbet bağlamı: seçilen sunucunun son analizi veya filo özeti"""
    if not ctx:
        return None
    if ctx.get("server"):
        s = runs.snapshot(ctx["server"])
        if not s:
            return None
        m = s["metrics"]
        return {"name": ctx["server"], "data": {
            "collectedAt": s["collectedAt"], "metrics": {k: v for k, v in m.items() if k not in ("journal_errors", "kernel_messages")},
            "journal_errors": m["journal_errors"], "kernel_messages": m["kernel_messages"], "rule_findings": s["findings"],
            "analysis": s["analysis"], "previous": s.get("previous")}}
    if ctx.get("fleet"):
        o = overview()
        return {"name": "filo", "data": {"fleet": o["fleet"], "servers": [{"name": s["name"], **s["latest"]} for s in o["servers"] if s["latest"]]}}
    return None


def health(deep: bool) -> dict:
    out = {"status": "ok", "mode": mode(), "auth": auth.status(), "genai": genai.status(), "scheduler": runs.scheduler_status(),
           "servers": len(inventory.list_servers()), "morpheus": morpheus.status(), "satellite": satellite.status(), "shield": shield.summary(), "notify": {"channels": notify.channels()},
           "agent": {"mode": agent.settings()["mode"], "detected": agent.settings().get("detected"), "connections": len(mcp_hub.connections_view())}}
    if deep and mode() == "genai":
        try:
            genai.get_token(force=True)
            out["genai"] = {**genai.status(), "tokenCheck": "ok"}
        except Exception as e:
            out["status"] = "degraded"
            out["genai"] = {**genai.status(), "tokenCheck": "failed", "error": str(e)}
    return out


class Handler(BaseHTTPRequestHandler):
    server_version = "Trinity"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # erişim logu yerine yalnızca hatalar
        pass

    # ---------------- yardımcılar ----------------
    def client_ip(self) -> str:
        peer = self.client_address[0]
        fwd = self.headers.get("x-forwarded-for")
        if fwd and (peer in TRUSTED_PROXIES or "*" in TRUSTED_PROXIES):
            return fwd.split(",")[0].strip()[:64] or peer
        return peer

    def send_json(self, code: int, data, extra_headers=None):
        self._status = code
        if code >= 400 and isinstance(data, dict):
            self._error = data.get("error") if isinstance(data.get("error"), str) else (data.get("error") or {}).get("message")
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", MIME[".json"])
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        for k, v in {**SECURITY_HEADERS, **(extra_headers or {})}.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def who(self, session) -> dict:
        ip = self.client_ip()
        if session:
            return {"user": session["username"], "ip": ip, "isAdmin": session["isAdmin"]}
        raw = (USER_HEADER and self.headers.get(USER_HEADER)) or self.headers.get("x-unixai-user") or ""
        user = unquote(raw).strip()[:80]
        return {"user": user or f"anonim ({ip})", "ip": ip, "isAdmin": True}

    def do_GET(self):
        self.dispatch()

    def do_POST(self):
        self.dispatch()

    def do_DELETE(self):
        self.dispatch()

    def do_OPTIONS(self):
        if urlsplit(self.path).path != "/mcp":
            return self.send_json(404, {"error": "Not found"})
        origin = self.headers.get("origin")
        if not mcp_hub.origin_allowed(origin):
            return self.send_json(403, {"error": "Origin izinli değil"})
        self.send_response(204)
        for k, v in self.cors(origin).items():
            self.send_header(k, v)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def cors(self, origin):
        if not origin:
            return {}
        return {"Access-Control-Allow-Origin": origin, "Vary": "Origin", "Access-Control-Allow-Methods": "POST, OPTIONS",
                "Access-Control-Allow-Headers": "authorization, content-type, accept, mcp-session-id, mcp-protocol-version",
                "Access-Control-Expose-Headers": "mcp-session-id", "Access-Control-Max-Age": "600"}

    def handle_mcp(self):
        """Barındırılan MCP sunucusu (Streamable HTTP, JSON yanıt, durumsuz)"""
        origin = self.headers.get("origin")
        if not mcp_hub.origin_allowed(origin):
            return self.send_json(403, {"jsonrpc": "2.0", "id": None, "error": {"code": -32000, "message": "Origin izinli değil (Ajan & MCP → İzinli alanlar)"}})
        cors = self.cors(origin)
        if self.command == "GET":  # sunucu başlatmalı SSE akışı sunulmuyor
            return self.send_json(405, {"error": "Bu sunucu yalnızca POST (JSON yanıt) destekler"}, {**cors, "Allow": "POST"})
        if self.command != "POST":
            return self.send_json(405, {"error": "Method not allowed"}, cors)
        principal = mcp_hub.authenticate(self.headers)
        if not principal:
            return self.send_json(401, {"jsonrpc": "2.0", "id": None, "error": {"code": -32001, "message": "Geçersiz veya eksik token (Authorization: Bearer)"}},
                                  {**cors, "WWW-Authenticate": 'Bearer realm="unixai-os"'})
        length = int(self.headers.get("content-length") or 0)
        try:
            msg = json.loads(self.rfile.read(length)) if 0 < length <= 5_000_000 else None
        except ValueError:
            msg = None
        if msg is None:
            return self.send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}, cors)
        t0 = time.monotonic()

        def one(m):
            """Tek JSON-RPC mesajı; canlı akışa başla/bitti olayı yazılır"""
            meth = m.get("method") if isinstance(m, dict) else None
            show = bool(meth) and not str(meth).startswith("notifications/")
            p = (m.get("params") or {}) if isinstance(m, dict) else {}
            r_id, ts = live.rid(), time.monotonic()
            if show:
                live.publish("mcp", dir="gelen", peer=principal["client"], method=meth, tool=p.get("name"),
                             args=live.args_preview(p.get("arguments")) if meth == "tools/call" else None, phase="start", rid=r_id)
            r = mcp_hub.handle_rpc(m, principal)
            if show:
                bad = isinstance(r, dict) and (bool((r.get("result") or {}).get("isError")) or "error" in r)
                live.publish("mcp", dir="gelen", peer=principal["client"], method=meth, tool=p.get("name"), phase="end", rid=r_id, ok=not bad,
                             durationMs=int((time.monotonic() - ts) * 1000),
                             error=live.short(((r.get("error") or {}).get("message") or ((r.get("result") or {}).get("content") or [{}])[0].get("text")), 200) if bad else None)
            return r

        if isinstance(msg, list):
            out = [r for r in (one(m) for m in msg) if r]
        else:
            out = one(msg)
        for m, r in zip(msg if isinstance(msg, list) else [msg], out if isinstance(out, list) else [out]):
            if isinstance(m, dict) and m.get("method") and not str(m["method"]).startswith("notifications/"):
                p = m.get("params") or {}
                bad = isinstance(r, dict) and (bool((r.get("result") or {}).get("isError")) or "error" in r)
                oplog.log("mcp-sunucu", f"Araç çağrıldı: {p.get('name')}" if m["method"] == "tools/call" else m["method"], user=principal["client"],
                          token=principal.get("tokenId"), ip=self.client_ip(), method=m["method"], tool=p.get("name"),
                          args=logger.mask_body(json.dumps(p.get("arguments") or {}, ensure_ascii=False)) if m["method"] == "tools/call" else None,
                          durationMs=int((time.monotonic() - t0) * 1000), ok=not bad,
                          error=((r.get("error") or {}).get("message") or str(((r.get("result") or {}).get("content") or [{}])[0].get("text", ""))[:300]) if bad else None,
                          quiet=True)
            if isinstance(m, dict) and m.get("method") == "tools/call" and isinstance(r, dict):
                p = m.get("params") or {}
                args = p.get("arguments") or {}
                failed = bool((r.get("result") or {}).get("isError")) or "error" in r
                err = ((r.get("result") or {}).get("content") or [{}])[0].get("text") if failed and r.get("result") else (r.get("error") or {}).get("message")
                audit.record(f"mcp:{principal['client']}", self.client_ip(), "MCP", f"/mcp {p.get('name')}", 400 if failed else 200,
                             int((time.monotonic() - t0) * 1000), f"MCP araç çağrısı: {p.get('name')}",
                             {k: (str(v)[:200] if isinstance(v, str) else v) for k, v in args.items() if k in ("server", "check", "question", "actionIndex", "servers", "mode", "id")},
                             err if failed else None, source="mcp")
        if not out:
            self.send_response(202)
            for k, v in cors.items():
                self.send_header(k, v)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        return self.send_json(200, out, cors)

    def dispatch(self):
        url = urlsplit(self.path)
        self._t0, self._status, self._error, self._actor, self._body = time.monotonic(), None, None, None, None
        try:
            if url.path == "/mcp":
                return self.handle_mcp()
            if url.path.startswith("/api/"):
                self.handle_api(url)
            else:
                self.serve_static(url.path)
        except ApiError as e:
            self.send_json(e.status, {"error": str(e)})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:
            traceback.print_exc()
            self.send_json(502, {"error": str(e)})
        finally:
            self.audit(url.path)
            if url.path.startswith("/api/") and url.path != "/api/live" and re.match(r"^Bearer\s", self.headers.get("authorization") or "", re.I):
                live.publish("http", dir="gelen", peer=(self.headers.get("x-unixai-client") or "api")[:40], method=self.command, path=url.path,
                             status=self._status, ok=(self._status or 500) < 400, durationMs=int((time.monotonic() - self._t0) * 1000))

    def audit(self, path):
        """Durum değiştiren API istekleri ve sunucu hataları İşlem Kayıtları'na yazılır"""
        if not path.startswith("/api/") or (self.command == "GET" and (self._status or 0) < 500) or self.command == "OPTIONS":
            return
        try:
            label, detail = audit.describe(self.command, path, self._body)
            user = self._actor or (unquote(self.headers.get("x-unixai-user") or "").strip()[:80] or None)
            audit.record(user or f"anonim ({self.client_ip()})", self.client_ip(), self.command, path, self._status,
                         int((time.monotonic() - self._t0) * 1000), label, detail, self._error,
                         source="api" if (self.headers.get("authorization") or "").lower().startswith("bearer") else "arayüz")
        except Exception as e:  # kayıt hatası isteği bozmasın
            print(f"[işlem] kayıt hatası: {e}", flush=True)

    def csrf_error(self, method: str):
        """Tarayıcıdan gelen durum değiştiren istekler: JSON gövde (çapraz kaynakta CORS ön kontrolüne takılır) ve aynı kaynak (Sec-Fetch-Site).
        Bearer token'lı servis çağrıları muaf (çerez kullanmazlar)."""
        if method in ("GET", "HEAD", "OPTIONS") or re.match(r"^Bearer\s", self.headers.get("authorization") or "", re.I):
            return None
        if "application/json" not in (self.headers.get("content-type") or "").lower() and int(self.headers.get("content-length") or 0) > 0:
            return "İstek gövdesi application/json olmalı"
        # Tarayıcının kendi bildirdiği kaynak: önündeki proxy Host'u değiştirse de doğrudur (same-origin | same-site | cross-site | none)
        if (self.headers.get("sec-fetch-site") or "").lower() in ("cross-site", "same-site"):
            return "Farklı bir siteden gelen istek reddedildi (CSRF koruması)"
        return None

    # ---------------- API ----------------
    def handle_api(self, url):
        length = int(self.headers.get("content-length") or 0)
        if length > 5_000_000:
            raise ApiError("Body too large", 413)
        raw = self.rfile.read(length) if length else b""
        try:
            body = json.loads(raw) if raw else {}
        except ValueError:
            return self.send_json(400, {"error": "Geçersiz JSON gövdesi"})
        if not isinstance(body, dict):
            body = {}
        self._body = body
        path, method = url.path, self.command
        bad = self.csrf_error(method)
        if bad:
            return self.send_json(403, {"error": bad})
        route = f"{method} {path}"
        qs = {k: v[0] for k, v in parse_qs(url.query).items()}

        # ---- Kimlik doğrulama ----
        api = api_session(self.headers)
        if not api and API_TOKENS and re.match(r"^Bearer\s", self.headers.get("authorization") or "", re.I):
            return self.send_json(401, {"error": "Geçersiz API token"})
        session = api or (auth.read_session(self.headers.get("cookie", "")) if auth.is_enabled() else None)
        if route == "POST /api/auth/login":
            self._actor = str(body.get("username") or "")[:80] or None
            if not auth.is_enabled():
                return self.send_json(400, {"error": "Giriş etkin değil"})
            try:
                user = auth.authenticate(body.get("username"), body.get("password"), self.client_ip())
            except Exception as e:
                oplog.log("giris", "Giriş başarısız", user=str(body.get("username") or "")[:80], ip=self.client_ip(), error=str(e))
                raise
            oplog.log("giris", "Giriş başarılı", user=user.get("username"), ip=self.client_ip(), admin=user.get("isAdmin"))
            value, max_age = auth.create_session(user)
            return self.send_json(200, {"enabled": True, "user": user}, {"Set-Cookie": auth.cookie_header(value, max_age)})
        if route == "POST /api/auth/logout":
            return self.send_json(200, {"ok": True}, {"Set-Cookie": auth.cookie_header("", 0)})
        if route == "GET /api/auth/me":
            if not auth.is_enabled():
                return self.send_json(200, {"enabled": False})
            t = auth.status()["type"]
            return (self.send_json(200, {"enabled": True, "type": t, "user": session}) if session
                    else self.send_json(401, {"enabled": True, "type": t, "authRequired": True, "error": "Oturum açmanız gerekiyor"}))
        if auth.is_enabled() and not session and (route not in PUBLIC_ROUTES or qs.get("deep")):
            return self.send_json(401, {"authRequired": True, "error": "Oturum açmanız gerekiyor"})
        if is_admin_route(method, path) and session and not session["isAdmin"]:
            return self.send_json(403, {"error": "Bu işlem için yönetici yetkisi gerekiyor (LDAP yönetici grubu)"})

        who = self.who(session)
        self._actor = who["user"]
        j = self.send_json

        if route == "GET /api/health":
            return j(200, health(bool(qs.get("deep"))))
        if route == "GET /api/overview":
            return j(200, overview())
        if route == "GET /api/report":
            from unixai import report

            return j(200, report.build(int(qs.get("days") or 30) if str(qs.get("days") or "30").isdigit() else 30))

        # ---- Sunucu envanteri ----
        if route == "GET /api/servers":
            return j(200, {"servers": inventory.list_servers(), "defaults": settings.get()["ssh"], "sshKey": ssh_key_info()})
        if route == "POST /api/servers":
            return j(200, inventory.upsert(body.get("server") or {}, body.get("original")))
        if route == "POST /api/servers/import":
            return j(200, inventory.import_text(body.get("text")))
        if route == "GET /api/ssh-key":
            return j(200, ssh_key_info())

        # ---- Çalıştırmalar ----
        if route == "GET /api/runs":
            return j(200, runs.list_runs(int(qs.get("limit") or 100)))
        if route == "POST /api/runs":
            opts = {"servers": body.get("servers") if isinstance(body.get("servers"), list) else None, "ai": body.get("ai") is not False,
                    "user": who["user"], "ip": who["ip"]}
            m = body.get("mode")
            r = (runs.start_demo(ai=opts["ai"], user=opts["user"], ip=opts["ip"]) if m == "demo"
                 else runs.start_reanalyze(**opts) if m == "reanalyze" else runs.start_collect(**opts))
            return j(202, r)
        if route == "GET /api/collected":
            latest = runs.latest_by_server()
            return j(200, {"sections": collector.SECTIONS, "servers": [
                {"name": e["name"], "host": e.get("host"), "runId": e["runId"], "collectedAt": e.get("collectedAt"), "collect": e["collect"],
                 "error": e.get("error"), "sectionLines": e.get("sectionLines") or {}} for e in latest.values()]})

        # ---- AI ----
        if route == "POST /api/chat":
            context = chat_context(body.get("context"))
            msgs = body.get("messages") if isinstance(body.get("messages"), list) else []
            if mode() != "genai":
                last = next((m.get("content") for m in reversed(msgs) if isinstance(m, dict) and m.get("role") == "user"), "")
                return j(200, {"reply": demo.chat_reply(last, context), "engine": "demo"})
            if body.get("agent") is False:
                return j(200, analyzer.chat(msgs, context, who, model=body.get("model")))
            ctxr = body.get("context") or {}
            r = agent.run(msgs, context={"server": ctxr.get("server")} if ctxr.get("server") else None,
                          ctx={"user": who["user"], "ip": who["ip"], "source": "arayüz"}, origin=who["user"])
            return j(200, {**r, "engine": "agent"})

        # ---- GenAI bağlantısı (arayüzden) ----
        if route == "GET /api/connection":
            return j(200, connection.view())
        if route == "POST /api/connection":
            v = connection.save(body, who["user"])
            genai.invalidate()
            return j(200, {**v, "status": genai.status()})
        if route == "POST /api/connection/test":
            # step: token → yalnızca token servisi; chat → token + kısa bir chat isteği
            out = {"status": genai.status()}
            try:
                genai.get_token(force=True)
                out["token"] = {"ok": True, "expiresIn": genai.status()["tokenExpiresIn"]}
            except Exception as e:
                return j(200, {**out, "token": {"ok": False, "error": str(e)}})
            if body.get("step") == "chat":
                try:
                    out["chat"] = {"ok": True, **analyzer.ping(who)}
                except Exception as e:
                    out["chat"] = {"ok": False, "error": str(e), "logId": getattr(e, "log_id", None)}
            return j(200, out)

        # ---- Ajan & MCP ----
        if route == "GET /api/agent/settings":
            return j(200, {**agent.settings(), "defaults": agent.DEFAULTS})
        if route == "POST /api/agent/settings":
            return j(200, agent.save_settings(body, who["user"]))
        if route == "GET /api/agent/conversations":
            return j(200, agent.conversations(int(qs.get("limit") or 100)))
        if route == "GET /api/mcp/server":
            host = self.headers.get("x-forwarded-host") or self.headers.get("host") or f"localhost:{PORT}"
            proto = self.headers.get("x-forwarded-proto") or "http"
            return j(200, mcp_hub.server_view(f"{proto}://{host}"))
        if route == "POST /api/mcp/origins":
            return j(200, {"allowedOrigins": mcp_hub.save_origins(body.get("allowedOrigins"), who["user"])})
        if route == "POST /api/mcp/tokens":
            return j(201, mcp_hub.create_token(body.get("name"), body.get("readonly"), who["user"]))
        if route == "GET /api/mcp/connections":
            return j(200, mcp_hub.connections_view())
        if route == "POST /api/mcp/connections":
            return j(200, mcp_hub.save_connection(body, who["user"]))
        if route == "GET /api/live":  # canlı akış (SSE) — bağlantı açık kaldıkça bu iş parçacığı bekler
            last = self.headers.get("last-event-id") or qs.get("since")
            return live.stream(self, int(last) if str(last or "").isdigit() else None)
        if route == "GET /api/a2a":
            return j(200, a2a.query(qs.get("server"), qs.get("peer")))
        if route == "GET /api/oplogs":
            return j(200, {"dir": str(oplog.LOG_DIR), "categories": oplog.files()})
        if route == "GET /api/audit":
            return j(200, audit.query(qs.get("from"), qs.get("to"), qs.get("user"), qs.get("q"), qs.get("failed") == "1"))
        if route == "GET /api/diagnostics":
            return j(200, diagnostics.catalog())

        # ---- MorpheusAI köprüsü ----
        if route == "GET /api/integrations/morpheus":
            return j(200, morpheus.view())
        if route == "POST /api/integrations/morpheus":
            return j(200, morpheus.save(body, who["user"]))
        if route == "POST /api/integrations/morpheus/test":
            try:
                return j(200, morpheus.test())
            except ApiError as e:
                return j(200, {"ok": False, "error": str(e)})
        # ---- Bildirimler (Teams / Slack / e-posta) ----
        if route == "GET /api/integrations/notify":
            return j(200, notify.view())
        if route == "POST /api/integrations/notify":
            return j(200, notify.save(body, who["user"]))
        if route == "POST /api/integrations/notify/test":
            try:
                return j(200, notify.test(body.get("channel")))
            except ApiError as e:
                return j(200, {"ok": False, "error": str(e)})
        # ---- Red Hat Satellite: CVE etki analizi ----
        if route == "GET /api/integrations/satellite":
            return j(200, satellite.view())
        if route == "POST /api/integrations/satellite":
            return j(200, satellite.save(body, who["user"]))
        if route == "POST /api/integrations/satellite/test":
            try:
                return j(200, satellite.test())
            except ApiError as e:
                return j(200, {"ok": False, "error": str(e)})
        if route == "GET /api/satellite/summary":
            return j(200, satellite.summary(qs.get("refresh") == "1"))
        if route == "GET /api/cve/reports":
            return j(200, {"items": satellite.reports(int(qs.get("limit") or 50)), "integration": satellite.status()})
        if route == "POST /api/cve/analyze":
            return j(200, satellite.analyze(body.get("cve"), who["user"], verify=body.get("verify") is not False))
        if route == "GET /api/vulns":
            return j(200, satellite.bags())
        if route == "POST /api/vulns/scan":
            return j(200, satellite.scan_bags(who["user"], verify=body.get("verify") is not False))
        # ---- eBPF kalkan: yama gelene kadar geçici kernel koruması ----
        if route == "GET /api/integrations/shield":
            return j(200, shield.get_cfg())
        if route == "POST /api/integrations/shield":
            return j(200, shield.save_cfg(body, who["user"]))
        if route == "GET /api/shields":
            return j(200, shield.list_shields(qs.get("status") or None, qs.get("server") or None))
        if route == "POST /api/shields":
            return j(201, shield.generate(str(body.get("server") or ""), body.get("advisory"), who["user"], body.get("mode"),
                                          body.get("ai") if isinstance(body.get("ai"), bool) else None))
        if route == "POST /api/shields/auto":
            return j(200, shield.auto(who["user"]))
        if route == "GET /api/pixel/status":
            from unixai import pixel

            return j(200, pixel.status())
        if route == "GET /api/tracing/status":
            return j(200, tracing.status())
        if route == "GET /api/morpheus/tasks":
            return j(200, {"items": morpheus.tasks(qs.get("server") or None), "integration": morpheus.status()})
        if route == "GET /api/approvals":
            return j(200, {"items": morpheus.pending(), "integration": morpheus.status()})
        if route == "GET /api/remediations":
            return j(200, {"items": morpheus.list_records(qs.get("server"), refresh_pending=qs.get("refresh") != "0"), "integration": morpheus.status()})
        if route == "POST /api/remediations":
            name = str(body.get("server") or "")
            snap = runs.snapshot(name, body.get("run"))
            if not snap:
                return j(404, {"error": "Bu sunucu için analiz yok"})
            snap["inventory"] = inventory.get(name)
            idx = body.get("actionIndex")
            if not isinstance(idx, int):
                return j(400, {"error": "actionIndex (tam sayı) zorunlu"})
            return j(201, morpheus.send(snap, idx, who["user"]))

        # ---- Ayarlar ----
        if route == "GET /api/settings":
            return j(200, {**settings.get(), "defaults": settings.DEFAULTS})
        if route == "POST /api/settings":
            return j(200, settings.save(body, who["user"]))
        if route == "GET /api/prompts":
            return j(200, {**prompts.get(), "defaults": prompts.DEFAULTS})
        if route == "POST /api/prompts":
            return j(200, prompts.save(body, who["user"]))

        # ---- Token kullanımı / loglar ----
        if route == "GET /api/usage":
            return j(200, usage.report(qs.get("from"), qs.get("to"), qs.get("user"), qs.get("kind")))
        if route == "GET /api/usage/today":
            return j(200, {**usage.today(who["user"]), "mode": mode()})
        if route == "GET /api/limits":
            return j(200, usage.get_limits())
        if route == "POST /api/limits":
            try:
                return j(200, usage.save_limits(body, who["user"]))
            except ValueError as e:
                return j(400, {"error": str(e)})
        if route == "GET /api/logs":
            return j(200, logger.list_entries(int(qs.get("limit") or 100), qs.get("service")))

        m = re.match(r"^/api/servers/([^/]+)(?:/(test|snapshot|raw|history))?$", path)
        if m:
            name, sub = unquote(m.group(1)), m.group(2)
            if method == "DELETE" and not sub:
                inventory.remove(name)
                return j(200, {"ok": True})
            if method == "POST" and sub == "test":
                s = inventory.get(name) or (inventory.validate(body["server"]) if body.get("server") else None)
                if not s:
                    return j(404, {"error": "Sunucu bulunamadı"})
                return j(200, collector.test(s, settings.get()["ssh"]))
            if method == "GET" and sub == "history":
                return j(200, runs.history(name))
            if method == "GET" and sub in ("snapshot", "raw"):
                s = runs.snapshot(name, qs.get("run"))
                if not s:
                    return j(404, {"error": "Bu sunucu için toplanmış veri yok"})
                if sub == "raw":
                    return j(200, {"server": name, "run": s["run"], "collectedAt": s["collectedAt"], "sections": s["sections"],
                                   "stderr": s.get("stderr"), "missing": s.get("missing")})
                return j(200, {**{k: v for k, v in s.items() if k != "sections"}, "inventory": inventory.get(name)})
        m = re.match(r"^/api/a2a/([0-9a-f]{16})$", path)
        if method == "GET" and m:
            r = a2a.get(m.group(1))
            return j(200, r) if r else j(404, {"error": "Kayıt bulunamadı"})
        m = re.match(r"^/api/agent/conversations/([0-9a-f]{16})$", path)
        if method == "GET" and m:
            c = agent.conversation(m.group(1))
            return j(200, c) if c else j(404, {"error": "Konuşma bulunamadı"})
        m = re.match(r"^/api/mcp/tokens/([0-9a-f]{12})$", path)
        if method == "DELETE" and m:
            mcp_hub.delete_token(m.group(1))
            return j(200, {"ok": True})
        m = re.match(r"^/api/mcp/connections/([0-9a-f]{12})(/test)?$", path)
        if m:
            if method == "DELETE" and not m.group(2):
                mcp_hub.delete_connection(m.group(1))
                return j(200, {"ok": True})
            if method == "POST" and m.group(2):
                return j(200, mcp_hub.test_connection(m.group(1)))
        m = re.match(r"^/api/servers/([^/]+)/diagnostic$", path)
        if method == "POST" and m:
            return j(200, diagnostics.run(unquote(m.group(1)), body.get("check"), body.get("params") or {}, user=who["user"]))
        m = re.match(r"^/api/oplogs/([a-z][a-z0-9-]{1,30})$", path)
        if method == "GET" and m:
            return j(200, oplog.read(m.group(1), qs.get("date"), qs.get("q"), qs.get("failed") == "1", int(qs.get("limit") or 500)))
        m = re.match(r"^/api/remediations/([\w-]+)$", path)
        if method == "GET" and m:
            return j(200, morpheus.refresh(m.group(1)))
        m = re.match(r"^/api/remediations/([\w-]+)/(approve|reject|launch|publish)$", path)
        if method == "POST" and m:
            # Onay yalnızca bir kişiden: API/MCP token'ları (ajanlar, otomasyon) onay veremez
            if (session and session.get("isApi")) or re.match(r"^Bearer\s", self.headers.get("authorization") or "", re.I):
                return j(403, {"error": "Playbook onayı yalnızca Trinity arayüzünden bir kişi tarafından verilebilir"})
            if not who.get("isAdmin"):
                return j(403, {"error": "Onay için yönetici yetkisi gerekiyor"})
            action = m.group(2) if m.group(2) != "launch" else ("run" if body.get("mode") == "run" else "check")  # publish: Bitbucket'a tekrar dene
            return j(200, morpheus.decide(m.group(1), action, who["user"], body))
        m = re.match(r"^/api/cve/reports/([0-9a-f]{8,16})$", path)
        if method == "GET" and m:
            r = satellite.report(m.group(1))
            return j(200, r) if r else j(404, {"error": "Rapor bulunamadı"})
        m = re.match(r"^/api/cve/reports/([0-9a-f]{8,16})/send$", path)
        if method == "POST" and m:
            return j(201, satellite.send_remediation(m.group(1), str(body.get("host") or ""), who["user"]))
        m = re.match(r"^/api/vulns/([^/]+)(?:/(scan|send))?$", path)
        if m and (method, m.group(2)) in (("GET", None), ("POST", "scan"), ("POST", "send")):
            key = unquote(m.group(1))
            if m.group(2) == "scan":
                return j(200, satellite.scan_bags(who["user"], verify=body.get("verify") is not False, only=key))
            if m.group(2) == "send":
                return j(201, satellite.send_bag(key, body.get("severities"), who["user"], body.get("advisories")))
            b = satellite.bag(key)
            return j(200, b) if b else j(404, {"error": "Bu sunucu için zafiyet torbası yok; Zafiyet Torbası ekranından tarayın"})
        m = re.match(r"^/api/shields/([0-9a-f]{8,16})(?:/(deploy|remove|mark|script))?$", path)
        if m:
            sid, act = m.group(1), m.group(2)
            if method == "GET" and act is None:
                sh = shield.get(sid)
                return j(200, sh) if sh else j(404, {"error": "Kalkan bulunamadı"})
            if method == "GET" and act == "script":
                sh = shield.get(sid)
                if not sh:
                    return j(404, {"error": "Kalkan bulunamadı"})
                return j(200, {"script": sh["removeScript"] if qs.get("what") == "remove" else sh["applyScript"]})
            if method == "POST" and act is None:
                return j(200, shield.update(sid, body, who["user"]))
            if method == "POST" and act == "deploy":
                return j(200, shield.deploy(sid, who["user"], body.get("mode")))
            if method == "POST" and act == "remove":
                return j(200, shield.remove(sid, who["user"]))
            if method == "POST" and act == "mark":
                return j(200, shield.mark(sid, str(body.get("status") or ""), who["user"]))
            if method == "DELETE" and act is None:
                shield.delete(sid)
                return j(200, {"ok": True})
        m = re.match(r"^/api/errata/([^/]+)$", path)
        if method == "GET" and m:
            return j(200, satellite.erratum(unquote(m.group(1)), qs.get("server") or None, qs.get("refresh") == "1"))
        m = re.match(r"^/api/runs/([^/]+)$", path)
        if method == "GET" and m:
            r = runs.get(unquote(m.group(1)))
            return j(200, r) if r else j(404, {"error": "Çalıştırma bulunamadı"})
        m = re.match(r"^/api/logs/(.+)$", path)
        if method == "GET" and m:
            e = logger.get(unquote(m.group(1)))
            return j(200, e) if e else j(404, {"error": "Log kaydı bulunamadı (servis yeniden başlatıldıysa Log Dosyaları ekranında: logs/genai/ klasörü)"})
        return j(404, {"error": "Bilinmeyen uç nokta", "route": route})

    # ---------------- statik dosyalar ----------------
    def serve_static(self, path: str):
        rel = unquote(path).lstrip("/\\") or "index.html"
        target = (PUBLIC_DIR / rel).resolve()
        if PUBLIC_DIR not in target.parents and target != PUBLIC_DIR:
            return self.send_json(403, {"error": "Forbidden"})
        if not target.is_file():
            target = PUBLIC_DIR / "index.html"
        data = target.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", MIME.get(target.suffix, mimetypes.guess_type(target.name)[0] or "application/octet-stream"))
        self.send_header("Content-Length", str(len(data)))
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)


def main():
    httpd = ThreadingHTTPServer((HOST, PORT), Handler)
    httpd.daemon_threads = True
    s = genai.status()
    print(f"\n  Trinity   →  http://localhost:{PORT}")
    print("  Mod         →  " + (f"GENAI → token: {s['tokenHost']} · chat: {s['chatHost']} ({s['source']})" if mode() == "genai"
                                 else "DEMO (kural motoru) — GenAI adreslerini Ayarlar ekranından girin"))
    ssh = settings.get()["ssh"]
    print(f"  Sunucular   →  {len(inventory.list_servers())} kayıtlı · SSH: {ssh['user']}@ · anahtar {ssh['keyFile']}")
    sc = runs.scheduler_status()
    print(f"  Zamanlayıcı →  {'her gün ' + sc['time'] if sc['enabled'] else 'kapalı'}")
    au = auth.status()
    print("  Giriş       →  " + ((("yerel yönetici (ADMIN_USER / ADMIN_PASSWORD)" if au["type"] == "local" else f"LDAP ({au['url']}, {au['mode'] or 'YAPILANDIRMA EKSİK'})"))
                                if au["enabled"] else "KAPALI — .env'de ADMIN_PASSWORD veya LDAP_SERVER tanımlayın!") + "\n", flush=True)
    runs.start_scheduler()
    morpheus.start_relay()  # MorpheusAI düzeltme akışı → canlı panel / Konuşma Evreni
    from unixai import pixel

    pixel.hello()  # PIXEL_OFFICE=true ise karakterleri yerel ofise al
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    try:
        httpd.serve_forever()
    except (KeyboardInterrupt, SystemExit):
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
