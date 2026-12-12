"""
MCP OAuth 2.1 (RFC 9728 / RFC 8414 / RFC 7591 DCR + PKCE) gated by a static
MCP_AUTH_TOKEN passcode, matching vault and cycle's authentication path.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import os
import secrets
import time
from urllib.parse import parse_qs, urlencode

from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.types import ASGIApp, Receive, Scope, Send

ACCESS_TOKEN_TTL_SEC = 2_592_000  # 30 days
AUTH_CODE_TTL_SEC = 300  # 5 minutes


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def _derive_signing_key(mcp_auth_token: str) -> bytes:
    return hashlib.sha256(f"biometrics-oauth:{mcp_auth_token}".encode("utf-8")).digest()


def _sign_payload(payload: dict, mcp_auth_token: str) -> str:
    body = _b64u_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    sig = _b64u_encode(
        hmac.new(_derive_signing_key(mcp_auth_token), body.encode("ascii"), hashlib.sha256).digest()
    )
    return f"{body}.{sig}"


def _verify_payload(token: str, mcp_auth_token: str, expected_kind: str) -> dict | None:
    if not token or "." not in token:
        return None
    body, sig = token.split(".", 1)
    expected_sig = _b64u_encode(
        hmac.new(_derive_signing_key(mcp_auth_token), body.encode("ascii"), hashlib.sha256).digest()
    )
    if not hmac.compare_digest(sig, expected_sig):
        return None
    try:
        data = json.loads(_b64u_decode(body).decode("utf-8"))
    except Exception:
        return None
    if data.get("kind") != expected_kind:
        return None
    if int(data.get("exp", 0)) < int(time.time()):
        return None
    return data


def verify_mcp_bearer_token(auth_header: str | None, mcp_auth_token: str) -> bool:
    if not auth_header or not auth_header.startswith("Bearer "):
        return False
    token = auth_header[7:].strip()
    if not token:
        return False
    if hmac.compare_digest(
        hashlib.sha256(token.encode("utf-8")).digest(),
        hashlib.sha256(mcp_auth_token.encode("utf-8")).digest(),
    ):
        return True
    return _verify_payload(token, mcp_auth_token, "access") is not None


def _get_public_origin(scope: Scope) -> str:
    headers = {k.decode("latin1").lower(): v.decode("latin1") for k, v in scope.get("headers", [])}
    proto = headers.get("x-forwarded-proto", scope.get("scheme", "http")).split(",")[0].strip()
    host = headers.get("x-forwarded-host", headers.get("host", "127.0.0.1:8080")).split(",")[0].strip()
    return f"{proto}://{host}"


async def _read_body(receive: Receive, max_bytes: int = 16_384) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        msg = await receive()
        if msg["type"] != "http.request":
            break
        chunk = msg.get("body", b"")
        total += len(chunk)
        if total > max_bytes:
            raise ValueError("Payload too large")
        chunks.append(chunk)
        if not msg.get("more_body", False):
            break
    return b"".join(chunks)


def _render_authorize_html(
    client_id: str,
    redirect_uri: str,
    state: str,
    code_challenge: str,
    code_challenge_method: str,
    error_message: str = "",
) -> str:
    err_html = (
        f'<div style="background:#7f1d1d;color:#fecaca;padding:10px 12px;border-radius:8px;font-size:13px;margin-bottom:14px;">{html.escape(error_message)}</div>'
        if error_message
        else ""
    )
    return f"""<!doctype html>
<html>
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Authorize Biometrics MCP</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; background:#0f172a; color:#f1f5f9; display:flex; align-items:center; justify-content:center; min-height:100vh; margin:0; }}
    .card {{ background:#1e293b; border:1px solid #334155; border-radius:16px; padding:28px; max-width:400px; width:90%; box-shadow:0 20px 50px rgba(0,0,0,.4); }}
    h1 {{ font-size:18px; margin:0 0 8px; }}
    p {{ font-size:13px; color:#94a3b8; margin:0 0 18px; line-height:1.5; }}
    label {{ display:block; font-size:12px; color:#cbd5e1; margin-bottom:6px; font-weight:600; }}
    input[type=password] {{ width:100%; box-sizing:border-box; padding:10px 12px; border-radius:10px; border:1px solid #475569; background:#0f172a; color:#fff; font-size:14px; margin-bottom:16px; }}
    button {{ width:100%; padding:11px; border:0; border-radius:10px; background:#10b981; color:#022c22; font-weight:700; font-size:14px; cursor:pointer; }}
    button:hover {{ background:#34d399; }}
  </style>
</head>
<body>
  <form class="card" method="POST" action="/oauth/authorize">
    <h1>Authorize Biometrics MCP</h1>
    <p>Enter your <code>MCP_AUTH_TOKEN</code> passcode to grant access to your Biometrics MCP.</p>
    {err_html}
    <input type="hidden" name="client_id" value="{html.escape(client_id)}" />
    <input type="hidden" name="redirect_uri" value="{html.escape(redirect_uri)}" />
    <input type="hidden" name="state" value="{html.escape(state)}" />
    <input type="hidden" name="code_challenge" value="{html.escape(code_challenge)}" />
    <input type="hidden" name="code_challenge_method" value="{html.escape(code_challenge_method)}" />
    <label for="passcode">MCP Auth Token</label>
    <input id="passcode" name="passcode" type="password" required autofocus placeholder="Paste MCP_AUTH_TOKEN" />
    <button type="submit">Approve &amp; Connect</button>
  </form>
</body>
</html>"""


class McpOAuthPasscodeMiddleware:
    """ASGI middleware implementing MCP OAuth 2.1 passcode auth for Streamable HTTP."""

    def __init__(self, app: ASGIApp, mcp_auth_token: str) -> None:
        self.app = app
        self.mcp_auth_token = mcp_auth_token

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        method = scope.get("method", "GET").upper()
        path = scope.get("path", "/")
        origin = _get_public_origin(scope)

        if method == "GET" and path in ("/health", "/healthz"):
            resp = JSONResponse({"ok": True})
            await resp(scope, receive, send)
            return

        if method == "GET" and path in (
            "/.well-known/oauth-protected-resource",
            "/.well-known/oauth-protected-resource/mcp",
        ):
            resp = JSONResponse(
                {
                    "resource": f"{origin}/mcp",
                    "authorization_servers": [origin],
                    "bearer_methods_supported": ["header"],
                    "scopes_supported": ["mcp:tools"],
                }
            )
            await resp(scope, receive, send)
            return

        if method == "GET" and path in (
            "/.well-known/oauth-authorization-server",
            "/.well-known/openid-configuration",
        ):
            resp = JSONResponse(
                {
                    "issuer": origin,
                    "authorization_endpoint": f"{origin}/oauth/authorize",
                    "token_endpoint": f"{origin}/oauth/token",
                    "registration_endpoint": f"{origin}/oauth/register",
                    "response_types_supported": ["code"],
                    "grant_types_supported": ["authorization_code", "refresh_token"],
                    "token_endpoint_auth_methods_supported": ["client_secret_post", "none"],
                    "code_challenge_methods_supported": ["S256"],
                    "scopes_supported": ["mcp:tools"],
                }
            )
            await resp(scope, receive, send)
            return

        if method == "POST" and path == "/oauth/register":
            try:
                raw = await _read_body(receive)
                body = json.loads(raw.decode("utf-8"))
            except Exception:
                resp = JSONResponse({"error": "invalid_client_metadata"}, status_code=400)
                await resp(scope, receive, send)
                return

            redirect_uris = body.get("redirect_uris") or []
            if not isinstance(redirect_uris, list) or not redirect_uris:
                resp = JSONResponse({"error": "invalid_redirect_uri"}, status_code=400)
                await resp(scope, receive, send)
                return

            resp = JSONResponse(
                {
                    "client_id": f"bio_{secrets.token_hex(8)}",
                    "client_secret": secrets.token_urlsafe(24),
                    "redirect_uris": redirect_uris[:5],
                    "grant_types": ["authorization_code", "refresh_token"],
                    "response_types": ["code"],
                    "token_endpoint_auth_method": body.get("token_endpoint_auth_method", "client_secret_post"),
                },
                status_code=201,
            )
            await resp(scope, receive, send)
            return

        if path == "/oauth/authorize":
            if method == "GET":
                qs = parse_qs(scope.get("query_string", b"").decode("utf-8", errors="ignore"))
                client_id = (qs.get("client_id") or [""])[0]
                redirect_uri = (qs.get("redirect_uri") or [""])[0]
                state = (qs.get("state") or [""])[0]
                code_challenge = (qs.get("code_challenge") or [""])[0]
                code_challenge_method = (qs.get("code_challenge_method") or ["S256"])[0]

                if not client_id or not redirect_uri or not code_challenge or code_challenge_method != "S256":
                    resp = HTMLResponse("<h1>Invalid OAuth request.</h1>", status_code=400)
                    await resp(scope, receive, send)
                    return

                resp = HTMLResponse(
                    _render_authorize_html(
                        client_id, redirect_uri, state, code_challenge, code_challenge_method
                    )
                )
                await resp(scope, receive, send)
                return

            if method == "POST":
                raw = await _read_body(receive)
                form = parse_qs(raw.decode("utf-8", errors="ignore"))
                client_id = (form.get("client_id") or [""])[0]
                redirect_uri = (form.get("redirect_uri") or [""])[0]
                state = (form.get("state") or [""])[0]
                code_challenge = (form.get("code_challenge") or [""])[0]
                code_challenge_method = (form.get("code_challenge_method") or ["S256"])[0]
                passcode = (form.get("passcode") or [""])[0].strip()

                if not hmac.compare_digest(
                    hashlib.sha256(passcode.encode("utf-8")).digest(),
                    hashlib.sha256(self.mcp_auth_token.encode("utf-8")).digest(),
                ):
                    resp = HTMLResponse(
                        _render_authorize_html(
                            client_id,
                            redirect_uri,
                            state,
                            code_challenge,
                            code_challenge_method,
                            error_message="Invalid MCP_AUTH_TOKEN passcode.",
                        ),
                        status_code=401,
                    )
                    await resp(scope, receive, send)
                    return

                code = _sign_payload(
                    {
                        "kind": "code",
                        "client_id": client_id,
                        "redirect_uri": redirect_uri,
                        "code_challenge": code_challenge,
                        "exp": int(time.time()) + AUTH_CODE_TTL_SEC,
                    },
                    self.mcp_auth_token,
                )
                sep = "&" if "?" in redirect_uri else "?"
                q = {"code": code}
                if state:
                    q["state"] = state
                resp = RedirectResponse(f"{redirect_uri}{sep}{urlencode(q)}", status_code=302)
                await resp(scope, receive, send)
                return

        if method == "POST" and path == "/oauth/token":
            raw = await _read_body(receive)
            params = parse_qs(raw.decode("utf-8", errors="ignore"))
            grant_type = (params.get("grant_type") or [""])[0]

            if grant_type == "authorization_code":
                code = (params.get("code") or [""])[0]
                redirect_uri = (params.get("redirect_uri") or [""])[0]
                code_verifier = (params.get("code_verifier") or [""])[0]
                code_data = _verify_payload(code, self.mcp_auth_token, "code")
                if not code_data or code_data.get("redirect_uri") != redirect_uri:
                    resp = JSONResponse({"error": "invalid_grant"}, status_code=400)
                    await resp(scope, receive, send)
                    return

                computed = _b64u_encode(hashlib.sha256(code_verifier.encode("utf-8")).digest())
                if not hmac.compare_digest(computed, code_data.get("code_challenge", "")):
                    resp = JSONResponse({"error": "invalid_grant"}, status_code=400)
                    await resp(scope, receive, send)
                    return

                client_id = code_data.get("client_id", "client")
                now = int(time.time())
                access_token = _sign_payload(
                    {"kind": "access", "client_id": client_id, "exp": now + ACCESS_TOKEN_TTL_SEC},
                    self.mcp_auth_token,
                )
                refresh_token = _sign_payload(
                    {"kind": "refresh", "client_id": client_id, "exp": now + ACCESS_TOKEN_TTL_SEC * 3},
                    self.mcp_auth_token,
                )
                resp = JSONResponse(
                    {
                        "access_token": access_token,
                        "token_type": "Bearer",
                        "expires_in": ACCESS_TOKEN_TTL_SEC,
                        "refresh_token": refresh_token,
                        "scope": "mcp:tools",
                    },
                    headers={"Cache-Control": "no-store"},
                )
                await resp(scope, receive, send)
                return

            if grant_type == "refresh_token":
                refresh_token = (params.get("refresh_token") or [""])[0]
                r_data = _verify_payload(refresh_token, self.mcp_auth_token, "refresh")
                if not r_data:
                    resp = JSONResponse({"error": "invalid_grant"}, status_code=400)
                    await resp(scope, receive, send)
                    return
                now = int(time.time())
                client_id = r_data.get("client_id", "client")
                access_token = _sign_payload(
                    {"kind": "access", "client_id": client_id, "exp": now + ACCESS_TOKEN_TTL_SEC},
                    self.mcp_auth_token,
                )
                new_refresh = _sign_payload(
                    {"kind": "refresh", "client_id": client_id, "exp": now + ACCESS_TOKEN_TTL_SEC * 3},
                    self.mcp_auth_token,
                )
                resp = JSONResponse(
                    {
                        "access_token": access_token,
                        "token_type": "Bearer",
                        "expires_in": ACCESS_TOKEN_TTL_SEC,
                        "refresh_token": new_refresh,
                        "scope": "mcp:tools",
                    },
                    headers={"Cache-Control": "no-store"},
                )
                await resp(scope, receive, send)
                return

            resp = JSONResponse({"error": "unsupported_grant_type"}, status_code=400)
            await resp(scope, receive, send)
            return

        if path == "/mcp":
            headers = {k.decode("latin1").lower(): v.decode("latin1") for k, v in scope.get("headers", [])}
            if not verify_mcp_bearer_token(headers.get("authorization"), self.mcp_auth_token):
                resp = JSONResponse(
                    {"error": "Unauthorized"},
                    status_code=401,
                    headers={
                        "WWW-Authenticate": f'Bearer resource_metadata="{origin}/.well-known/oauth-protected-resource"'
                    },
                )
                await resp(scope, receive, send)
                return

        await self.app(scope, receive, send)
