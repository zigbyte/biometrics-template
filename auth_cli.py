"""One-time local OAuth helper to obtain a GOOGLE_REFRESH_TOKEN for Google Health API v4."""

from __future__ import annotations

import http.server
import os
import secrets
import threading
import urllib.parse
import webbrowser
from pathlib import Path

import httpx

HEALTH_SCOPES = [
    "openid",
    "https://www.googleapis.com/auth/userinfo.email",
    "https://www.googleapis.com/auth/googlehealth.activity_and_fitness.readonly",
    "https://www.googleapis.com/auth/googlehealth.health_metrics_and_measurements.readonly",
    "https://www.googleapis.com/auth/googlehealth.sleep.readonly",
    "https://www.googleapis.com/auth/googlehealth.nutrition.readonly",
    "https://www.googleapis.com/auth/googlehealth.nutrition.writeonly",
]

PORT = 3003
REDIRECT_URI = f"http://localhost:{PORT}/auth/callback"


def main() -> None:
    client_id = os.environ.get("GOOGLE_CLIENT_ID", "").strip()
    client_secret = os.environ.get("GOOGLE_CLIENT_SECRET", "").strip()
    if not client_id or not client_secret:
        raise SystemExit("Set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET environment variables first.")

    state = secrets.token_urlsafe(16)
    done_event = threading.Event()
    result: dict[str, str] = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path != "/auth/callback":
                self.send_response(404)
                self.end_headers()
                return
            qs = urllib.parse.parse_qs(parsed.query)
            if (qs.get("state") or [""])[0] != state:
                self.send_response(400)
                self.end_headers()
                self.wfile.write(b"Invalid state")
                return
            code = (qs.get("code") or [""])[0]
            if not code:
                self.send_response(400)
                self.end_headers()
                self.wfile.write(b"Missing code")
                return

            resp = httpx.post(
                "https://oauth2.googleapis.com/token",
                data={
                    "code": code,
                    "client_id": client_id,
                    "client_secret": client_secret,
                    "redirect_uri": REDIRECT_URI,
                    "grant_type": "authorization_code",
                },
                timeout=15.0,
            )
            data = resp.json()
            if resp.status_code != 200 or not data.get("refresh_token"):
                self.send_response(500)
                self.end_headers()
                self.wfile.write(f"Token exchange failed: {data}".encode("utf-8"))
                result["error"] = str(data)
                done_event.set()
                return

            result["refresh_token"] = data["refresh_token"]
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"<h2>Biometrics Google Health Authorized! You can close this tab.</h2>")
            done_event.set()

        def log_message(self, format: str, *args) -> None:
            return

    server = http.server.HTTPServer(("127.0.0.1", PORT), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    auth_url = "https://accounts.google.com/o/oauth2/v2/auth?" + urllib.parse.urlencode(
        {
            "client_id": client_id,
            "redirect_uri": REDIRECT_URI,
            "response_type": "code",
            "scope": " ".join(HEALTH_SCOPES),
            "access_type": "offline",
            "prompt": "consent",
            "state": state,
        }
    )
    print(f"Open this URL in your browser to authorize Google Health:\n\n{auth_url}\n")
    webbrowser.open(auth_url)

    done_event.wait(timeout=300)
    server.shutdown()

    if "refresh_token" not in result:
        raise SystemExit(f"Failed: {result.get('error', 'timed out')}")

    data_dir = Path.home() / ".local" / "share" / "biometrics"
    data_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(data_dir, 0o700)
    env_file = data_dir / ".env"
    existing_lines = (
        [ln for ln in env_file.read_text(encoding="utf-8").splitlines() if not ln.startswith("GOOGLE_REFRESH_TOKEN=")]
        if env_file.exists()
        else []
    )
    existing_lines.append(f"GOOGLE_REFRESH_TOKEN={result['refresh_token']}")
    env_file.write_text("\n".join(existing_lines) + "\n", encoding="utf-8")
    os.chmod(env_file, 0o600)
    print(f"Saved GOOGLE_REFRESH_TOKEN to {env_file} (mode 0600).")


if __name__ == "__main__":
    main()
