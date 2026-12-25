"""
Lightweight HTTP server for local preview and Render deployment.

Serves static files from ./public and forwards /api/* requests to backend.py.
Uses only the Python 3 standard library.
"""

from __future__ import annotations

import json
import mimetypes
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from backend import handle_api_request

PUBLIC_DIR = Path(__file__).resolve().parent / "public"

EXTRA_MIME_TYPES = {
    ".js": "application/javascript; charset=utf-8",
    ".mjs": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".html": "text/html; charset=utf-8",
    ".svg": "image/svg+xml",
    ".json": "application/json; charset=utf-8",
    ".ico": "image/x-icon",
}


class AppHandler(BaseHTTPRequestHandler):
    server_version = "ChrisMomServer/1.0"

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        # Keep logs concise and free of sensitive query strings/bodies
        method = getattr(self, "command", "-")
        raw_path = getattr(self, "path", "-")
        clean = urllib.parse.urlsplit(raw_path).path
        print(f"{method} {clean} - {args[1] if len(args) > 1 else '-'}")

    def _client_ip(self) -> str:
        forwarded = self.headers.get("X-Forwarded-For", "")
        if forwarded:
            return forwarded.split(",")[0].strip()
        return self.client_address[0] if self.client_address else "unknown"

    def _send_security_headers(self, is_api: bool = False) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        if is_api:
            self.send_header("Cache-Control", "no-store")
        else:
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; "
                "style-src 'self' https://fonts.googleapis.com 'unsafe-inline'; "
                "font-src 'self' https://fonts.gstatic.com; "
                "img-src 'self' data:; "
                "script-src 'self'; "
                "connect-src 'self'; "
                "base-uri 'self'; "
                "frame-ancestors 'none';",
            )

    def _handle_api(self) -> None:
        length = int(self.headers.get("Content-Length") or "0")
        body = self.rfile.read(min(length, 256 * 1024)) if length > 0 else b""
        status, payload = handle_api_request(
            self.command,
            self.path,
            body_bytes=body,
            client_ip=self._client_ip(),
        )
        encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self._send_security_headers(is_api=True)
        self.end_headers()
        self.wfile.write(encoded)

    def _serve_static(self) -> None:
        req_path = urllib.parse.urlsplit(self.path).path
        if req_path == "/" or req_path == "":
            target = PUBLIC_DIR / "index.html"
        else:
            rel = req_path.lstrip("/")
            candidate = (PUBLIC_DIR / rel).resolve()
            if not str(candidate).startswith(str(PUBLIC_DIR.resolve())) or not candidate.is_file():
                # Fallback to SPA entry for clean non-API routes
                if "." not in Path(rel).name:
                    target = PUBLIC_DIR / "index.html"
                else:
                    self.send_response(404)
                    self._send_security_headers(is_api=False)
                    self.end_headers()
                    self.wfile.write(b"Not found")
                    return
            else:
                target = candidate

        ext = target.suffix.lower()
        content_type = EXTRA_MIME_TYPES.get(ext) or mimetypes.guess_type(str(target))[0] or "application/octet-stream"
        data = target.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-cache" if ext in (".html", ".js", ".css") else "public, max-age=3600")
        self._send_security_headers(is_api=False)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:  # noqa: N802
        if self.path.startswith("/api/"):
            self._handle_api()
        else:
            self._serve_static()

    def do_POST(self) -> None:  # noqa: N802
        if self.path.startswith("/api/"):
            self._handle_api()
        else:
            self.send_response(405)
            self.end_headers()


def main() -> None:
    port = int(os.environ.get("PORT", "8000"))
    host = "0.0.0.0"
    server = ThreadingHTTPServer((host, port), AppHandler)
    print(f"Chris Mom & Chris Child server running on http://localhost:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down...")
        server.server_close()


if __name__ == "__main__":
    main()

