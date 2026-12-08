#!/usr/bin/env python3
"""
Local web page for the two simulations.

    python3 web/server.py               # then open http://localhost:8000
    python3 web/server.py --port 9000

/shamir shows data/shamir.json and /pgp shows data/pgp.json. If the file does not
exist, the page shows the same fields, empty (from web/templates/). The button on
each page runs its script with --json and shows the new results.

The server only listens on this computer. Only the Python standard library.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

WEB = Path(__file__).resolve().parent
ROOT = WEB.parent
RUN_TIMEOUT = 180  # seconds; a full run takes about five

SCRIPTS = {
    "shamir": ROOT / "shamir" / "shamir.py",
    "pgp": ROOT / "naive-approach" / "PGP.py",
}
RUNNING = {name: threading.Lock() for name in SCRIPTS}  # held while the script runs

# Every file the browser may ask for.
STATIC = {
    "/static/style.css": "text/css; charset=utf-8",
    "/static/app.js": "text/javascript; charset=utf-8",
    "/static/icon.svg": "image/svg+xml",
}


def results(name: str) -> dict:
    """The last results of a simulation, or its empty template if there are none."""
    body = {"running": RUNNING[name].locked(), "empty": False, "error": None}
    try:
        body["data"] = json.loads((ROOT / "data" / f"{name}.json").read_text(encoding="utf-8"))
    except (FileNotFoundError, ValueError):  # ValueError: the file is only half written
        body["data"] = json.loads((WEB / "templates" / f"{name}.json").read_text(encoding="utf-8"))
        body["empty"] = True
    return body


def run_script(name: str) -> str | None:
    """Run a simulation; return what went wrong, if anything."""
    env = dict(os.environ)
    if sys.platform == "darwin":
        env["TMPDIR"] = "/tmp"  # the default is too long for gpg-agent's sockets (see README)
    try:
        proc = subprocess.run([sys.executable, str(SCRIPTS[name]), "--json", f"{name}.json"],
                              cwd=ROOT, env=env, stdin=subprocess.DEVNULL, capture_output=True,
                              text=True, errors="replace", timeout=RUN_TIMEOUT)
    except subprocess.TimeoutExpired:
        return f"The script was stopped because it took longer than {RUN_TIMEOUT} seconds."
    # A failed check also exits with 1, but then the results were written and show it.
    if proc.returncode == 0 or (proc.returncode == 1 and proc.stdout.startswith("wrote ")):
        return None
    print(proc.stderr, file=sys.stderr)
    last_line = (proc.stderr.strip().splitlines() or ["no error message"])[-1]
    return f"The script stopped with exit code {proc.returncode}: {last_line}"


class Handler(BaseHTTPRequestHandler):
    def reply(self, status: int, body: bytes, content_type: str, **headers: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'self'")
        for key, value in headers.items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def reply_json(self, status: int, body: dict) -> None:
        self.reply(status, json.dumps(body).encode(), "application/json")

    def from_this_page(self) -> bool:
        """Refuse requests that another website makes through the user's browser."""
        host = self.headers.get("Host", "")
        origin = self.headers.get("Origin")
        return (urlsplit(f"//{host}").hostname in ("localhost", "127.0.0.1")
                and origin in (None, f"http://{host}"))

    def do_GET(self) -> None:
        path = urlsplit(self.path).path
        if not self.from_this_page():
            self.reply(403, b"Forbidden", "text/plain")
        elif path == "/":
            self.reply(302, b"", "text/plain", Location="/shamir")
        elif path.strip("/") in SCRIPTS:
            self.reply(200, (WEB / "static" / "index.html").read_bytes(), "text/html; charset=utf-8")
        elif path in STATIC:
            self.reply(200, (WEB / path.lstrip("/")).read_bytes(), STATIC[path])
        elif path.startswith("/api/") and path[len("/api/"):] in SCRIPTS:
            self.reply_json(200, results(path[len("/api/"):]))
        else:
            self.reply(404, b"Not found", "text/plain")

    def do_POST(self) -> None:
        parts = urlsplit(self.path).path.strip("/").split("/")
        if not self.from_this_page():
            self.reply(403, b"Forbidden", "text/plain")
        elif len(parts) == 3 and parts[0] == "api" and parts[1] in SCRIPTS and parts[2] == "run":
            name = parts[1]
            if not RUNNING[name].acquire(blocking=False):  # started from another tab
                self.reply_json(409, results(name))
                return
            try:
                error = run_script(name)
            finally:
                RUNNING[name].release()
            self.reply_json(200, {**results(name), "error": error})
        else:
            self.reply(404, b"Not found", "text/plain")

    def log_request(self, code: int | str = "-", size: int | str = "-") -> None:
        if self.command == "POST" or str(code) >= "400":
            super().log_request(code, size)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", type=int, default=8000)
    args = ap.parse_args()
    try:
        server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    except OSError as e:
        print(f"cannot use port {args.port} ({e.strerror}); try another one with --port", file=sys.stderr)
        return 1
    print(f"Open http://localhost:{args.port} (Ctrl+C to stop)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
