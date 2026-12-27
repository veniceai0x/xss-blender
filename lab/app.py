from __future__ import annotations

import argparse
import html
import ipaddress
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse


def is_loopback_host(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class LabState:
    def __init__(self) -> None:
        self._comments: list[dict[str, object]] = []
        self._next_id = 1
        self._lock = threading.Lock()

    def add_comment(self, text: str) -> int:
        with self._lock:
            comment_id = self._next_id
            self._next_id += 1
            self._comments.append({"id": comment_id, "text": text})
            return comment_id

    def list_comments(self) -> list[dict[str, object]]:
        with self._lock:
            return [dict(comment) for comment in self._comments]

    def delete_comment(self, comment_id: int) -> bool:
        with self._lock:
            for index, comment in enumerate(self._comments):
                if comment["id"] == comment_id:
                    del self._comments[index]
                    return True
            return False


def page(title: str, body: str) -> str:
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{html.escape(title)}</title>
</head>
<body>
  <nav><a href="/">Xss Blender lab</a></nav>
  <main>
    <h1>{html.escape(title)}</h1>
    {body}
  </main>
</body>
</html>
"""


class LabRequestHandler(BaseHTTPRequestHandler):
    server_version = "XssBlenderLab/1.0"

    @property
    def state(self) -> LabState:
        return self.server.state

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/":
            body = """
            <ul>
              <li><a href="/reflected?message=Hello">Reflected query parameter</a></li>
              <li><a href="/stored">Stored comment</a></li>
              <li><a href="/dom">DOM hash sink</a></li>
              <li><a href="/safe?message=Hello">Safe escaped control</a></li>
            </ul>
            <p>These pages are intentionally vulnerable. Use only on loopback.</p>
            """
            self.send_html(page("Xss Blender lab", body))
        elif parsed.path == "/reflected":
            message = parse_qs(parsed.query).get("message", ["Hello"])[0]
            body = f'<p>Untrusted query value:</p><div id="message">{message}</div>'
            self.send_html(page("Reflected query parameter", body))
        elif parsed.path == "/safe":
            message = parse_qs(parsed.query).get("message", ["Hello"])[0]
            body = f'<p>Escaped query value:</p><div id="message">{html.escape(message, quote=True)}</div>'
            self.send_html(page("Safe escaped control", body))
        elif parsed.path == "/stored":
            items = "".join(
                f"<li>{comment['text']}</li>" for comment in self.state.list_comments()
            )
            body = f"""
            <form action="/stored" method="post">
              <label for="comment">Comment</label>
              <textarea id="comment" name="comment" required></textarea>
              <button type="submit">Save</button>
            </form>
            <ul id="comments">{items}</ul>
            """
            self.send_html(page("Stored comment", body))
        elif parsed.path == "/dom":
            body = """
            <p>Untrusted hash value:</p>
            <div id="output"></div>
            <script>
              const output = document.getElementById("output");
              output.innerHTML = decodeURIComponent(window.location.hash.slice(1));
            </script>
            """
            self.send_html(page("DOM hash sink", body))
        elif parsed.path == "/health":
            self.send_json({"status": "ok"})
        else:
            self.send_error(404)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path not in {"/stored", "/api/comments"}:
            self.send_error(404)
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.send_error(400)
            return
        if length <= 0 or length > 4096:
            self.send_error(413)
            return
        fields = parse_qs(self.rfile.read(length).decode("utf-8"), keep_blank_values=True)
        comment = fields.get("comment", [""])[0].strip()
        if not comment:
            self.send_error(400, "comment is required")
            return
        comment_id = self.state.add_comment(comment)
        if parsed.path == "/api/comments":
            self.send_json({"id": comment_id})
        else:
            self.send_response(303)
            self.send_header("Location", "/stored")
            self.end_headers()

    def do_DELETE(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path != "/api/comments":
            self.send_error(404)
            return
        try:
            comment_id = int(parse_qs(parsed.query)["id"][0])
        except (KeyError, ValueError):
            self.send_error(400, "numeric id is required")
            return
        if not self.state.delete_comment(comment_id):
            self.send_error(404)
            return
        self.send_response(204)
        self.end_headers()

    def send_html(self, content: str, status: int = 200) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(content.encode("utf-8"))))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(content.encode("utf-8"))

    def send_json(self, value: object, status: int = 200) -> None:
        content = json.dumps(value).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(content)


class LabServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address: tuple[str, int]) -> None:
        super().__init__(address, LabRequestHandler)
        self.state = LabState()


def create_server(host: str = "127.0.0.1", port: int = 8000) -> LabServer:
    if not is_loopback_host(host):
        raise ValueError("The lab only binds to loopback addresses")
    return LabServer((host, port))


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the loopback-only XSS training lab")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    try:
        server = create_server(args.host, args.port)
    except ValueError as error:
        parser.error(str(error))
    print(f"Xss Blender lab listening on http://{args.host}:{server.server_port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
