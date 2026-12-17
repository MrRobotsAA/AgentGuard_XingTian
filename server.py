"""AgentGuard: local-only session reader for Python 3.11+."""

import argparse
import hmac
import json
from pathlib import Path
import secrets
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlsplit, unquote
import webbrowser
from guard.library import Library, inspect_app, config_text
from guard.overview import overview
from guard.network import NetworkMonitor, resolve
from guard.scan import MAX_UPLOAD, ScanService

ROOT = Path(__file__).resolve().parent
ASSETS = {
    "/": "text/html",
    "/main.js": "text/javascript",
    "/main.css": "text/css",
    "/icon.svg": "image/svg+xml",
    "/main.js.LEGAL.txt": "text/plain",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass  # requests and local paths do not belong in logs

    def send(self, data, code=200, mime="application/json"):
        if not isinstance(data, bytes):
            data = json.dumps(data, ensure_ascii=False).encode("utf8", errors="replace")
        self.send_response(code)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; connect-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        )
        self.end_headers()
        self.wfile.write(data)

    def allowed(self):
        port = self.server.server_port
        host = self.headers.get("Host", "")
        return (
            host in (f"localhost:{port}", f"127.0.0.1:{port}")
            and (self.headers.get("Origin", f"http://{host}") == f"http://{host}")
            and (
                self.headers.get("Sec-Fetch-Site") not in ("cross-site", "same-site")
                or self.command == "GET"
                and self.headers.get("Sec-Fetch-Mode") == "navigate"
            )
        )

    def do_GET(self):
        if not self.allowed():
            return self.send({"error": "仅允许本地访问"}, 403)
        route = urlsplit(self.path).path
        if route not in ASSETS:
            return self.send({"error": "不存在"}, 404)
        name = "index.html" if route == "/" else route[1:]
        try:
            data = (ROOT / "static" / name).read_bytes()
        except OSError:
            return self.send({"error": "缺少界面文件，请先执行 npm run build"}, 404)
        if route == "/":
            data = data.replace(b"__NONCE__", self.server.nonce.encode())
        self.send(data, mime=ASSETS[route])

    def do_POST(self):
        if not self.allowed() or not hmac.compare_digest(
            self.headers.get("X-Local-Token", "").encode(), self.server.nonce.encode()
        ):
            return self.send({"error": "访问已过期，请刷新页面"}, 403)
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if self.path == "/api/scan/file":
                if (
                    not 0 < size <= MAX_UPLOAD
                    or self.headers.get_content_type() != "application/octet-stream"
                    or self.headers.get("Transfer-Encoding")
                ):
                    return self.send({"error": "请选择不超过 32 MiB 的文件"}, 400)
                self.connection.settimeout(30)
                name = unquote(self.headers.get("X-File-Name", ""))
                body = self.rfile.read(size)
                if len(body) != size:
                    raise ValueError("上传不完整")
                return self.send(self.server.scans.start("upload", name, body))
            if (
                not 0 < size < 16384
                or self.headers.get_content_type() != "application/json"
            ):
                raise ValueError("请求格式不正确")
            obj = json.loads(self.rfile.read(size))
            if not isinstance(obj, dict) or any(
                not isinstance(v, str) for v in obj.values()
            ):
                raise ValueError("参数必须为字符串")
            lib = self.server.library
            if self.path == "/api/apps":
                res = lib.list()
            elif self.path == "/api/network/status" and not obj:
                res = self.server.network.status()
            elif self.path == "/api/network/resolve" and set(obj) == {"pid"}:
                res = resolve(obj["pid"])
            elif self.path == "/api/network/start" and {"pid", "created"} <= set(
                obj
            ) <= {"pid", "created", "follow", "packets", "retain"}:
                res = self.server.network.start(**obj)
            elif self.path == "/api/network/packets" and {"session"} <= set(obj) <= {
                "session",
                "pid",
                "flow",
                "protocol",
                "saved",
            }:
                res = self.server.network.packets(**obj)
            elif self.path == "/api/network/history" and not obj:
                res = self.server.network.archive.list()
            elif self.path == "/api/network/replay" and set(obj) == {"session"}:
                res = self.server.network.archive.read(obj["session"])
                res.pop("frames", None)
            elif self.path == "/api/network/delete" and set(obj) == {"session"}:
                res = self.server.network.delete(obj["session"])
            elif self.path == "/api/network/stop" and not obj:
                res = self.server.network.stop()
            elif self.path.startswith("/api/network/"):
                raise ValueError("网络监控参数错误")
            elif self.path == "/api/scan/status":
                res = self.server.scans.status()
            elif self.path == "/api/scan/run":
                if obj:
                    raise ValueError("只能扫描已配置的目录")
                res = self.server.scans.start("samples")
            elif self.path == "/api/overview":
                res = overview(lib)
            elif self.path in ("/api/save", "/api/remove"):
                res = lib.save(obj, self.path == "/api/remove")
            else:
                app = lib.get(obj.get("app"))
                if self.path == "/api/list":
                    res = lib.sessions(app, obj.get("q", ""))
                elif self.path == "/api/session":
                    res = lib.session(app, obj.get("id"))
                elif self.path == "/api/config":
                    res = inspect_app(app)
                elif self.path == "/api/file":
                    res = config_text(app, obj.get("id"))
                else:
                    raise LookupError("接口不存在")
            self.send(res)
        except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError):
            pass
        except LookupError as exc:
            self.send({"error": str(exc)}, 404)
        except (ValueError, RuntimeError) as exc:
            self.send({"error": str(exc)}, 400)
        except OSError:
            self.send({"error": "无法访问本地文件，请检查目录和权限"}, 400)
        except Exception:
            self.send({"error": "无法解析该数据，请核对会话格式"}, 500)


class LocalServer(ThreadingHTTPServer):
    def server_close(self):
        super().server_close()
        if hasattr(self, "network"):
            self.network.stop()


def create_server(port, settings):
    server = LocalServer(("127.0.0.1", port), Handler)
    server.network = NetworkMonitor(settings.parent)
    server.nonce = secrets.token_hex(32)
    server.library = Library(settings)
    server.scans = ScanService(settings.parent)
    return server


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--open", action="store_true")
    parser.add_argument(
        "--monitor-claude", type=int, metavar="PID", help="启动时监听指定的 Claude 进程"
    )
    parser.add_argument(
        "--settings", type=Path, default=ROOT / ".agentguard" / "apps.json"
    )
    args = parser.parse_args()
    with create_server(args.port, args.settings) as server:
        url = f"http://127.0.0.1:{server.server_port}/"
        if args.monitor_claude is not None:
            try:
                server.network.start(str(args.monitor_claude))
                url += "#network"
            except ValueError as exc:
                parser.error(str(exc))
        print("AgentGuard  " + url, flush=True)
        if args.open:
            webbrowser.open(url)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
