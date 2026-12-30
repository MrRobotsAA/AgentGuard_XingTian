"""AgentGuard session reader for Python 3.11+."""

import argparse
import hmac
import json
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
from threading import BoundedSemaphore
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlsplit, unquote
import webbrowser
from guard.access import LOCAL_HOSTS, USERNAME, RemoteAccess, address, authority
from guard.library import Library, inspect_app, config_text
from guard.overview import overview
from guard.network import NetworkMonitor, resolve
from guard.scan import MAX_UPLOAD, ScanService
from guard.scan_rules import MAX_RULE_REQUEST
from guard.review import ReviewService
from guard.setup_aiyara import STATE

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

    def send(self, data, code=200, mime="application/json", headers=None):
        if not isinstance(data, bytes):
            data = json.dumps(data, ensure_ascii=False).encode("utf8", errors="replace")
        self.send_response(code)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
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

    def authorize(self):
        port = self.server.server_port
        host = self.headers.get("Host", "")
        tls = isinstance(self.connection, ssl.SSLSocket)
        name = authority(host, port, tls)
        origin = ("https://" if tls else "http://") + host
        if (
            not name
            or any(
                len(self.headers.get_all(k, [])) > 1
                for k in ("Host", "Origin", "Authorization")
            )
            or self.headers.get("Origin", origin) != origin
            or (
                self.headers.get("Sec-Fetch-Site") in ("cross-site", "same-site")
                and not (
                    self.command == "GET"
                    and self.headers.get("Sec-Fetch-Mode") == "navigate"
                )
            )
        ):
            self.send({"error": "请求地址或来源无效"}, 403)
            return False

        local_ip = address(self.connection.getsockname()[0])
        if not tls:
            # A remote Host header or X-Forwarded-For cannot prove local access.
            if (
                name in LOCAL_HOSTS
                and local_ip.is_loopback
                and address(self.client_address[0]).is_loopback
            ):
                return True
            if (
                self.server.remote
                and self.command == "GET"
                and self.path == "/"
                and name.strip("[]") == str(local_ip)
            ):
                self.send({}, 307, headers={"Location": f"https://{name}:{port}/"})
            else:
                self.send({"error": "远程访问请使用 HTTPS"}, 403)
            return False
        if self.server.remote.accepts(self.headers.get("Authorization", "")):
            return True
        self.send(
            {"error": "请使用远程访问密码登录"}, 401,
            headers={"WWW-Authenticate": 'Basic realm="AgentGuard"'},
        )
        return False

    def do_GET(self):
        if not self.authorize():
            return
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
        if not self.authorize():
            return
        if not hmac.compare_digest(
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
                password = unquote(self.headers.get("X-Zip-Password", ""))
                return self.send(
                    self.server.scans.start(
                        "upload", name, body, zip_password=password,
                        expected=self.headers.get("X-Rule-Checksum"),
                    )
                )
            edit_rules = self.path in ("/api/scan/rules/check", "/api/scan/rules/save")
            if (
                not 0 < size <= (MAX_RULE_REQUEST if edit_rules else 16383)
                or self.headers.get_content_type() != "application/json"
                or self.headers.get("Transfer-Encoding")
            ):
                raise ValueError("请求格式不正确")
            obj = json.loads(self.rfile.read(size))
            if edit_rules:
                if not isinstance(obj, dict) or set(obj) != {"groups", "revision"}:
                    raise ValueError("规则配置参数错误")
                return self.send(self.server.scans.update_rules(
                    obj["groups"], obj["revision"], persist=self.path.endswith("/save")
                ))
            if not isinstance(obj, dict) or any(
                not isinstance(v, str) for v in obj.values()
            ):
                raise ValueError("参数必须为字符串")
            lib = self.server.library
            if self.path == "/api/apps":
                res = lib.list()
            elif self.path == "/api/review/options" and not obj:
                res = self.server.review.options()
            elif self.path == "/api/review/run" and set(obj) == {"app", "id", "traffic", "scan", "pi"}:
                res = self.server.review.run(**obj)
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
            elif self.path == "/api/scan/rules" and not obj:
                res = self.server.scans.rule_config()
            elif self.path == "/api/scan/status":
                res = self.server.scans.status()
            elif self.path == "/api/scan/run":
                if set(obj) - {"checksum"}:
                    raise ValueError("只能扫描已配置的目录")
                res = self.server.scans.start("samples", expected=obj.get("checksum"))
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


class GuardServer(ThreadingHTTPServer):
    def __init__(self, port, remote):
        self.remote = remote
        self.slots = BoundedSemaphore(48)
        bind = "127.0.0.1"
        if remote:
            bind = "0.0.0.0"
            if socket.has_dualstack_ipv6():
                self.address_family = socket.AF_INET6
                bind = "::"
        super().__init__((bind, port), Handler)

    def server_bind(self):
        if self.address_family == socket.AF_INET6:
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            return self.shutdown_request(request)
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            # Handshake in a worker so a slow client cannot block accept().
            request.settimeout(10)
            if self.remote and request.recv(1, socket.MSG_PEEK) == b"\x16":
                request = self.remote.tls.wrap_socket(request, server_side=True)
            super().process_request_thread(request, client_address)
        except OSError:
            request.close()
        finally:
            self.slots.release()

    def server_close(self):
        super().server_close()
        if hasattr(self, "network"):
            self.network.stop()


def create_server(port, settings, *, remote=None):
    server = GuardServer(port, remote)
    server.network = NetworkMonitor(settings.parent)
    server.nonce = secrets.token_hex(32)
    server.library = Library(settings)
    server.scans = ScanService(settings.parent)
    server.review = ReviewService(server.library, server.network, server.scans)
    return server


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--open", action="store_true")
    parser.add_argument("--local-only", action="store_true", help="仅监听 127.0.0.1")
    parser.add_argument(
        "--monitor-claude", type=int, metavar="PID", help="启动时监听指定的 Claude 进程"
    )
    parser.add_argument(
        "--settings", type=Path, default=STATE / "apps.json"
    )
    args = parser.parse_args()
    try:
        remote = None if args.local_only else RemoteAccess()
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        parser.error(f"无法启用远程 HTTPS 访问，可用 --local-only 仅本机启动。{exc}")
    with create_server(args.port, args.settings, remote=remote) as server:
        url = f"http://127.0.0.1:{server.server_port}/"
        if args.monitor_claude is not None:
            try:
                server.network.start(str(args.monitor_claude))
                url += "#network"
            except ValueError as exc:
                parser.error(str(exc))
        print("AgentGuard  " + url, flush=True)
        if remote:
            print(f"HTTPS  https://<IP>:{server.server_port}/   user  {USERNAME}")
            print(f"Password file  {remote.password_file}")
            print(f"Certificate SHA-256  {remote.fingerprint}", flush=True)
        if args.open:
            webbrowser.open(url)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
