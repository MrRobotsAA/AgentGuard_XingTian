"""Access policy for the local HTTP and authenticated remote HTTPS endpoints."""

from base64 import b64encode
from hashlib import sha256
import hmac
from ipaddress import ip_address
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import ssl
import subprocess
from tempfile import TemporaryDirectory


REMOTE_DIR = Path.home() / ".agentguard-xingtian" / "remote"
USERNAME = "agentguard"
LOCAL_HOSTS = ("localhost", "127.0.0.1", "[::1]")


def address(value):
    ip = ip_address(value.split("%", 1)[0])
    return getattr(ip, "ipv4_mapped", None) or ip


def interface_ips():
    try:
        import psutil
    except ImportError:
        try:
            rows = socket.getaddrinfo(socket.gethostname(), None)
        except socket.gaierror:
            return set()
        return {address(row[4][0]) for row in rows}
    return {
        address(row.address)
        for rows in psutil.net_if_addrs().values()
        for row in rows
        if row.family in (socket.AF_INET, socket.AF_INET6)
    }


def make_certificate(cert, key):
    # Do not search the current project for an executable on Windows.
    executable = "openssl.exe" if os.name == "nt" else "openssl"
    for path in os.get_exec_path():
        if os.path.isabs(path) and (openssl := shutil.which(os.path.join(path, executable))):
            break
    else:
        raise ValueError("首次生成远程证书需要 OpenSSL，或提供 cert.pem 和 key.pem")
    names = ["DNS:localhost", "IP:127.0.0.1", "IP:::1"]
    hostname = socket.gethostname()
    if re.fullmatch(r"[a-zA-Z0-9.-]+", hostname):
        names.append("DNS:" + hostname)
    names.extend(
        f"IP:{ip}" for ip in sorted(interface_ips(), key=str)
        if not ip.is_loopback and not ip.is_unspecified
    )
    with TemporaryDirectory(dir=cert.parent) as tmp:
        result = subprocess.run(
            [
                openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt",
                "ec_paramgen_curve:prime256v1", "-nodes", "-sha256", "-days", "365",
                "-config", os.devnull, "-subj", "/CN=AgentGuard",
                "-addext", "basicConstraints=critical,CA:FALSE",
                "-addext", "extendedKeyUsage=serverAuth",
                "-addext", "subjectAltName=" + ",".join(names),
                "-keyout", "key.pem", "-out", "cert.pem",
            ],
            cwd=tmp, stdin=subprocess.DEVNULL, capture_output=True, timeout=15,
        )
        if result.returncode:
            raise ValueError("OpenSSL 无法创建证书，请检查版本和目录权限")
        for dest in (key, cert):
            src = Path(tmp) / dest.name
            src.chmod(0o600)
            src.replace(dest)


class RemoteAccess:
    def __init__(self, directory=REMOTE_DIR):
        directory.mkdir(parents=True, mode=0o700, exist_ok=True)
        if os.name != "nt":
            directory.chmod(0o700)
        cert, key = directory / "cert.pem", directory / "key.pem"
        if not cert.exists() and not key.exists():
            make_certificate(cert, key)
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.tls.minimum_version = ssl.TLSVersion.TLSv1_2
        self.tls.load_cert_chain(cert, key, password=b"")
        end = "-----END CERTIFICATE-----"
        leaf, marker, _ = cert.read_text("ascii").partition(end)
        der = ssl.PEM_cert_to_DER_cert(leaf + marker)
        self.fingerprint = sha256(der).hexdigest()
        self.password_file = directory / "password.txt"
        if not self.password_file.exists():
            with self.password_file.open("x", encoding="ascii") as stream:
                stream.write(secrets.token_urlsafe(24) + "\n")
        if os.name != "nt":
            self.password_file.chmod(0o600)
        password = self.password_file.read_text("ascii").strip()
        if not re.fullmatch(r"[!-~]{20,128}", password):
            raise ValueError("远程密码须为 20 至 128 个非空白可见 ASCII 字符")
        self._auth = b"Basic " + b64encode(f"{USERNAME}:{password}".encode())

    def accepts(self, authorization):
        return hmac.compare_digest(authorization.encode(), self._auth)


def authority(host, port, tls):
    """Accept a single IP literal or DNS name and the actual listening port."""
    host = host.lower()
    if host.endswith(f":{port}"):
        host = host[: -len(f":{port}")]
    elif port != (443 if tls else 80):
        return None
    if re.fullmatch(r"[a-z0-9.-]{1,253}", host):
        return host
    if host.startswith("[") and host.endswith("]"):
        try:
            if ip_address(host[1:-1]).version == 6:
                return host
        except ValueError:
            pass
    return None
