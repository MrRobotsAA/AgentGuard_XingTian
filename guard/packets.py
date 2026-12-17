"""One Npcap reader per interface. Only decoded, bounded metadata crosses the reader."""

import ctypes as ct
import os
from pathlib import Path
import re
from socket import AF_INET, AF_INET6, inet_ntop
from struct import unpack_from, error as StructError
from urllib.parse import urlsplit


def domain(s):
    if not s or not isinstance(s, str):
        return ""
    s = s.lower().rstrip(".")
    return (
        s
        if 0 < len(s) <= 253
        and all(re.fullmatch(r"[a-z0-9_-]{1,63}", part) for part in s.split("."))
        else ""
    )


def word(b, i):
    return unpack_from("!H", b, i)[0]


def dns(b):
    # Parse just the first question. Disallow compression pointers in that name.
    if len(b) < 17 or not word(b, 4):
        return None
    pos, parts = 12, []
    while pos < min(len(b), 268):
        n = b[pos]
        pos += 1
        if not n:
            name = domain(".".join(parts))
            if not name or pos + 4 > len(b):
                return None
            kind = word(b, pos)
            typ = {
                1: "A",
                2: "NS",
                5: "CNAME",
                12: "PTR",
                15: "MX",
                16: "TXT",
                28: "AAAA",
                33: "SRV",
                65: "HTTPS",
            }.get(kind, str(kind))
            return dict(
                app="DNS", domain=name, info=("响应 " if b[2] & 128 else "查询 ") + typ
            )
        if n > 63:
            return None
        parts.append(b[pos : pos + n].decode("ascii"))
        pos += n


def sni(b):
    # TLS ClientHello in a single record. No application data or keys are read.
    if len(b) < 44 or b[:2] != b"\x16\x03" or b[5] != 1:
        return ""
    end = min(5 + word(b, 3), 9 + int.from_bytes(b[6:9], "big"), len(b))
    i = 44 + b[43]
    i += 2 + word(b, i)
    i += 1 + b[i]
    end = min(end, i + 2 + word(b, i))
    i += 2
    while i + 4 <= end:
        typ, n = unpack_from("!HH", b, i)
        i += 4
        if i + n > end:
            return ""
        if typ == 0 and n >= 5 and b[i + 2] == 0:
            size = word(b, i + 3)
            if size <= n - 5 and 3 + size <= word(b, i):
                return domain(b[i + 5 : i + 5 + size].decode("ascii"))
        i += n
    return ""


def http(b):
    head = b.split(b"\r\n\r\n", 1)[0]
    line = head.split(b"\r\n", 1)[0]
    match = re.fullmatch(
        rb"(GET|HEAD|POST|PUT|OPTIONS|DELETE|CONNECT|PATCH|TRACE) ([!-~]+) HTTP/1\.[01]",
        line,
    )
    if not match:
        resp = re.match(rb"HTTP/1\.[01] ([1-5]\d\d)\b", line)
        return dict(app="HTTP", info="响应 " + resp[1].decode()) if resp else None
    method = match[1].decode()
    url = match[2].decode()
    path = urlsplit("//" + url if method == "CONNECT" else url)
    header = re.search(rb"(?im)^host:[ \t]*([a-z0-9_.-]+)(?::[0-9]+)?[ \t]*\r?$", head)
    host = domain(path.hostname or (header[1].decode() if header else ""))
    # Only retain short, plain path segments. Drop query, fragment and userinfo.
    pieces = []
    sensitive = False
    for part in path.path.split("/")[:8]:
        if (
            sensitive
            or not re.fullmatch(r"[a-zA-Z0-9_~.-]{0,32}", part)
            or re.search(r"\d{7,}|[A-Fa-f0-9]{12,}|^[A-Za-z0-9_-]{20,}$", part)
        ):
            pieces.append("…")
        else:
            pieces.append(part)
        sensitive = bool(
            re.search(
                "token|secret|password|auth|key|session|invite|reset|signature",
                part,
                re.I,
            )
        )
    safe = "/".join(pieces)
    return dict(
        app="HTTP",
        domain=host,
        info=(method + " " + (safe if safe.startswith("/") else "")).strip(),
    )


def protocol_summary(proto, sp, dp, b):
    if not b:
        return {}
    try:
        if sp in (53, 5353) or dp in (53, 5353):
            return dns(b[2:] if proto == "TCP" else b) or {}
        if proto == "TCP":
            if b[:2] == b"\x16\x03":
                name = sni(b)
                return dict(
                    app="TLS", domain=name, info="ClientHello · SNI" if name else "握手"
                )
            if b[:2] == b"\x17\x03":
                return dict(app="TLS", info="加密数据")
            if b[0] in b"GHPOCDT":
                return http(b) or {}
    except (IndexError, StructError, UnicodeError, ValueError):
        pass
    return {}


def decode(b, dlt, stamp, length):
    """Read one Ethernet, raw IP or Npcap loopback frame. Skip non-initial fragments."""
    try:
        if dlt == 1:
            eth = word(b, 12)
            i = 14
            while eth in (0x8100, 0x88A8) and i <= 18:
                eth = word(b, i + 2)
                i += 4
            if eth not in (0x0800, 0x86DD):
                return None
        elif dlt in (0, 108):
            i = 4
        elif dlt in (12, 101, 228, 229):
            i = 0
        else:
            return None
        version = b[i] >> 4
        if version == 4:
            hlen = (b[i] & 15) * 4
            if hlen < 20 or word(b, i + 6) & 0x1FFF:
                return None
            src = inet_ntop(AF_INET, b[i + 12 : i + 16])
            dst = inet_ntop(AF_INET, b[i + 16 : i + 20])
            next_header = b[i + 9]
            end = i + word(b, i + 2)
            i += hlen
        elif version == 6:
            src = inet_ntop(AF_INET6, b[i + 8 : i + 24])
            dst = inet_ntop(AF_INET6, b[i + 24 : i + 40])
            next_header = b[i + 6]
            end = i + 40 + word(b, i + 4)
            i += 40
            for _ in range(8):
                if next_header == 44:
                    if word(b, i + 2) & 0xFFF8:
                        return None
                    step = 8
                elif next_header in (0, 43, 60):
                    step = (b[i + 1] + 1) * 8
                else:
                    break
                next_header = b[i]
                i += step
        else:
            return None
        sp, dp = unpack_from("!HH", b, i)
        flags = ""
        if next_header == 6:
            proto = "TCP"
            offset = (b[i + 12] >> 4) * 4
            if offset < 20:
                return None
            flags = " ".join(
                f
                for bit, f in enumerate(
                    ("FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR")
                )
                if b[i + 13] & (1 << bit)
            )
        elif next_header == 17:
            proto = "UDP"
            offset = 8
            end = min(end, i + word(b, i + 4))
        else:
            return None
        if i + offset > min(len(b), end):
            return None
        return dict(
            time=stamp,
            size=length,
            protocol=proto,
            src=src,
            sp=sp,
            dst=dst,
            dp=dp,
            flags=flags,
            **protocol_summary(proto, sp, dp, b[i + offset : end]),
        )
    except (IndexError, ValueError, OSError, StructError):
        return None


class Header(ct.Structure):
    _fields_ = [
        ("sec", ct.c_int32),
        ("usec", ct.c_int32),
        ("caplen", ct.c_uint32),
        ("length", ct.c_uint32),
    ]


def read_frames(adapter, stop, emit, ready):
    """Open Npcap in non-promiscuous, nonblocking mode, never write a pcap file."""
    lib = ct.CDLL(str(Path(os.environ["SystemRoot"]) / "System32/Npcap/wpcap.dll"))
    ptr = ct.c_void_p
    buf = ct.create_string_buffer(256)

    def bind(name, result, *args):
        fn = getattr(lib, name)
        fn.restype = result
        fn.argtypes = args
        return fn

    open_live = bind(
        "pcap_open_live", ptr, ct.c_char_p, ct.c_int, ct.c_int, ct.c_int, ct.c_char_p
    )
    close = bind("pcap_close", None, ptr)
    next_frame = bind(
        "pcap_next_ex", ct.c_int, ptr, ct.POINTER(ct.POINTER(Header)), ct.POINTER(ptr)
    )
    h = open_live(adapter.encode("ascii"), 8192, 0, 50, buf)
    if not h:
        raise OSError("Npcap 无法打开网卡")
    try:
        if bind("pcap_setnonblock", ct.c_int, ptr, ct.c_int, ct.c_char_p)(h, 1, buf):
            raise OSError("Npcap 无法进入非阻塞模式")
        dlt = bind("pcap_datalink", ct.c_int, ptr)(h)
        if dlt not in (0, 1, 12, 101, 108, 228, 229):
            raise OSError("暂不支持此链路类型")
        hdr = ct.POINTER(Header)()
        data = ptr()
        ready()
        while not stop.is_set():
            rc = next_frame(h, ct.byref(hdr), ct.byref(data))
            if rc < 0:
                raise OSError("Npcap 读取中断")
            if rc == 0:
                stop.wait(0.02)
                continue
            meta = hdr.contents
            row = decode(
                ct.string_at(data, min(meta.caplen, 8192)),
                dlt,
                meta.sec * 1000 + meta.usec // 1000,
                meta.length,
            )
            if row:
                emit(row)
    finally:
        close(h)
