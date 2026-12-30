"""Opt-in real loopback capture test. Run as a regular user with capture access."""

import os
from pathlib import Path
import socket
import tempfile
import time
from unittest.mock import patch

from guard import network


def main():
    if not network.LINUX or os.getuid() == 0:
        raise SystemExit("Use an ordinary Linux account")
    with (
        tempfile.TemporaryDirectory() as tmp,
        socket.socket() as listener,
        patch.object(network, "adapters", return_value={network.LOOP: "loopback"}),
        patch.object(network, "default_ip", return_value=None),
    ):
        monitor = network.NetworkMonitor(Path(tmp))
        if not monitor.status()["packetAvailable"]:
            raise SystemExit("Capture permissions are not configured")
        listener.settimeout(3)
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = listener.getsockname()[1]
        pid = os.getpid()
        root = network.identify(pid)
        monitor.start(str(pid), str(root["created"]), packets="1")
        try:
            end = time.monotonic() + 10
            while time.monotonic() < end:
                state = monitor.status()
                if state["phase"] == "error" or state["packetError"]:
                    raise RuntimeError(state["message"] + state["packetError"])
                if state["phase"] == "running" and state["packetReady"]:
                    break
                time.sleep(0.15)
            else:
                raise RuntimeError("Timed out waiting for RustNet and dumpcap")
            with (
                socket.create_connection(listener.getsockname(), timeout=3) as client,
                listener.accept()[0] as peer,
            ):
                peer.settimeout(3)
                for _ in range(20):
                    client.sendall(
                        b"GET /probe?key=discard HTTP/1.1\r\nHost: agentguard.example.org\r\n\r\n"
                    )
                    peer.recv(1024)
                    peer.sendall(
                        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"
                    )
                    client.recv(1024)
                    time.sleep(0.4)
                    state = monitor.status()
                    flows = [
                        f
                        for f in state["recent"]
                        if f["pid"] == pid and port in (f["port"], f["remotePort"])
                    ]
                    packets = monitor.packets(state["session"])
                    probes = [
                        p
                        for p in packets
                        if p["dp"] == port
                        and p.get("domain") == "agentguard.example.org"
                    ]
                    if flows and probes and state["sent"] + state["received"] > 0:
                        assert (
                            "discard" not in str(probes) and probes[0]["app"] == "HTTP"
                        )
                        print(
                            "PASS",
                            "flows",
                            len(flows),
                            "summaries",
                            len(packets),
                            "HTTP",
                            len(probes),
                            "degraded",
                            state["degraded"],
                            "retained",
                            state["retain"],
                        )
                        return
                raise RuntimeError(
                    f"No HTTP match. flows={len(flows)}, summaries={len(packets)}, phase={state['phase']}, error={state['packetError']}"
                )
        finally:
            monitor.stop()


if __name__ == "__main__":
    main()
