"""Capture only the two local TCP connections reserved for this experiment."""
import os
import socket
import ssl
import subprocess as sp
import tempfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path

from lab import REQUEST, RESPONSE, tls_contexts

HOST = "127.0.0.1"


def reserve(stack):
    sock = stack.enter_context(socket.socket())
    sock.bind((HOST, 0))
    sock.settimeout(8)
    return sock


def receive(sock, expected):
    data = b""
    while len(data) < len(expected):
        chunk = sock.recv(len(expected) - len(data))
        if not chunk:
            break
        data += chunk
    if data != expected:
        raise ValueError("Unexpected HTTP message")


def exchange(listener, client, contexts=None):
    def serve():
        with ExitStack() as stack:
            peer = stack.enter_context(listener.accept()[0])
            peer.settimeout(8)
            if contexts:
                peer = stack.enter_context(contexts[0].wrap_socket(peer, server_side=True))
            receive(peer, REQUEST)
            peer.sendall(RESPONSE)

    with ThreadPoolExecutor(1) as pool, ExitStack() as stack:
        task = pool.submit(serve)
        client.connect(listener.getsockname())
        if contexts:
            client = stack.enter_context(contexts[1].wrap_socket(
                client, server_hostname="portal.test"))
        client.sendall(REQUEST)
        receive(client, RESPONSE)
        task.result()
        client.close()


def record(folder):
    contexts = tls_contexts(folder)
    with ExitStack() as stack:
        pairs = [(reserve(stack), reserve(stack)) for _ in range(2)]
        for listener, _ in pairs:
            listener.listen(1)
        ports = [s.getsockname()[1] for s, _ in pairs]
        filters = [f"(port {s.getsockname()[1]} and port {c.getsockname()[1]})"
                   for s, c in pairs]
        bpf = "tcp and src host 127.0.0.1 and dst host 127.0.0.1 and (" + " or ".join(filters) + ")"
        path = folder / "traffic.pcapng"
        # The unprivileged parent owns the file. Only dumpcap needs capture rights.
        command = ["dumpcap", "-i", "lo", "-f", bpf, "-a", "duration:5", "-w", "-"]
        if not os.access("/usr/bin/dumpcap", os.X_OK) or sp.run(
                ["dumpcap", "-i", "lo", "-L"], capture_output=True).returncode:
            sp.run(["sudo", "-v"], check=True)
            command = ["sudo", "-n"] + command
        with path.open("wb") as output, sp.Popen(command, stdout=output,
                stderr=sp.PIPE, text=True, env=dict(os.environ, LC_ALL="C")) as proc:
            for line in proc.stderr:
                print(line.strip())
                if "File:" in line:
                    break
            else:
                raise RuntimeError("Capture did not start")
            exchange(*pairs[0])
            exchange(*pairs[1], contexts)
            if proc.wait(timeout=12):
                raise RuntimeError(proc.stderr.read())
        return ports


def report(folder, http, tls):
    args = ["tshark", "-n", "-r", folder / "traffic.pcapng",
            "-d", f"tcp.port=={http},http", "-d", f"tcp.port=={tls},tls"]

    def read(*options):
        return sp.check_output(args + list(options), text=True).strip()

    def frames(query):
        matches = read("-Y", query, "-T", "fields", "-e", "frame.number")
        if not matches:
            raise ValueError(f"No frames for {query}")
        return ", ".join(matches.splitlines())

    rows = []
    for port in (http, tls):
        for flag, name in [("tcp.flags.ack == 0", "SYN"), ("tcp.flags.ack == 1", "SYN-ACK")]:
            rows.append((f"{name} on {port}", frames(
                f"tcp.port == {port} && tcp.flags.syn == 1 && {flag}")))
        payload = read("-Y", f"tcp.dstport == {port} && tcp.len > 0",
                       "-T", "fields", "-e", "tcp.payload")
        raw = bytes.fromhex(payload.replace(":", ""))
        if not raw or (b"demo-only-42" in raw) != (port == http):
            raise ValueError("Unexpected password visibility")
    for name, query in [
        ("HTTP POST", f'tcp.dstport == {http} && http.request.method == "POST" && http.request.uri == "/login"'),
        ("HTTP response", f"tcp.srcport == {http} && http.response.code == 204"),
        ("Client Hello", f'tcp.dstport == {tls} && tls.handshake.extensions_server_name == "portal.test"'),
        ("TLS 1.3 selected", f"tcp.srcport == {tls} && tls.handshake.extensions.supported_version == 0x0304"),
        ("Protected client records", f"tcp.dstport == {tls} && tls.record.opaque_type == 23"),
        ("Protected server records", f"tcp.srcport == {tls} && tls.record.opaque_type == 23"),
    ]:
        rows.append((name, frames(query)))
    stream = read("-Y", "http.request", "-T", "fields", "-e", "tcp.stream")
    follow = read("-q", "-z", f"follow,tcp,ascii,{int(stream)}")
    if "demo-only-42" not in follow:
        raise ValueError("Incomplete HTTP stream")
    table = "\n".join(f"| {name} | {numbers} |" for name, numbers in rows)
    (folder / "README.md").write_text(f"""# Live loopback capture

Open [traffic.pcapng](traffic.pcapng) in Wireshark. Under Analyze → Decode As,
assign TCP port {http} to HTTP and {tls} to TLS. Both peers use 127.0.0.1.

| Observation | Frame numbers |
| --- | --- |
{table}

## Follow TCP Stream · HTTP

```text
{follow}
```

The form password appears in the HTTP stream. The same marker is absent from
the client TCP payload on port {tls}. Both servers checked the complete request
before returning 204. The TLS Client Hello still identifies portal.test.
Protected records can carry handshake messages as well as HTTP data.
Use HTTPS for the login page and submission to protect credentials in transit.
""")
    (folder / "ports.txt").write_text(f"{http} {tls}\n")


if __name__ == "__main__":
    if os.geteuid() == 0:
        raise SystemExit("Run as a regular user. Only dumpcap may need sudo.")
    with tempfile.TemporaryDirectory(dir=".") as tmp:
        folder = Path(tmp)
        ports = record(folder)
        report(folder, *ports)
        dest = Path("rerun")
        dest.mkdir(exist_ok=True)
        for image in ("http.png", "tls.png"):
            (dest / image).unlink(missing_ok=True)
        for name in ("traffic.pcapng", "README.md", "ports.txt"):
            (folder / name).replace(dest / name)
        print("Validated capture and report saved in rerun/")
