"""Check the saved trace independently of the lab endpoints."""
import subprocess


def field(expression, name):
    result = subprocess.run([
        "tshark", "-n", "-r", "lab.pcap", "-Y", expression,
        "-T", "fields", "-e", name
    ], check=True, text=True, capture_output=True)
    return result.stdout.splitlines()


def check(label, condition):
    if not condition:
        raise SystemExit(f"FAIL: {label}")
    print(f"PASS: {label}")


check("HTTP POST target", field('http.request.method == "POST" && tcp.port == 80',
                                "http.request.uri") == ["/login"])
check("HTTP response", field("http.response", "http.response.code") == ["204"])
check("Visible hostname", field("tls.handshake.type == 1",
                                "tls.handshake.extensions_server_name") == ["portal.test"])
check("TLS 1.3 selected", bool(field(
    "tls.handshake.type == 2 && tls.handshake.extensions.supported_version == 0x0304",
    "frame.number")))
check("Encrypted records in both directions", all(
    field(f"tcp.{side}port == 443 && tls.record.opaque_type == 23", "frame.number")
    for side in ("src", "dst")
))
for port in (80, 443):
    payloads = field(f"tcp.dstport == {port} && tcp.len > 0", "tcp.payload")
    stream = b"".join(bytes.fromhex(row.replace(":", "")) for row in payloads)
    check(f"Password visibility on port {port}", bool(stream) and
          (b"demo-only-42" in stream) == (port == 80))
