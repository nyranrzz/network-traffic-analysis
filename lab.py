"""Record a controlled HTTP exchange before and after enabling TLS."""
from pathlib import Path
import ssl
import subprocess
import tempfile

BODY = b"user=student&password=demo-only-42"
REQUEST = (
    b"POST /login HTTP/1.1\r\nHost: portal.test\r\n"
    b"Content-Type: application/x-www-form-urlencoded\r\n"
    b"Content-Length: %d\r\n\r\n" % len(BODY) + BODY
)
RESPONSE = b"HTTP/1.1 204 No Content\r\n\r\n"


def tls_contexts(folder):
    cert, key = folder / "cert.pem", folder / "key.pem"
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
        "ec_paramgen_curve:P-256", "-nodes", "-days", "1",
        "-subj", "/CN=portal.test", "-addext", "subjectAltName=DNS:portal.test",
        "-keyout", key, "-out", cert
    ], check=True)
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(cert, key)
    server.num_tickets = 0
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.load_verify_locations(cafile=cert)
    for context in (client, server):
        context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3

    return server, client


def encrypted_exchange(folder):
    server, client = tls_contexts(folder)
    ci, co, si, so = (ssl.MemoryBIO() for _ in range(4))
    browser = client.wrap_bio(ci, co, server_hostname="portal.test")
    portal = server.wrap_bio(si, so, server_side=True)
    records = []

    def transfer(direction, source, target):
        data = source.read()
        if data:
            records.append((direction, data))
            target.write(data)

    for _ in range(8):
        for peer, direction, source, target in (
            (browser, "I", co, si), (portal, "O", so, ci)
        ):
            try:
                peer.do_handshake()
            except ssl.SSLWantReadError:
                pass
            transfer(direction, source, target)
        if browser.version() and portal.version():
            break
    else:
        raise RuntimeError("TLS handshake incomplete")

    browser.write(REQUEST)
    transfer("I", co, si)
    if portal.read() != REQUEST:
        raise ValueError("Request mismatch")
    portal.write(RESPONSE)
    transfer("O", so, ci)
    if browser.read() != RESPONSE:
        raise ValueError("Response mismatch")
    return records


def capture(path, port, records):
    # text2pcap adds the network headers and tracks TCP sequence numbers.
    dump = "".join(f"{side} 0000 {data.hex(' ')}\n" for side, data in records)
    subprocess.run(["text2pcap", "-q", "-F", "pcap", "-D", "-T",
                    f"50000,{port}", "-", path], input=dump, text=True, check=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        plain, secure = folder / "plain.pcap", folder / "secure.pcap"
        capture(plain, 80, [("I", REQUEST), ("O", RESPONSE)])
        capture(secure, 443, encrypted_exchange(folder))
        subprocess.run(["mergecap", "-a", "-F", "pcap", "-w", "lab.pcap",
                        plain, secure], check=True)
