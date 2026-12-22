"""Replay the live report checks without opening a socket or changing evidence."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from live import report

if __name__ == "__main__":
    live = Path("live")
    data = (live / "traffic.pcapng").read_bytes()
    digest = "1a798bce887b946b277a7a5fcba2f4ae2a900eb36e6f9399e1c078f54e55b658"
    if sha256(data).hexdigest() != digest:
        raise SystemExit("Capture differs from the submitted trace.")
    for name in ("http.png", "tls.png"):
        if not (live / name).read_bytes().startswith(b"\x89PNG\r\n\x1a\n"):
            raise SystemExit(f"Invalid screenshot: {name}")
    http, tls = map(int, (live / "ports.txt").read_text().split())
    with TemporaryDirectory() as directory:
        work = Path(directory)
        (work / "traffic.pcapng").write_bytes(data)
        report(work, http, tls)
        if not (live / "README.md").read_text().startswith((work / "README.md").read_text()):
            raise SystemExit("Report differs from the capture. Review live/README.md.")
    print("PASS: TCP handshakes, HTTP form, TLS negotiation and report match the capture.")
