# HTTP and HTTPS under the microscope

NV ProjectLab · Cybersecurity · Network Traffic Analysis (Task 02)

**A single HTTP packet revealed the entire login form.** In a second connection,
the same request went through TLS 1.3. The hostname remained visible, but the
form fields could no longer be read from the captured bytes.

[Analysis and Wireshark screenshots](live/README.md) · [Download capture](live/traffic.pcapng)

## Experiment

The client sent the same 34-byte form body twice to local Python servers on
Kali Linux. Both servers checked the exact request bytes and returned HTTP 204.
The credentials are fictional. No accounts or external services were involved.
Dumpcap captured 25 packets on the loopback interface across two TCP connections.

| Evidence in the submitted trace | What it shows |
| --- | --- |
| Frames 1–3 and 11–13 | Each connection starts with a TCP handshake. |
| Frame 4 | The HTTP POST exposes the path, username and password. |
| Frame 14 | The TLS Client Hello exposes the server name `portal.test`. |
| Frame 16 | The server selects TLS 1.3. |
| Frames 20 and 22 | The application exchange appears as encrypted records. |

The last two frames were identified from the order of the lab's writes.
A passive observer could infer timing and sizes, but could not establish the
login path or response status from those encrypted records alone.

## Reading the two streams

Both IPv4 endpoints are `127.0.0.1`. TCP ports distinguish the connections.
The servers used dynamically assigned ports, so Wireshark may need **Analyze →
Decode As**. The protocol evidence comes from the messages themselves.

| Wireshark filter | What to look for |
| --- | --- |
| `tcp.stream eq 0` | Client port 38149 to HTTP port 35533. Frame 6 returns 204 No Content. |
| `tcp.stream eq 1` | Client port 49753 to TLS port 51875. Expand Supported Versions in frame 16. |
| `tcp.flags.fin == 1` | Both peers close each TCP connection. |

In frame 4, expand **HTML Form URL Encoded**. The 146-byte HTTP request
includes the following 34-byte body.

```text
user=student&password=demo-only-42
```

![Frame 4 showing the HTTP request and form bytes](live/http.png)

Frame 20 carries 168 bytes of TCP payload. The matching plaintext is known
from the client code and the server's byte comparison. The trace alone cannot
prove what those encrypted bytes contain. The 204 response confirms receipt
in this lab. No identity or password was authenticated.

![TLS handshake and application records](live/tls.png)

## Why HTTPS matters

A POST body is readable to anyone who can observe plain HTTP traffic. HTTPS
protects the request and response against disclosure and modification in
transit. Certificate verification also lets the client authenticate the server.
The lab client trusts a temporary certificate for `portal.test` and checks
that name. In deployment, serve both the form and its destination over HTTPS.

## Check the evidence

Run `python3 check_live.py` with TShark installed. No capture privileges are
needed. For manual inspection, follow the [Decode As steps](live/README.md)
and apply `tcp contains "demo-only-42"`. Only frame 4 matches. Select it and
choose **Follow → TCP Stream** to read the full exchange.

The verifier checks the capture digest, both TCP handshakes, the POST and
response, TLS negotiation, password visibility and agreement with the report.
The digest detects accidental changes to the submitted file.

## Project files

| Path | Purpose |
| --- | --- |
| [live/](live/) | Submitted capture, server ports, report and screenshots |
| [check_live.py](check_live.py) | Recheck the submitted evidence without opening network sockets |
| [live.py](live.py) | Run local servers, capture the two connections and generate a report |
| [run.sh](run.sh) and [screenshots.sh](screenshots.sh) | Run the experiment and capture Wireshark windows on a virtual display |
| [lab.py](lab.py) | Shared HTTP messages, temporary TLS certificate and offline example |
| [verify.py](verify.py) and [lab.pcap](lab.pcap) | Separate offline checks and sample |

## Capture on Kali Linux

Install any missing tools on Kali. The Python scripts use the standard library.

```sh
sudo apt install python3 openssl tshark wireshark xvfb xauth xdotool imagemagick
```


Run `bash run.sh` as a regular user from this directory. This requires Python 3,
OpenSSL, dumpcap, TShark, Wireshark, xvfb-run, xauth, xdotool and ImageMagick.
If capture permissions are missing, the script uses sudo for dumpcap only.

The client reserves two local source ports before capture. The filter restricts
the five-second capture to the two loopback port pairs. Both servers compare
the full HTTP request with the expected bytes. Temporary certificates and keys
are discarded. New runs write to `rerun/` and leave the submitted files in `live/` intact. Review the screenshots before publishing. If the display tools fail,
retry just that step with `bash screenshots.sh`.

A new run uses fresh ports and may change frame numbers. The generated
`rerun/README.md` records the values for that run.

An earlier [offline demonstration](OFFLINE.md) is included separately for
environments without capture permissions. Its synthetic headers and frame
numbers do not form part of the live analysis.
