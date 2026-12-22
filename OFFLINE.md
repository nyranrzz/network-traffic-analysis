# Offline reference

The same 34-byte form body went through two exchanges. In [lab.pcap](lab.pcap), Wireshark displays both form fields in frame 1. In frame 6, the client sends the same request over TLS 1.3. An observer can still see the server name in frame 3.

## Inspect the evidence

Download the PCAP and open it in Wireshark. The frame numbers below refer to the committed file.

| Frames | Display filter | Observation |
| --- | --- | --- |
| 1 | `http.request.method == "POST"` | Expand **HTML Form URL Encoded** to read the two fields sent to `/login`. |
| 2 | `http.response.code == 204` | The lab returns an empty response. It does not authenticate a user. |
| 3 | `tls.handshake.type == 1` | Client Hello exposes `portal.test` in the server name extension. |
| 4 | `tls.handshake.type == 2` | Frame 4 selects TLS 1.3 under Supported Versions. Encrypted handshake records follow. |
| 6–7 | `frame.number >= 6` | Wireshark shows Application Data in both directions. The request path, fields and response status are hidden. |

Select frame 1 and choose **Follow → TCP Stream**. The request ends with this fictional login data.

```text
user=student&password=demo-only-42
```

Repeat with frame 6. The TLS stream carries binary records. To check the difference directly, apply `tcp contains "demo-only-42"`. Only frame 1 matches. The verification script also joins consecutive client payloads to check across frame boundaries.

## Interpretation

IPv4 identifies the two endpoints, 10.1.1.1 and 10.2.2.2. TCP carries HTTP on port 80 and TLS on port 443. The HTTP method and TLS handshake establish which protocols are present. Port numbers alone would be weak evidence.

Moving a password into a POST body keeps it out of the URL but leaves it readable over plain HTTP. A login page and its form submission should both use HTTPS. With certificate verification, TLS authenticates the server and protects the confidentiality and integrity of the exchange. IP addresses, record sizes and the hostname in this Client Hello remain observable. See [RFC 8446, section 1](https://www.rfc-editor.org/rfc/rfc8446#section-1).

## Method and limits

[lab.py](lab.py) records bytes exchanged by two in-memory Python TLS endpoints. The client trusts a temporary lab certificate and checks the hostname. The script compares the decrypted request and response with the original HTTP bytes. The private key stays in a temporary directory.

Wireshark's text2pcap adds synthetic Ethernet, IPv4 and TCP headers to the recorded bytes. This is an offline sample, not a live interface capture. TCP setup and teardown are omitted. Timestamps and frame sizes should not be used to estimate network performance. The order of writes in the lab identifies the application records. Without that context, an encrypted record alone cannot establish that someone attempted a login.

## Reproduce

On Kali or Debian with Python 3, OpenSSL and the Wireshark command-line tools installed, run from the repository root.

```sh
python3 verify.py
```

To replace the sample with a fresh exchange and verify it again, run

```sh
python3 lab.py
python3 verify.py
```

No network access or elevated privileges are needed. Each run creates fresh keys, so ciphertext and the file hash change. The checks cover the HTTP target and response, visible hostname, negotiated TLS version, encrypted records in both directions and password visibility on each port.
