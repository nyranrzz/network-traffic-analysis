# Network Traffic Analysis · HTTP vs. HTTPS in Wireshark

**NV ProjectLab** · Cybersecurity · Task 02

What can someone reading a packet capture learn about a login? I sent the same test form twice on Kali Linux, first over HTTP and then over HTTPS using TLS 1.3. Dumpcap captured **25 packets across two TCP connections**.

In frame 4, I could read the entire username and password. In the HTTPS connection, I could still see the hostname `portal.test` and measure the request size on the wire, but I could no longer read the form.

[Open the capture](live/traffic.pcapng) · [Read the packet report](live/README.md) · [Reproduce the lab](#reproduce-the-lab)

## What the capture reveals

| Observation | HTTP · stream 0 | HTTPS · stream 1 |
| --- | --- | --- |
| Client → server ports | 38149 → 35533 | 49753 → 51875 |
| Hostname | `Host` header in frame 4 | Server Name Indication in frame 14 |
| Request | `POST /login` in frame 4 | Encrypted application data in frame 20 |
| Form fields | Both values readable | Neither value readable |
| Response | `204 No Content` in frame 6 | Encrypted application data in frame 22 |

Both endpoints used the IPv4 loopback address `127.0.0.1`. The client and servers ran on the same machine, and the capture filter selected only their two port pairs. All credentials were fictional.

## Inspect the packets in Wireshark

Download [traffic.pcapng](live/traffic.pcapng) and open it in Wireshark. The operating system assigned temporary ports. Under **Analyze → Decode As**, map TCP port `35533` to HTTP and `51875` to TLS if Wireshark shows only TCP.

### 1. Recover the HTTP form

Apply the display filter `tcp contains "demo-only-42"`. Only **frame 4** matches. Right-click the packet and choose **Follow → TCP Stream**. The request contains the following lines.

```http
POST /login HTTP/1.1
Host: portal.test
Content-Type: application/x-www-form-urlencoded
Content-Length: 34

user=student&password=demo-only-42
```

The password never appeared in the URL. It was still readable in the 34-byte request body. Anyone able to observe this HTTP connection could recover it without access to either endpoint.

![Wireshark showing the HTTP POST in frame 4 and the readable form in the packet bytes](live/http.png)

### 2. Inspect the TLS handshake

Clear the previous filter and apply `tcp.stream eq 1 && tls`.

- **Frame 14 · Client Hello** — Expand the server name extension to find `portal.test`. This handshake exposes the destination hostname.
- **Frame 16 · Server Hello** — Expand **Supported Versions** to see the server select TLS 1.3.
- **Frames 20 and 22 · Application Data** — The client sends 168 bytes of TCP payload and the server returns 49. Without session keys, Wireshark cannot display the HTTP path, form fields or response status.

![Wireshark showing the TLS Client Hello, Server Hello and encrypted records](live/tls.png)

### 3. Interpret the results

How do we know the encrypted request carried the same form? The [client](live.py) sends the same [request bytes](lab.py) in both connections. Each server compares the received bytes with the expected request before replying. The client checks the response too. The lab confirms the contents of the exchange, while the capture shows what a passive observer can see.

The servers return 204 after a successful byte comparison. They never authenticate a user. The timing and direction of the application writes identify frames 20 and 22, since TLS 1.3 also uses encrypted records during the handshake.

Serve both the login page and the submission endpoint over HTTPS. TLS protects data in transit from disclosure and modification. The client also verifies the server certificate and hostname. Packet sizes, timing and some handshake information remain visible.

## Verify the submitted capture

With Git, Python 3 and TShark installed, run the following commands. Verification requires no capture privileges.

```sh
git clone https://github.com/nyranrzz/network-traffic-analysis.git
cd network-traffic-analysis
python3 check_live.py
```

[check_live.py](check_live.py) checks the capture's SHA-256 digest and the PNG file signatures, then uses TShark to reconstruct the report. It checks both TCP handshakes, the HTTP transaction, TLS negotiation and password visibility across the client payloads.

Expected output

```text
PASS: TCP handshakes, HTTP form, TLS negotiation and report match the capture.
```

## Reproduce the lab

From the repository root on Kali Linux, install any missing dependencies and run the experiment as a regular user.

```sh
sudo apt install python3 openssl tshark wireshark xvfb xauth xdotool imagemagick
bash run.sh
```

[run.sh](run.sh) starts [live.py](live.py), which creates a temporary certificate for `portal.test` and records five seconds of loopback traffic with Dumpcap. Only Dumpcap may request elevated privileges. The temporary key and certificate are discarded when the lab exits.

New results go to `rerun/`. Open `rerun/README.md` for the new ports and frame numbers. If screenshot capture fails, run `bash screenshots.sh` to retry that step. The original [submission files](live/) remain unchanged.

<details>
<summary>Optional offline exercise</summary>

The [offline guide](OFFLINE.md) explains how to inspect [lab.pcap](lab.pcap) with [verify.py](verify.py). This sample uses synthetic network headers and has its own frame numbers. All findings above come from the live loopback capture.

</details>
