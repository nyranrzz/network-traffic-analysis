# Live loopback capture

Open [traffic.pcapng](traffic.pcapng) in Wireshark. Under Analyze → Decode As,
assign TCP port 35533 to HTTP and 51875 to TLS. Both peers use 127.0.0.1.

| Observation | Frame numbers |
| --- | --- |
| SYN on 35533 | 1 |
| SYN-ACK on 35533 | 2 |
| SYN on 51875 | 11 |
| SYN-ACK on 51875 | 12 |
| HTTP POST | 4 |
| HTTP response | 6 |
| Client Hello | 14 |
| TLS 1.3 selected | 16 |
| Protected client records | 18, 20 |
| Protected server records | 16, 22 |

## Follow TCP Stream · HTTP

```text
===================================================================
Follow: tcp,ascii
Filter: tcp.stream eq 0
Node 0: 127.0.0.1:38149
Node 1: 127.0.0.1:35533
146
POST /login HTTP/1.1
Host: portal.test
Content-Type: application/x-www-form-urlencoded
Content-Length: 34

user=student&password=demo-only-42
	27
HTTP/1.1 204 No Content


===================================================================
```

The form password appears in the HTTP stream. The same marker is absent from
the client TCP payload on port 51875. Both servers checked the complete request
before returning 204. The TLS Client Hello still identifies portal.test.
Protected records can carry handshake messages as well as HTTP data.
Use HTTPS for the login page and submission to protect credentials in transit.

## Wireshark views

![HTTP request](http.png)

![TLS records](tls.png)
