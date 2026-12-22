#!/bin/bash
set -eu
read -r http tls < rerun/ports.txt
for view in http tls; do
    if [[ "$view" == http ]]; then
        filter='http.request'
    else
        filter='tls'
    fi
    xvfb-run -a -s "-screen 0 1440x900x24" bash -eu -c '
        wireshark -n -r rerun/traffic.pcapng -d "tcp.port==$1,http" -d "tcp.port==$2,tls" -Y "$3" &
        pid=$!
        trap "kill $pid 2>/dev/null || true" EXIT
        window=$(timeout 25 xdotool search --sync --onlyvisible --name "traffic.pcapng" | head -1)
        test -n "$window"
        xdotool windowmove "$window" 0 0 windowsize "$window" 1440 900
        sleep 2
        import -window "$window" "rerun/$4.png"
    ' bash "$http" "$tls" "$filter" "$view"
done
if ! grep -q 'http.png' rerun/README.md; then
    printf '\n## Wireshark views\n\n![HTTP request](http.png)\n\n![TLS records](tls.png)\n' >> rerun/README.md
fi
