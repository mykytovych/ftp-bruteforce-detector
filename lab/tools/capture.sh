#!/bin/bash
# Packet capture of the FTP control channel; runs in the vsftpd network namespace.
#
# tcpdump writes to the container's own disk, not straight to the Windows bind mount: flushing every
# packet to the mount is slower than the traffic and the kernel drops packets (holes in the middle
# of TCP streams, lost end of the attack). The finished file is copied to /out when the capture is
# stopped, together with tcpdump's own statistics (<run>.tcpdump.log: "packets dropped by kernel").
name=${CAPTURE_NAME:-capture}
local_pcap=/tmp/capture.pcap

tcpdump -i any -n -B 32768 --immediate-mode -w "$local_pcap" tcp port 21 2> "/out/$name.tcpdump.log" &
pid=$!

finish() {
    kill -TERM "$pid" 2>/dev/null
    wait "$pid"
    cp "$local_pcap" "/out/$name.pcap"
    exit 0
}
trap finish TERM INT
wait "$pid"
