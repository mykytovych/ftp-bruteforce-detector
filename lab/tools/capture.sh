#!/bin/bash
# Packet capture of the FTP control channel; runs in the vsftpd network namespace.
# --immediate-mode hands every packet to tcpdump at once: without it the kernel buffer holds the
# last ~second of traffic and tcpdump drops it when it is stopped (the end of the attack is lost).
exec tcpdump -i any -U --immediate-mode -n -w "/out/${CAPTURE_NAME:-capture}.pcap" tcp port 21
