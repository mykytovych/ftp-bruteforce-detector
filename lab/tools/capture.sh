#!/bin/bash
# Packet capture of the FTP control channel; runs in the vsftpd network namespace.
exec tcpdump -i any -U -n -w "/out/${CAPTURE_NAME:-capture}.pcap" tcp port 21
