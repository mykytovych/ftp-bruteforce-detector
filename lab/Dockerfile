# One small image for every lab role: FTP server, attacker, legitimate clients, packet capture.
FROM debian:bookworm-slim

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        vsftpd hydra medusa lftp tcpdump procps ca-certificates \
 && apt-get clean

WORKDIR /lab
