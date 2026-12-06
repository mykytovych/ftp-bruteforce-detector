#!/bin/bash
# Creates the lab accounts from accounts.txt (user:password) and runs vsftpd in the foreground.
set -e
mkdir -p /var/run/vsftpd/empty
while IFS=: read -r user pass; do
    [ -z "$user" ] && continue
    id "$user" >/dev/null 2>&1 || useradd -m -s /bin/bash "$user"
    echo "$user:$pass" | chpasswd
    echo "confidential data of $user" > "/home/$user/secret.txt"
done < /lab/tools/accounts.txt
exec vsftpd /lab/tools/vsftpd.conf
