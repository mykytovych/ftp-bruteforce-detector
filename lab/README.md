# Lab: real attack tools against a real FTP server

An isolated Docker lab that produces **real captures with known ground truth**: Debian's `vsftpd`
(stock behaviour: three failed `PASS` per connection, one second delay after a failure), attacks
by `hydra` and `medusa`, and ordinary users working through `lftp`. It replaces the Scapy
traffic as a test of the detector with real client and server implementations. It is still a
small lab: a clean network, throwaway accounts and a few dozen legitimate sessions, not
production traffic.

**Safety.** The lab network is `internal`: the containers can reach neither the Internet nor
your computer, and the attack tools only ever target the `vsftpd` container. The accounts
in `tools/accounts.txt` exist only inside that container.

## Requirements
Docker Desktop (or any Docker with Compose v2), Python for the label script, tshark for the
analysis. The first build downloads the `debian:bookworm-slim` base image and installs
`vsftpd hydra medusa lftp tcpdump` inside it (a few hundred MB in total).

## Run
```powershell
.\lab\run-lab.ps1                                   # build, capture every scenario, write labels
.\lab\run-lab.ps1 -Scenario hydra_hit -KeepRunning  # only one scenario, leave the lab running
.\lab\run-lab.ps1 -IncludeSlow                      # add the 10-minute low-and-slow run
.\lab\run-lab.ps1 -Evaluate -Tshark "C:\Program Files\Wireshark\tshark.exe"
```
Results are written to `lab\captures\` (`<run>.pcap`, `<run>.labels.json`, tool logs;
git-ignored). Score a single capture by hand:
```powershell
python evaluation/real.py -f lab/captures/hydra_hit.pcap --labels lab/captures/hydra_hit.labels.json
```

## Scenarios
| Run | What happens | Ground truth |
|---|---|---|
| `hydra_miss` | Hydra, 16 tasks, 16 users x 64 passwords, the password is not in the list | brute_force, no compromise |
| `hydra_hit` | same, but the list contains `admin`'s password; Hydra stops at the hit (`-f`), the attacker logs in and runs `LIST/RETR/STOR/DELE` | brute_force, compromise |
| `medusa_miss` | Medusa, 4 threads, same wordlist | brute_force, no compromise |
| `spray` | Hydra, one password against 40 usernames | password_spraying |
| `slow` | Hydra, one attempt per ~40 s (about 10 minutes), optional | low_and_slow |
| `legit_office` | three clients (different addresses), ~60 sessions, about one in five mistypes | no attack |
| `noisy_cron` | a broken job retries one stale password every 2 s, then succeeds | no attack |
| `mixed` | `hydra_miss` while the three clients work normally | brute_force, no compromise |

The attacker is always `172.28.0.20`; the attack window is recorded inside the lab with the same
clock that stamps the capture (`scenario.sh` writes `<run>.window`, `make_labels.py` turns it
into `<run>.labels.json`). Everything not listed as an attack counts as legitimate, so any
detection in `legit_office` or `noisy_cron` is a false alarm.

## Notes
- Real clients show behaviour the synthetic generator does not: `lftp` tries `AUTH TLS` first and
  vsftpd answers `530` before any login, Hydra reconnects after every third failure, and
  `vsftpd` slows each failed login by a second.
- `tcpdump` writes to the container's own disk and the file is copied to `captures\` when the
  capture stops. Writing straight to the Windows bind mount dropped packets (the end of the
  attack, even the successful login). `<run>.tcpdump.log` holds tcpdump's statistics: check
  that it says `0 packets dropped by kernel` before trusting a capture.
- Medusa does not work through the whole wordlist (about 190 of 1024 attempts in the
  reference run); the labels cover the attack window, not a number of attempts.
- Thresholds are never tuned on these captures.
