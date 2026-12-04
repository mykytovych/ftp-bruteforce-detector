# FTP Brute-Force Detector

A modular command-line tool that detects brute-force attacks on FTP by analysing
network captures with **tshark** (Wireshark's CLI). It is the practical part of the
coursework *"Detecting Brute-Force Attacks Using Wireshark"*. The console report is
in Ukrainian; the JSON report uses English keys.

## Features
- **Fast extraction** – calls `tshark -T fields` through `subprocess` and streams the output
  (no per-packet Python objects as with `pyshark`). Pre-exported TSV files (`--tsv`) and
  custom FTP ports (`--port`) are supported.
- **TCP-stream state machine** – `USER`/`PASS` are correlated with `230`/`530` per `tcp.stream`.
  Commands and replies split across segments, multi-line replies, several attempts in one
  connection, pipelining and concurrent connections are handled correctly.
- **No plaintext passwords** – only a truncated, per-run salted SHA-256 digest is kept, used
  to count password uniqueness.
- **Four attack types**, detected with sliding time windows: `brute_force`, `password_spraying`,
  `low_and_slow`, `distributed`.
- **False-positive mitigation** – every detector requires credential diversity. A broken script
  retrying one wrong password is reported under "ignored", not as an attack.
- **Post-compromise analysis** – a `230` after a series of failures inside a detected attack is
  flagged (severity `critical`); file commands (`LIST`, `NLST`, `MLSD`, `RETR`, `STOR`, `STOU`,
  `APPE`, `DELE`, `RMD`, `MKD`, `RNFR`, `RNTO`) issued afterwards are counted.
- **Reports** – console and JSON: severity, attempts/s, median inter-attempt gap, TCP stream
  count, compromise status.

## Requirements
- Python 3.10+
- `tshark` (Wireshark) – only required for PCAP input; see [Installation](#installation)
- `pip install -r requirements.txt` (`scapy` for the test generator, `pytest`, `matplotlib`
  for the sensitivity plots); the detector itself uses only the standard library

## Installation
### Windows (PowerShell)
```powershell
winget install WiresharkFoundation.Wireshark      # or the installer from wireshark.org
python -m venv .venv
.venv\Scripts\Activate.ps1                         # if blocked: Set-ExecutionPolicy -Scope Process Bypass
pip install -r requirements.txt
$env:PYTHONUTF8 = 1                                # UTF-8 console output and file I/O
```
The Wireshark installer does **not** add `tshark.exe` to `PATH`. The tool looks for it, in
this order: the `--tshark` option, `PATH`, the `FTPBF_TSHARK` environment variable and
`C:\Program Files\Wireshark\tshark.exe`. So it normally works without any setup; to be
explicit:
```powershell
python main.py -f capture.pcap --tshark "C:\Program Files\Wireshark\tshark.exe"
$env:FTPBF_TSHARK = "C:\Program Files\Wireshark\tshark.exe"   # for the current session
```
The tests find tshark the same way (`FTPBF_TSHARK` works there too); without tshark the
integration tests are skipped, not failed.

### Linux / WSL
```bash
sudo apt install tshark python3-venv
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```
Under WSL the Linux `tshark` is used and Windows paths must be given as `/mnt/c/...`.
Do not mix a Linux Python with the Windows `tshark.exe` (and vice versa): pass `--tshark`
only for a binary of the same OS as Python. If the Debian/Ubuntu installer asks whether
non-root users may capture packets, answer *No* – analysing files needs no privileges.

## Usage
Examples are PowerShell; on Linux/macOS use `python3` and `\` for line continuation.
```powershell
python main.py -f capture.pcap                           # analyse a PCAP through tshark
python main.py -f capture.pcap --port 21 --port 2121 -o report.json
python main.py --export-tsv fields.tsv -f capture.pcap   # run tshark once, keep the fields
python main.py --tsv fields.tsv --json                   # analyse the TSV, print JSON
python main.py -f capture.pcap --config thresholds.json
```
`thresholds.json` may override any field of `DetectionConfig` (`ftpbf/config.py`), e.g.
`{"bf_min_failures": 20, "ls_window": 7200}`.

Equivalent manual export for Wireshark users (prefer `--export-tsv`, it writes the file itself):
```powershell
& "C:\Program Files\Wireshark\tshark.exe" -r capture.pcap -n -o tcp.desegment_tcp_streams:FALSE `
  -Y "tcp.len > 0 && tcp.port == 21" -T fields -E separator=/t -E occurrence=f `
  -e frame.time_epoch -e ip.src -e ip.dst -e ipv6.src -e ipv6.dst `
  -e tcp.srcport -e tcp.dstport -e tcp.stream -e tcp.payload |
  Out-File -Encoding utf8 fields.tsv
```
In Windows PowerShell 5.1 a plain `> fields.tsv` writes UTF-16, which cannot be read; use
`Out-File -Encoding utf8` (the BOM it adds is accepted) or `cmd /c "... > fields.tsv"`.

## Detection model (defaults)
| Type | Condition inside the sliding window |
|---|---|
| `brute_force` | ≥10 failures in 60 s from one IP **and** ≥5 unique (user, password-hash) pairs |
| `password_spraying` | ≥8 usernames in 10 min from one IP, ≤3 attempts per username on average |
| `low_and_slow` | ≥12 failures in 1 h **and** ≥8 unique credentials (anything faster is `brute_force`) |
| `distributed` | ≥5 sources (each ≥2 failures with ≥2 distinct credentials), ≥25 failures, ≥10 unique credentials in 10 min against one server |

Per source IP the precedence is spraying > brute_force > low_and_slow; overlapping episodes
of lower precedence are dropped, and members of a distributed campaign are not re-reported
as `low_and_slow`. A `230` counts as compromise only when it comes from a source of a
detected attack after ≥3 failures inside it (within the episode + grace period) – a user who
mistypes a password and then logs in is not flagged.

Severity: `critical` if compromised; otherwise `high`/`medium` by rate, volume, number of
usernames or sources (`assign_severity` in `ftpbf/detectors.py`).

## Architecture
```
main.py                  thin entry point
ftpbf/
  cli.py                 argparse front-end
  sources.py             tshark streaming (subprocess) / TSV reader / TSV export
  parser.py              tshark row -> FtpEvent
  sessions.py            per-TCP-stream state machine -> LoginAttempt / CommandEvent
  hashing.py             truncated salted SHA-256
  detectors.py           sliding-window detectors + false-positive guards + severity
  postcompromise.py      230-after-failures and file-command counting
  analyzer.py            pipeline glue
  report.py              Ukrainian console report + JSON
  config.py, models.py   thresholds and data classes
tests/
  scenarios.py           Scapy scenario builder with ground truth
  generate_pcap.py       dataset generator CLI
  test_*.py              pytest suite (unit + tshark integration)
evaluation/evaluate.py   precision/recall/F1 + timing benchmark
```

## Test datasets
```powershell
python tests/generate_pcap.py --out datasets --volume 10000 --seed 1
```
Writes one PCAP per scenario plus `labels.json`. Each is legitimate background traffic
(`--volume` packets, ~4 % of sessions with a single typo) plus one scenario:
`normal`, `noisy_legit` (30 retries of one wrong password, fixed later), `bruteforce_fail`
(4 concurrent workers), `bruteforce_success` (finds the password, then `LIST/RETR/STOR/DELE`),
`spraying`, `low_and_slow`, `distributed`. Datasets are generated on demand (`*.pcap` is
git-ignored).

## Tests
```powershell
pytest
```
Tests that need tshark are skipped when it cannot be found (see [Installation](#installation)).

## Evaluation
```powershell
python evaluation/evaluate.py --volumes 1000,10000,100000 --repeats 3
python evaluation/evaluate.py --tshark "C:\Program Files\Wireshark\tshark.exe"   # tshark not in PATH
```
For every volume and seed all scenarios are generated and analysed. Unit of evaluation is
scenario × attack type (TP/FP/FN/TN over the 4 types), from which precision, recall and F1
are computed; compromise detection is reported separately. Timing columns: `tshark` (field
extraction), `Аналіз` (analyzer on the TSV), `Повний цикл` (PCAP → report). Output goes to
`results/` (`evaluation.md`, `evaluation.json`, `evaluation_summary.csv`,
`evaluation_details.csv`).

## Limitations
- Encrypted control channels (FTPS / `AUTH TLS`, SFTP) cannot be inspected.
- TCP retransmissions are not de-duplicated; capture loss can hide attempts.
- Thresholds are heuristics tuned on the synthetic datasets; tune them for real traffic.

## License
MIT
