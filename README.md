# FTP Brute-Force Detector

[![CI](https://github.com/mykytovych/ftp-bruteforce-detector/actions/workflows/ci.yml/badge.svg)](https://github.com/mykytovych/ftp-bruteforce-detector/actions/workflows/ci.yml)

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
- **TCP retransmissions are dropped** before the state machine, using the raw TCP sequence
  number (`tcp.seq_raw`): exact duplicates and keep-alive probes disappear, partial overlaps are
  trimmed to the new bytes, merely late segments are kept. `--keep-retransmissions` turns it off.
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
  for the sensitivity plots); the detector itself uses only the standard library.
  `pip install -e ".[dev]"` installs the package (command `ftpbf`, also `python -m ftpbf`) together
  with all development tools incl. `ruff`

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
  -e tcp.srcport -e tcp.dstport -e tcp.stream -e tcp.payload -e tcp.seq_raw |
  Out-File -Encoding utf8 fields.tsv
```
The last column (`tcp.seq_raw`) is optional: TSV files exported by older versions (9 columns)
are still analysed, just without retransmission filtering.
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
  dedup.py               TCP retransmission filter (seen sequence ranges per stream/direction)
  sessions.py            per-TCP-stream state machine -> LoginAttempt / CommandEvent
  hashing.py             truncated salted SHA-256
  detectors.py           sliding-window detectors + false-positive guards + severity
  postcompromise.py      230-after-failures and file-command counting
  analyzer.py            pipeline glue
  report.py              Ukrainian console report + JSON
  config.py, models.py   thresholds and data classes
tests/
  scenarios.py           Scapy scenario builder with ground truth (basic + hard sets)
  generate_pcap.py       dataset generator CLI
  test_*.py              pytest suite (unit + tshark integration)
evaluation/
  evaluate.py            precision/recall/F1 + timing benchmark (basic and hard sets)
  sensitivity.py         one-threshold-at-a-time sweeps -> CSV + Precision/Recall plots
  baselines.py           naive / legacy baselines + timing against the old pyshark script
```

## Test datasets
```powershell
python tests/generate_pcap.py --out datasets --volume 10000 --seed 1
```
Writes one PCAP per scenario plus `labels.json`. Each is legitimate background traffic
(`--volume` packets, ~4 % of sessions with a single typo) plus one scenario. Datasets are
generated on demand (`*.pcap` is git-ignored).

**Basic set** (the detector is developed against it):
`normal`, `noisy_legit` (30 retries of one wrong password, fixed later), `bruteforce_fail`
(4 concurrent workers), `bruteforce_success` (finds the password, then `LIST/RETR/STOR/DELE`),
`spraying`, `low_and_slow`, `distributed`.

**Hard set** (added to expose weaknesses; the labels describe what really happens in the
traffic, not what the detector outputs, and thresholds are not tuned on it):

| Scenario | Truth | What makes it hard |
|---|---|---|
| `nat_brute_force` | brute_force, no compromise | attacker and 25 legit users share one NAT address |
| `nat_legit_burst` | no attack | 100 legit users behind one NAT, 20 % mistype |
| `spray_slow` | password_spraying | one try per ~95 s: under the spray rate |
| `spray_stealth` | password_spraying | one try per ~6 min over ~3 h: under every window |
| `single_connection` | brute_force | 80 guesses inside one TCP connection |
| `password_rotation` | no attack | 40 employees fail 2-4 times after a forced password change |

## Tests
```powershell
pip install -e ".[dev]"
ruff check .
pytest
```
Tests that need tshark are skipped when it cannot be found (see [Installation](#installation));
with `FTPBF_REQUIRE_TSHARK=1` a missing tshark is an error instead. CI (GitHub Actions) does both:
Linux with Python 3.10 / 3.12 / 3.14 and tshark from `apt`, Windows with Python 3.14 and
Wireshark from Chocolatey; it runs `ruff check .`, `ftpbf --version` and `pytest` and sets
`FTPBF_REQUIRE_TSHARK=1`. `ruff format` is deliberately not enforced.
The hard set is only checked structurally (it builds, is deterministic, has the intended shape);
detector mistakes on it are results, not test failures.

## Evaluation
```powershell
python evaluation/evaluate.py --volumes 1000,10000,100000 --repeats 3            # --set basic|hard|all
python evaluation/evaluate.py --tshark "C:\Program Files\Wireshark\tshark.exe"   # tshark not in PATH
python evaluation/evaluate.py --volumes 1000,10000 --retrans-prob 0.1                         # lossy link
python evaluation/evaluate.py --volumes 1000,10000 --retrans-prob 0.1 --keep-retransmissions  # ... without the filter
python evaluation/sensitivity.py --volume 10000 --repeats 3
python evaluation/baselines.py --volume 10000 --repeats 3
python evaluation/baselines.py --legacy-python path\to\venv\Scripts\python.exe --timing-volumes 1000,10000
```
For every volume and seed all scenarios are generated and analysed. Unit of evaluation is
scenario × attack type (TP/FP/FN/TN over the 4 types), from which precision, recall and F1
are computed; compromise detection is reported separately. Timing columns: `tshark` (field
extraction), `Аналіз` (analyzer on the TSV), `Повний цикл` (PCAP → report). Output goes to
`results/` (`evaluation.md`, `evaluation.json`, `evaluation_summary.csv`,
`evaluation_details.csv`, `sensitivity.csv`, `sensitivity_{basic,hard,all}.png`,
`baselines.md`, `baselines.csv`, `baselines_timing.csv`).
`--legacy-python` needs a venv with `pyshark==0.6`; the old script is read from git history
(commit `92c70f3`).

## Results
Synthetic data only (3 seeds × volumes 1 000 / 10 000 / 100 000 background packets = 117
datasets, 4 attack types each). Numbers are from one Windows machine and one run of each
benchmark; the timings are indicative only.

### Detection quality
| Set | TP | FP | FN | TN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|
| basic | 45 | 0 | 0 | 207 | 1.000 | 1.000 | 1.000 |
| hard | 12 | 33 | 24 | 147 | 0.267 | 0.333 | 0.296 |
| all | 57 | 33 | 24 | 354 | 0.633 | 0.704 | 0.667 |

The perfect basic result is **not evidence of quality on real traffic**: the thresholds were
set while building those datasets. The hard set is the more honest estimate of how the
heuristics behave when assumptions break. Per scenario (9 runs each):

| Scenario | Truth | Detector output | Compromise (truth → detected) |
|---|---|---|---|
| `nat_brute_force` | brute_force | brute_force ×3, **password_spraying ×6** | no → **yes** ×9 |
| `nat_legit_burst` | none | **password_spraying ×9** | no → **yes** ×9 |
| `spray_slow` | password_spraying | **low_and_slow ×9** (alarm, wrong type) | no → no |
| `spray_stealth` | password_spraying | **nothing ×9** | no → no |
| `single_connection` | brute_force | brute_force ×9 | no → no |
| `password_rotation` | none | **distributed ×9** | no → **yes** ×9 |

Reasons: the unit of detection is the source IP, so NAT merges many people into one
"attacker" (and a legitimate login after typos behind it is flagged as a compromise); spraying
below `spray_window` rate is reclassified as `low_and_slow`, and below every window it is
invisible; a mass forced password change looks like a distributed attack. An attack inside a
single TCP connection is handled correctly, because attempts, not connections, are counted.
Under the per-type metric a mislabelled attack counts as one FN and one FP.

### Threshold sensitivity
One threshold varied at a time (14 sweeps, `results/sensitivity_*.png`, `sensitivity.csv`):
- Basic set: F1 stays 1.0 on a wide plateau for most thresholds (for example `bf_window` 10–600 s),
  and drops only at the edges: `bf_min_unique_credentials` = 1 (0.91, the diversity guard
  off), `spray_min_users` = 3 (0.55), `ls_min_failures` ≥ 24 or `ls_window` ≤ 1800 s (0.89).
  So the default values are not on a knife edge, but this also shows the basic set cannot
  tell good thresholds from mediocre ones.
- Hard set: the default F1 is 0.30 and no single-threshold change reaches more than 0.67
  (widening `spray_window` to 3600 s). Failures on NAT and password rotation are not
  threshold problems: the IP is the wrong unit.
Defaults were deliberately left unchanged.

### Baselines
Binary question per capture ("is there an attack?"), 39 datasets (21 basic, 18 hard); every
method gets the same parsed login attempts. `naive_*` = ≥10 failures / 60 s or ≥12 / 1 h per
IP with no diversity check; `legacy_total` = the first version's logic (≥5 failures per IP anywhere in the
capture; re-implemented on the common parser).

| Method | Precision | Recall | F1 (basic) | F1 (hard) | F1 (all) |
|---|---|---|---|---|---|
| full detector | 0.800 | 0.889 | 1.000 | 0.667 | 0.842 |
| naive_60s | 0.833 | 0.556 | 0.667 | 0.667 | 0.667 |
| naive_1h | 0.778 | 0.778 | 0.800 | 0.750 | 0.778 |
| naive_any | 0.778 | 0.778 | 0.800 | 0.750 | 0.778 |
| legacy_total | 0.818 | 1.000 | 0.909 | 0.889 | 0.900 |

Reading it honestly: on the basic set the diversity guard is what separates the full detector
from the naive ones (all naive methods alarm on `noisy_legit`; `naive_60s` also misses
`low_and_slow` and `distributed`). On the hard set the full detector is **not** better than
the naive ones, and `legacy_total` scores highest overall because it has no window and no
guard, so it never misses; its false positives are understated here since every capture
lasts only ~3 hours - over days, every IP with 5 typos would raise an alarm.

### Speed
| Background packets | PCAP packets | Old version (pyshark) | Current | Speed-up |
|---|---|---|---|---|
| 1 000 | 3 074 | 4.9 s | 0.28 s | ×17 |
| 10 000 | 12 078 | 18.0 s | 0.49 s | ×37 |

Current pipeline, 100 000 background packets (~101 000 in the PCAP): tshark ≈ 2.2 s, analyzer ≈ 0.19 s
(`pkts/s` ≈ 45 000 end to end). tshark dominates the time (> 90 %).

### TCP retransmissions
`--retrans-prob 0.1` makes the generator send ~10 % of the payload segments twice (identical
bytes and sequence number, 0.2-1 s later). Same datasets analysed with and without the filter
(3 seeds × volumes 1 000 / 10 000, 78 datasets):

| Set | Filter | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|
| basic | on | 30 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| basic | off | 30 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| hard | on | 12 | 18 | 12 | 0.400 | 0.500 | 0.444 |
| hard | off | 14 | 16 | 10 | 0.467 | 0.583 | 0.519 |

What this does and does not show:
- Retransmissions do not change the verdicts on the basic set (the thresholds have a margin
  over a few duplicated attempts). The filter is about correctness of the evidence, not
  about the headline metric. Unit tests show what a duplicate does to the state machine: a
  retransmitted `530` can swallow a real `230` (the success is lost, the third attempt shows
  as a failure), and a retransmitted `PASS` leaves a ghost entry that gives the next failure
  the previous attempt's username, hash and time.
- On the hard set the filter makes the score **lower**, and that is an artefact, not a defect:
  without it, `spray_slow` is classified as `password_spraying` in 2 of 6 runs. Example
  (volume 1 000, seed 1): 42 failed logins are counted instead of the real 40, and the
  misattributed timestamps create an 11-user "spray" window that does not exist in the traffic.
  The label is right for the wrong reason.
- These numbers are **not comparable** with the tables above: with `--retrans-prob > 0` the
  generator draws more random numbers, so every dataset is a different realisation (for
  example `nat_brute_force` happens to come out as `brute_force` in all 6 runs here). Only
  the on/off rows of this table are paired.
- Cost: on 100 000 background packets the analyzer takes ≈ 0.26 s with the filter and ≈ 0.21 s
  without it (single run; end to end unchanged within noise, tshark dominates).

## Limitations
- Encrypted control channels (FTPS / `AUTH TLS`, SFTP) cannot be inspected.
- Retransmitted bytes are dropped, but lost packets are not recovered: a hole in the capture
  stays a hole and can hide attempts. Reordered segments are processed in arrival order, and
  only the last 256 disjoint byte ranges per stream direction are remembered (matters only
  for captures with massive loss).
- All results are on synthetic Scapy traffic, including the hard set, which is my construction
  of plausible failure modes, not a sample of real networks. Thresholds are heuristics; tune
  them for real traffic and validate on a lab capture (Hydra/Medusa against vsftpd) or a public
  dataset before drawing conclusions.
- The source IP is the unit of detection: NAT/proxies and password-rotation days cause false
  positives (see Results).

## License
MIT
