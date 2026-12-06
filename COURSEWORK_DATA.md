# COURSEWORK_DATA — technical reference for Chapters 2 and 3

Source of facts for the coursework "Detecting Brute-Force Attacks Using Wireshark" (practical part:
the `ftpbf` tool, version `2.0.0`). Everything below was read from the code of this repository or
measured by running it; nothing is estimated. Where a number is a single run, it says so.

**Where the numbers come from**

| Item | Value |
|---|---|
| Machine | Intel Core i5-10300H @ 2.50 GHz, 15.8 GB RAM, Windows 11 Pro |
| Software | Python 3.14.8, Scapy 2.8.0, TShark 4.6.9 (Wireshark) |
| Branch measured | `feature/wireshark-filters` (see "Branch note" in section 4.1) |
| Date of the measurements | 2026-12-06 |

Section 4 states for every number how it was obtained. Timings are from one machine and one run
of each benchmark: they are indicative, not a statistically controlled measurement.

---

## 1. Architecture and modules

### 1.1 Directory tree (tracked files)

```
main.py                    entry point: calls ftpbf.cli.main()
requirements.txt           scapy, pytest, matplotlib (dev/benchmark tools)
pyproject.toml             package metadata, pytest and ruff settings; the detector has no runtime dependencies
.github/workflows/ci.yml   GitHub Actions: ruff + pytest (Linux and Windows)
ftpbf/
  __init__.py              version string ("2.0.0")
  __main__.py              `python -m ftpbf`
  cli.py                   argparse front-end
  sources.py               tshark streaming / TSV reading / TSV export
  parser.py                tshark row -> FtpEvent
  dedup.py                 TCP retransmission filter
  sessions.py              per-TCP-stream FTP state machine
  hashing.py               truncated salted SHA-256 of passwords
  detectors.py             sliding-window detectors, false-positive guard, severity
  postcompromise.py        compromise detection and file-command counting
  analyzer.py              pipeline glue
  report.py                console report (Ukrainian) and JSON report
  config.py                DetectionConfig: all thresholds
  models.py                data classes (events, attempts, detections, results)
  wireshark.py             Wireshark display filters for a detection
tests/
  scenarios.py             Scapy builder of labelled traffic scenarios
  generate_pcap.py         dataset generator CLI
  helpers.py, conftest.py  test builders; guard for a missing tshark
  test_*.py                pytest suite (16 files on this branch)
evaluation/
  evaluate.py              TP/FP/FN/TN, precision/recall/F1 and timing benchmark
  sensitivity.py           one-threshold-at-a-time sweeps
  baselines.py             naive and legacy baselines
  real.py                  scores the detector on a real capture + ground-truth label file
  labels/cicids2017_tuesday_ftp.json   label file for CICIDS2017 FTP-Patator (prepared, not run)
lab/                       isolated Docker lab (vsftpd, Hydra, Medusa, lftp clients, tcpdump)
  Dockerfile, docker-compose.yml, run-lab.ps1, make_labels.py, README.md
  tools/                   scenario.sh, capture.sh, entrypoint-vsftpd.sh, vsftpd.conf,
                           accounts.txt, users.txt, spray-users.txt, passwords_{hit,miss,slow}.txt
```

### 1.2 Responsibility of each file

| File | Responsibility |
|---|---|
| `main.py` | Thin entry point; `sys.exit(ftpbf.cli.main())`. |
| `ftpbf/cli.py` | Parses arguments, builds `DetectionConfig` (`--config`, `--port`, `--keep-retransmissions`), runs `analyze_file`, prints the console or JSON report; returns exit code 1 with `Помилка: ...` on `TsharkError`, `OSError`, `ValueError`. |
| `ftpbf/sources.py` | Runs tshark as a subprocess and streams its field output line by line (no intermediate file), reads a TSV file or stdin (`-`), exports TSV. Finds tshark in `PATH`, then `FTPBF_TSHARK`, then the default Windows install folders. Raises `TsharkError` with tshark's stderr on a non-zero exit code. |
| `ftpbf/parser.py` | Turns one tab-separated row into an `FtpEvent` (timestamp, client/server IP, server port, TCP stream, direction `c2s`/`s2c`, payload bytes, raw sequence number). IPv4 and IPv6 columns; a row from a port that is not an FTP port, a header, an empty payload or a malformed row gives `None`. |
| `ftpbf/dedup.py` | `RetransmissionFilter`: drops TCP retransmitted bytes before the state machine, using the raw sequence number (see 2.3). |
| `ftpbf/sessions.py` | `SessionTracker`: per-TCP-stream state machine that pairs `USER`/`PASS` with `230`/`530` replies and produces `LoginAttempt` and `CommandEvent` objects (see 2.1). |
| `ftpbf/hashing.py` | `PasswordHasher`: truncated salted SHA-256; plaintext passwords are never stored or reported (see 2.2). |
| `ftpbf/detectors.py` | Four detectors on failed attempts (`brute_force`, `password_spraying`, `low_and_slow`, `distributed`), the credential-diversity guard that suppresses noisy clients, and severity assignment (see 2.4–2.6). |
| `ftpbf/postcompromise.py` | Decides whether a successful login belongs to a detected attack and counts the intruder's file commands (see 2.7). |
| `ftpbf/analyzer.py` | Glue: events -> dedup -> sessions -> detectors -> post-compromise -> severity -> `AnalysisResult` with statistics. |
| `ftpbf/report.py` | Console report with Ukrainian labels, JSON report (English keys), JSON saving. |
| `ftpbf/config.py` | `DetectionConfig` dataclass with every threshold; `from_file` loads a JSON override. |
| `ftpbf/models.py` | Data classes: `FtpEvent`, `LoginAttempt`, `CommandEvent`, `Compromise`, `Detection`, `Suppressed`, `AnalysisResult`; enums `AttackType`, `Severity`. |
| `ftpbf/wireshark.py` | Builds three Wireshark display filters (`all`, `failed_logins`, `successful_logins`) for a detection. |
| `tests/scenarios.py` | Builds labelled PCAP traffic with Scapy: legitimate background plus one scenario (7 basic and 6 hard scenarios). |
| `tests/generate_pcap.py` | CLI that writes one PCAP per scenario and `labels.json`. |
| `evaluation/evaluate.py` | For every volume, seed and scenario: generates the PCAP, runs the detector, counts TP/FP/FN/TN, measures tshark, analysis and full-pipeline time. |
| `evaluation/sensitivity.py` | Changes one threshold at a time and records precision/recall (CSV and plots). |
| `evaluation/baselines.py` | Compares the detector with naive threshold methods and with the logic of the first version. |
| `evaluation/real.py` | Scores the detector on a real capture against a label file (attack source IPs + time window). |
| `lab/` | Docker lab that produces real captures with known ground truth (Hydra/Medusa against vsftpd). |

Test files on this branch (number of test functions, collected by pytest): `test_baselines` 5,
`test_dedup` 10, `test_detectors` 14, `test_entrypoints` 2, `test_evaluation` 4, `test_lab_labels` 4,
`test_parser_hashing` 8, `test_real` 14, `test_report_cli_integration` 19, `test_retransmissions` 7,
`test_retransmissions_pcap` 6, `test_scenarios` 23, `test_sensitivity` 4, `test_sessions` 8,
`test_sources` 5, `test_wireshark` 18 = 151.

### 1.3 Data flow

```
PCAP/PCAPNG --(tshark -T fields, streamed)--> rows ----+
TSV file or stdin ------------------------------------+--> parser.parse_row --> FtpEvent
                                                           |
                      dedup.RetransmissionFilter (drop retransmitted bytes, needs tcp.seq_raw)
                                                           |
          sessions.SessionTracker (per TCP stream: USER/PASS + 230/530) --> LoginAttempt, CommandEvent
                                                           |
       detectors.run_detectors (failed attempts only) --> Detection[], Suppressed[]
                                                           |
       postcompromise.attach_compromise (successful logins + file commands) --> Detection.compromise
                                                           |
                  detectors.assign_severity --> AnalysisResult (stats, detections, suppressed)
                                                           |
                       report.render_console / render_json / save_json
```

`analyze_events` (in `analyzer.py`) runs exactly these steps. Statistics in the result:
`ftp_events`, `tcp_streams`, `login_attempts`, `failed_logins`, `successful_logins`,
`retransmissions_dropped`, `retransmitted_bytes`, `analysis_time_s`.

### 1.4 The tshark command (`sources.tshark_command`)

Printed by the code for `capture.pcap` and port 21 (the display filter is passed as one argument):

```
tshark -r capture.pcap -n -o tcp.desegment_tcp_streams:FALSE -Y "tcp.len > 0 && (tcp.port == 21)" -T fields -E separator=/t -E occurrence=f -e frame.time_epoch -e ip.src -e ip.dst -e ipv6.src -e ipv6.dst -e tcp.srcport -e tcp.dstport -e tcp.stream -e tcp.payload -e tcp.seq_raw
```

| Flag | Meaning |
|---|---|
| `-r FILE` | read the capture file |
| `-n` | no name resolution |
| `-o tcp.desegment_tcp_streams:FALSE` | no TCP stream reassembly: every segment is reported separately (faster); the state machine reassembles lines itself |
| `-Y "tcp.len > 0 && (tcp.port == 21)"` | only segments with payload on the FTP port; several ports are joined with `||` |
| `-T fields -E separator=/t -E occurrence=f` | tab-separated field output, first occurrence of each field |
| `-e ...` | the 10 columns, in this order: `frame.time_epoch`, `ip.src`, `ip.dst`, `ipv6.src`, `ipv6.dst`, `tcp.srcport`, `tcp.dstport`, `tcp.stream`, `tcp.payload`, `tcp.seq_raw` |

The last column (`tcp.seq_raw`) is optional for TSV input: files with 9 columns are still analysed,
without retransmission filtering.

---

## 2. Algorithms and detection logic

### 2.1 TCP-stream state machine (`ftpbf/sessions.py`)

State is kept **per TCP stream** (key: tcp.stream number): a client-to-server byte buffer, a
server-to-client byte buffer, a queue of pending credentials and the id of the active login.

```
c2s  USER x   -> auth_id = None; append Pending(user=x, time) to the queue
c2s  PASS p   -> first pending entry without a password gets pw_hash = hash(p) and time = time of PASS;
                 if there is none: a Pending with empty username is created (PASS without USER)
c2s  other    -> if auth_id is set and the verb is a file command: emit CommandEvent
s2c  230      -> pop the first pending entry that has a password (else the first entry),
                 emit LoginAttempt(success=True), auth_id = this attempt
s2c  530      -> same, LoginAttempt(success=False)
s2c  other    -> (331, 1xx, 2xx for other commands, ...) no verdict
```

A `230`/`530` with an empty queue is ignored (for example the `530` that `vsftpd` sends to
`AUTH TLS` before any login). The attempt time is the time of the `PASS` command.

* **Fragmentation.** Reassembly in tshark is switched off, so each stream direction has its own
  buffer; bytes are appended and complete lines (up to `\n`, a trailing `\r` is removed) are
  processed. A command or a reply split over several TCP segments is therefore handled as one
  line. Verified by a unit test that splits `USER bob\r\nPASS secret\r\n` and `530 Login incorrect.`
  across several events.
* **Pipelined attempts.** Several `USER`/`PASS` pairs may be sent before a reply; the queue pairs
  replies with them in order (a test sends `USER a/PASS 1/USER b/PASS 2` at once).
* **Multi-line replies.** A line `NNN-text` starts a multi-line reply; all lines are skipped until a
  line that starts with `NNN ` (code, space). Only that closing line gives the verdict, so banner text
  inside a `230-` block that looks like `530 ...` is not counted.
* **Concurrent connections** never mix: state is per stream.
* **Limits.** A line without `\n` longer than 64 KiB (`_MAX_BUFFER = 65536`) is discarded; at most
  64 pending entries per stream (`_MAX_PENDING = 64`).
* **File commands tracked** (`FILE_COMMANDS`), counted only inside a successfully authenticated
  session: `LIST`, `NLST`, `MLSD`, `MLST`, `RETR`, `STOR`, `STOU`, `APPE`, `DELE`, `RMD`, `MKD`,
  `RNFR`, `RNTO` (13 commands).

### 2.2 Password hashing (`ftpbf/hashing.py`)

`digest = SHA-256(salt + password).hexdigest()[:12]`, with a random 16-byte salt per run
(`secrets.token_bytes(16)`) and a length of 12 hex characters (`hash_length = 12`, 48 bits). The salt
is not stored, so digests differ between runs and cannot be matched against precomputed tables; a
digest only answers "same password or a different one?". The plaintext is never kept or printed (a test
checks that a password does not occur in the JSON report).

### 2.3 Retransmission filter (`ftpbf/dedup.py`)

Per (TCP stream, direction) the filter keeps the merged byte ranges already seen, computed from
`tcp.seq_raw` modulo 2^32 relative to the first segment of the direction. A segment fully inside seen
ranges is dropped; a partly overlapping one is trimmed to its new bytes; a late (out-of-order) segment
that is entirely new is kept. At most 256 disjoint ranges are kept per direction. Events without a
sequence number pass through. Enabled by default (`dedup_retransmissions = True`), disabled with
`--keep-retransmissions`.

### 2.4 Default thresholds (`ftpbf/config.py`)

| Field | Default | Used by |
|---|---|---|
| `ports` | `(21,)` | FTP control ports |
| `hash_length` | 12 | hex chars of the password digest |
| `dedup_retransmissions` | `True` | retransmission filter |
| `bf_window` | 60.0 s | brute_force window |
| `bf_min_failures` | 10 | brute_force |
| `bf_min_unique_credentials` | 5 | brute_force (diversity guard) |
| `spray_window` | 600.0 s | password_spraying window |
| `spray_min_users` | 8 | password_spraying |
| `spray_max_attempts_per_user` | 3.0 | password_spraying |
| `ls_window` | 3600.0 s | low_and_slow window |
| `ls_min_failures` | 12 | low_and_slow |
| `ls_min_unique_credentials` | 8 | low_and_slow |
| `dist_window` | 600.0 s | distributed window |
| `dist_min_sources` | 5 | distributed |
| `dist_min_failures_per_source` | 2 | distributed |
| `dist_min_failures` | 25 | distributed |
| `dist_min_unique_credentials` | 10 | distributed |
| `compromise_min_failures` | 3 | post-compromise |
| `compromise_grace` | 600.0 s | post-compromise |

A "credential" is the pair (username, password digest). Only **failed** attempts (`530`) enter the
detectors.

### 2.5 Detection conditions (`ftpbf/detectors.py`)

All detectors slide a time window over the failures sorted by time (a failure leaves the window when
its time is more than `window` seconds older than the newest failure); consecutive qualifying windows
are merged into one episode.

| Type | Scope | Condition inside the window (defaults) |
|---|---|---|
| `brute_force` | per source IP and target server | ≥ 10 failures **and** ≥ 5 unique credentials in 60 s |
| `password_spraying` | per source IP and target | ≥ 8 distinct usernames **and** failures / usernames ≤ 3.0, in 600 s |
| `low_and_slow` | per source IP and target | ≥ 12 failures **and** ≥ 8 unique credentials in 3600 s |
| `distributed` | per target server | ≥ 25 failures, ≥ 5 sources with ≥ 2 failures each, ≥ 10 unique credentials in 600 s |

* **Precedence per source:** `password_spraying` > `brute_force` > `low_and_slow`. An episode that
  overlaps in time with one already reported for the same source is dropped, so one activity is
  reported under one type. A `low_and_slow` check is skipped for a source that is already part of a
  `distributed` detection.
* **Distributed members.** After an episode qualifies, only sources with ≥ 2 failures and ≥ 2
  distinct credentials are kept as members; the thresholds (≥ 5 members, ≥ 25 failures, ≥ 10 unique
  credentials) are checked again on the filtered set. A legitimate client in the same window is thus
  not reported as part of the attack.
* **Reported metrics per detection:** sources, target, start/end time, duration, failed attempts,
  attempts per second (`failures / max(end - start, 1 s)`), median gap between attempts, number of TCP
  streams, unique usernames, unique password digests, up to 20 targeted usernames, top 3 digests.

### 2.6 False-positive mitigation (credential diversity; "noisy_legit")

Every detector demands credential diversity (the unique-credential thresholds above). A client that
fails many times with **one** credential (a broken script, a cron job with a stale password) therefore
never raises an alarm. For a (source, target) with no detection, the code checks the volume alone
(`bf_min_failures` in `bf_window` or `ls_min_failures` in `ls_window`); if it is reached, the largest
episode is reported in `suppressed_false_positives` with the reason
`repeated_single_credential` (exactly one unique credential) or `insufficient_credential_diversity`.
The console prints it as "Ігноровано (імовірне хибне спрацювання)". Scenario `noisy_legit` (30
failures with one wrong password every ~2 s, fixed later) is the case this was designed for; its real
output is in 4.5.

**Severity** (`assign_severity`): `critical` if the attack is compromised; otherwise
`brute_force`: `high` if ≥ 2 attempts/s or ≥ 50 failures, else `medium`;
`password_spraying`: `high` if ≥ 20 usernames, else `medium`;
`distributed`: `high` if ≥ 10 sources or ≥ 100 failures, else `medium`;
`low_and_slow`: `high` if ≥ 50 failures, else `medium`.

### 2.7 Post-compromise detection (`ftpbf/postcompromise.py`)

A successful login (`230`) counts as a compromise only if **all** hold:

1. it comes from one of the sources of a detected attack, to the same server and port;
2. its time lies in `[attack start, attack end + grace]`, where
   `grace = max(compromise_grace, the window of the detection type)` (600 s for brute_force, spraying
   and distributed; 3600 s for low_and_slow);
3. the same source had at least `compromise_min_failures` (3) failures between the attack start and
   the login.

A user who mistypes a password and then logs in is therefore not flagged, because no attack is
detected for him. For every accepted login the report lists time, source, username, TCP stream, number
of failures before it and the number of file commands in that session; the file commands
(2.1, 13 verbs) are counted and broken down by verb. A compromised attack gets severity `critical`.

---

## 3. Test environment and scenarios

### 3.1 Synthetic traffic (`tests/scenarios.py`, Scapy)

Every dataset is **legitimate background traffic plus one scenario**. All traffic is TCP to one FTP
server `10.0.0.21:21` with valid sequence/acknowledgement numbers, banner `220 (vsFTPd 3.0.5)`,
base time `1700000000` (2023-11-14T22:13:20Z).

Background (`--volume V` packets): `V // 33` sessions from `max(20, sessions // 50)` clients
`192.168.x.y`, start times uniform over 3 hours; each session has the banner, a login (about 4 % of
sessions first mistype the password once), 1–4 file commands from `LIST`, `RETR`, `STOR`, `CWD`, `PWD`,
and `QUIT`. In the guessing scenarios (`guesser`) about 5 % of the client commands are split over two
TCP segments, so the fragmentation handling of 2.1 is exercised.

### 3.2 Scenario catalogue

Counts below are for the scenario's **own** traffic (seed 1, without background), measured by running
the generator and then the real pipeline (tshark -> analyzer); they do not depend on the volume.
"Truth" is the label used for TP/FP/FN/TN.

| Scenario | Set | Source IPs | Traffic | Packets | TCP streams | Login attempts (failed / ok) | Time span | Truth |
|---|---|---|---|---|---|---|---|---|
| `normal` | basic | clients `192.168.x.y` | legitimate users only, rare single typos; adds no packets | 0 (background only) | – | – | – | no attack |
| `noisy_legit` | basic | `192.168.1.250` | broken script repeats ONE wrong password every ~2 s, fixed later | 630 | 31 | 31 (30 / 1) | 98 s | no attack |
| `bruteforce_fail` | basic | `203.0.113.50` | 4 concurrent workers, 160 guesses, 3 usernames (`admin`, `root`, `ftp`), new connection every 3 tries | 1 998 | 56 | 160 (160 / 0) | 56 s | brute_force, not compromised |
| `bruteforce_success` | basic | `203.0.113.50` | same, then logs in as `admin` and runs `LIST`, 3× `RETR`, `STOR`, `DELE` | 2 050 | 57 | 161 (160 / 1) | 66 s | brute_force, compromised |
| `spraying` | basic | `203.0.113.77` | 3 passwords over 40 usernames (`svc00`–`svc39`), 20 s pause between rounds | 1 276 | 24 | 120 (120 / 0) | 221 s | password_spraying |
| `low_and_slow` | basic | `198.51.100.7` | 36 guesses, one every ~150–230 s | 732 | 36 | 36 (36 / 0) | 6 716 s | low_and_slow |
| `distributed` | basic | `198.51.100.100`–`.119` | 20 sources × 6 guesses against one server | 1 460 | 40 | 120 (120 / 0) | 204 s | distributed |
| `nat_brute_force` | hard | `192.0.2.10` (NAT) | attacker (60 guesses) + 25 legitimate users behind one public address | 1 520 | 45 | 96 (71 / 25) | 412 s | brute_force, not compromised |
| `nat_legit_burst` | hard | `192.0.2.10` (NAT) | 100 legitimate users behind one NAT, 20 % mistype once or twice | 3 064 | 100 | 128 (28 / 100) | 608 s | no attack |
| `spray_slow` | hard | `203.0.113.88` | spraying, one try per ~95 s (below the spray rate) | 808 | 40 | 40 (40 / 0) | 3 799 s | password_spraying |
| `spray_stealth` | hard | `203.0.113.89` | spraying, one try per ~6 min over ~3 h (below every window) | 570 | 28 | 28 (28 / 0) | 10 184 s | password_spraying |
| `single_connection` | hard | `203.0.113.60` | 80 guesses inside ONE TCP connection | 670 | 1 | 80 (80 / 0) | 62 s | brute_force, not compromised |
| `password_rotation` | hard | `192.168.7.10`–`.49` | 40 employees fail 2–4 times after a forced password change | 2 088 | 40 | 159 (119 / 40) | 1 745 s | no attack |

Hard-set labels describe what really happens in the traffic, not what the detector outputs;
thresholds are not tuned on this set.

Total PCAP size for the dataset `bruteforce_success` (background + scenario), seed 1: 3 074 packets at
volume 1 000, 12 078 at 10 000, 102 078 at 100 000.

---

## 4. Real experimental results

### 4.1 `pytest`

```
> pytest        (FTPBF_REQUIRE_TSHARK=1: a missing tshark would be an error, not a skip)
======================= 151 passed in 62.01s (0:01:02) ========================
```

**Branch note.** The 151 tests are for branch `feature/wireshark-filters`, which was created before
PR #5 (extra tests: `tests/test_cli.py` 22, `tests/test_ipv6.py` 9, `tests/test_tshark_errors.py` 8,
5 more in `tests/test_sessions.py`, and stricter `--config` validation in `ftpbf/config.py`) was
merged into `main`. The same suite on `main` merged with this branch (checked in a temporary
worktree) gives:

```
======================= 195 passed in 94.46s (0:01:34) ========================
```

`ruff check .` reports no errors. CI (`.github/workflows/ci.yml`) runs `ruff check .`,
`ftpbf --version` and `pytest` with `FTPBF_REQUIRE_TSHARK=1` on Linux (Python 3.10, 3.12, 3.14)
and Windows (Python 3.14).

### 4.2 Accuracy and speed: `evaluation/evaluate.py`

Command (run 2026-12-06, total 516 s):

```powershell
python evaluation\evaluate.py --volumes 1000,10000,100000 --repeats 3
```

3 volumes × 3 seeds (1, 2, 3) × 13 scenarios = 117 datasets. The unit of evaluation is
**scenario × attack type** (4 types per scenario): TP = expected and detected, FP = detected but not
expected, FN = expected but missed, TN = neither. Precision = TP/(TP+FP), Recall = TP/(TP+FN),
F1 = their harmonic mean. Timing columns (average per dataset): `tshark` = field extraction to a TSV
file; `Аналіз` = analyzer on that TSV (parsing + state machine + detectors); `Повний цикл` = the whole
pipeline streaming straight from the PCAP; `пак/с (повний)` = PCAP packets / full-cycle time.
"Обсяг" is the number of background packets; "Пакетів" is the average size of the whole PCAP.
Output of the run (`evaluation.md`, the file's own headers):

| Обсяг | Набір | Датасетів | Пакетів(сер.) | TP | FP | FN | TN | Precision | Recall | F1 | Компрометація TP/FP/FN | tshark,с | Аналіз,с | Повний цикл,с | пак/с (повний) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1000 | basic | 21 | 2185 | 15 | 0 | 0 | 69 | 1.000 | 1.000 | 1.000 | 3/0/0 | 0.35 | 0.02 | 0.35 | 6279 |
| 1000 | hard | 18 | 2479 | 4 | 11 | 8 | 49 | 0.267 | 0.333 | 0.296 | 0/9/0 | 0.37 | 0.01 | 0.33 | 7484 |
| 1000 | all | 39 | 2321 | 19 | 11 | 8 | 118 | 0.633 | 0.704 | 0.667 | 3/9/0 | 0.36 | 0.02 | 0.34 | 6820 |
| 10000 | basic | 21 | 11174 | 15 | 0 | 0 | 69 | 1.000 | 1.000 | 1.000 | 3/0/0 | 0.52 | 0.04 | 0.51 | 21984 |
| 10000 | hard | 18 | 11468 | 4 | 11 | 8 | 49 | 0.267 | 0.333 | 0.296 | 0/9/0 | 0.54 | 0.04 | 0.54 | 21099 |
| 10000 | all | 39 | 11310 | 19 | 11 | 8 | 118 | 0.633 | 0.704 | 0.667 | 3/9/0 | 0.53 | 0.04 | 0.52 | 21561 |
| 100000 | basic | 21 | 101184 | 15 | 0 | 0 | 69 | 1.000 | 1.000 | 1.000 | 3/0/0 | 2.28 | 0.24 | 2.28 | 44410 |
| 100000 | hard | 18 | 101477 | 4 | 11 | 8 | 49 | 0.267 | 0.333 | 0.296 | 0/9/0 | 2.28 | 0.24 | 2.29 | 44405 |
| 100000 | all | 39 | 101319 | 19 | 11 | 8 | 118 | 0.633 | 0.704 | 0.667 | 3/9/0 | 2.28 | 0.24 | 2.28 | 44408 |
| all | basic | 63 | 38181 | 45 | 0 | 0 | 207 | 1.000 | 1.000 | 1.000 | 9/0/0 | 1.05 | 0.10 | 1.04 | 36540 |
| all | hard | 54 | 38475 | 12 | 33 | 24 | 147 | 0.267 | 0.333 | 0.296 | 0/27/0 | 1.06 | 0.10 | 1.05 | 36527 |
| all | all | 117 | 38317 | 57 | 33 | 24 | 354 | 0.633 | 0.704 | 0.667 | 9/27/0 | 1.06 | 0.10 | 1.05 | 36534 |

Analyzer-only throughput (FTP segments per second of the `Аналіз` time, from
`evaluation_summary.csv`; not in the `.md`): 60 490 (volume 1 000), 120 700 (10 000), 171 691
(100 000), 159 085 (all). The average number of FTP segments (tshark rows) per dataset is 944, 4 548,
40 663 and 15 385 respectively.

Per-scenario outcome (9 runs each = 3 volumes × 3 seeds):

| Сценарій | Набір | Очікується | Виявлено (кількість запусків) | Збіг | Компрометація (очік./виявл.) |
|---|---|---|---|---|---|
| normal | базовий | — | — ×9 | 9/9 | ні/ні ×9 |
| noisy_legit | базовий | — | — ×9 | 9/9 | ні/ні ×9 |
| bruteforce_fail | базовий | brute_force | brute_force ×9 | 9/9 | ні/ні ×9 |
| bruteforce_success | базовий | brute_force | brute_force ×9 | 9/9 | так/так ×9 |
| spraying | базовий | password_spraying | password_spraying ×9 | 9/9 | ні/ні ×9 |
| low_and_slow | базовий | low_and_slow | low_and_slow ×9 | 9/9 | ні/ні ×9 |
| distributed | базовий | distributed | distributed ×9 | 9/9 | ні/ні ×9 |
| nat_brute_force | складний | brute_force | password_spraying ×6; brute_force ×3 | 3/9 | ні/так ×9 |
| nat_legit_burst | складний | — | password_spraying ×9 | 0/9 | ні/так ×9 |
| spray_slow | складний | password_spraying | low_and_slow ×9 | 0/9 | ні/ні ×9 |
| spray_stealth | складний | password_spraying | — ×9 | 0/9 | ні/ні ×9 |
| single_connection | складний | brute_force | brute_force ×9 | 9/9 | ні/ні ×9 |
| password_rotation | складний | — | distributed ×9 | 0/9 | ні/так ×9 |

How to read it honestly: the thresholds were set while the basic scenarios were built, so the perfect
basic result is not independent evidence. The hard scenarios show where the model's assumptions
break: the unit of detection is the source IP (NAT merges users; a forced password change from many
IPs looks like a distributed attack), and spraying slower than the spray window is reported as
`low_and_slow` or not at all.

### 4.3 Peak memory (measured separately)

`evaluate.py` does not report memory. It was measured with a throw-away script that is **not part of
the repository** (Windows `GetProcessMemoryInfo`, `PeakWorkingSetSize`): tshark was started exactly as
`ftpbf` starts it and polled every 5 ms through its process handle; the analysis then ran in the
measuring process and its peak working set was read. Dataset: `bruteforce_success`, seed 1, one run per
size.

| Background packets | PCAP packets | PCAP size | FTP segments (tshark rows) | Login attempts | tshark peak, MiB | Python process peak, MiB |
|---|---|---|---|---|---|---|
| 1 000 | 3 074 | 0.2 MiB | 1 261 | 196 | 102.2 | 25.6 |
| 10 000 | 12 078 | 0.9 MiB | 4 881 | 503 | 107.8 | 26.2 |
| 100 000 | 102 078 | 7.6 MiB | 41 034 | 3 585 | 164.5 | 31.9 |

The Python figure includes the interpreter and imports: 25.0–25.2 MiB right after the imports, so the
analysis itself added about 0.6, 1.0 and 6.7 MiB. The analyzer keeps only login attempts and per-stream
state, not the packets. The tshark times of this probe (0.34 / 0.50 / 4.21 s) are not comparable with
the benchmark table because of the polling and the pipe reading in Python; use 4.2 for timing.

### 4.4 Other measured results (details in `README.md`)

* Threshold sensitivity (14 one-at-a-time sweeps), baselines (naive 60 s / 1 h, "legacy" first-version
  logic), speed-up against the first pyshark version, retransmission experiment: sections "Results"
  of `README.md`.
* Real tools in an isolated Docker lab (vsftpd + Hydra/Medusa + lftp clients, one run each, thresholds
  untouched), from section "Real data" of `README.md`:

| Run | Attempts counted | Truth | Detector | Compromise (truth / detected) | False alarms |
|---|---|---|---|---|---|
| `hydra_miss` | 1 024 (= `PASS` commands of the attacker) | brute_force | brute_force, high, 4.8 attempts/s | no / no | 0 |
| `hydra_hit` | 33 (31 failed, 2 ok) | brute_force, compromise | brute_force, critical, 4 file commands | yes / yes | 0 |
| `medusa_miss` | 192 | brute_force | brute_force, high | no / no | 0 |
| `spray` | 40 | password_spraying | password_spraying | no / no | 0 |
| `legit_office` | 60 (15 failed) | no attack | nothing | – | 0 |
| `noisy_cron` | 31 (30 failed) | no attack | nothing; 1 alarm suppressed | – | 0 |
| `mixed` | 1 099 (1 024 attacker) | brute_force | brute_force from the attacker only | no / no | 0 |

  Limits: one clean network, three legitimate clients, no NAT or slow attacks; the `slow` lab scenario
  and CICIDS2017 were not run; Medusa made 192 of 1 024 attempts (cause not investigated).

### 4.5 Real console report (compromised brute force)

Command: `python main.py -f bruteforce_success.pcap` on a generated dataset
(`python tests/generate_pcap.py --out ex --volume 1000 --seed 1 --scenario bruteforce_success`).
Complete output of one run, unedited:

```
==============================================================================
                         ЗВІТ ПРО АНАЛІЗ FTP-ТРАФІКУ                          
==============================================================================
    Вхідні дані:                              bruteforce_success.pcap (pcap)
    Порти FTP:                                21
    Проаналізовано FTP-пакетів:               1261
    TCP-потоків:                              92
    Спроб автентифікації:                     196 (невдалих: 160, успішних: 36)
    Відкинуто ретрансмісій TCP:               0 (0 байт)
    Час аналізу, с:                           0.6405
------------------------------------------------------------------------------
[!] Виявлено атаку №1: Брутфорс (швидкий підбір паролів)
    Серйозність:                              КРИТИЧНА
    Джерела атаки:                            203.0.113.50
    Цільовий сервер:                          10.0.0.21:21
    Початок:                                  2023-11-14T23:20:01.015Z
    Кінець:                                   2023-11-14T23:20:56.098Z
    Тривалість, с:                            55.1
    Невдалих спроб входу:                     160
    Спроб/с:                                  2.90
    Медіанний інтервал між спробами, с:       0.28
    Кількість TCP-потоків:                    56
    Унікальних логінів:                       3
    Унікальних хешів паролів:                 160
    Цільові логіни:                           admin, root, ftp
    Скомпрометовано:                          ТАК
    Успішний вхід (230):                      2023-11-14T23:21:00.096Z 203.0.113.50 як 'admin' після 160 невдач
    Файлових команд після входу:              6
      розподіл за командами:                  DELE×1, LIST×1, RETR×3, STOR×1
    Фільтри Wireshark (display filter):
      # увесь FTP-трафік атаки
      ip.addr == 203.0.113.50 && ip.addr == 10.0.0.21 && tcp.port == 21 && frame.time_epoch >= 1700003996.016 && frame.time_epoch <= 1700004065.097
      # лише невдалі входи (530)
      ip.addr == 203.0.113.50 && ip.addr == 10.0.0.21 && tcp.port == 21 && frame.time_epoch >= 1700003996.016 && frame.time_epoch <= 1700004065.097 && ftp.response.code == 530
      # лише успішні входи (230)
      ip.addr == 203.0.113.50 && ip.addr == 10.0.0.21 && tcp.port == 21 && frame.time_epoch >= 1700003996.016 && frame.time_epoch <= 1700004065.097 && ftp.response.code == 230
------------------------------------------------------------------------------
ПІДСУМОК: виявлено атак — 1; зі скомпрометованим обліковим записом — 1.
```

Reading the numbers: the 196 attempts are the 161 attempts of the scenario (160 failures and the
intruder's successful login, see 3.2) and 35 successful logins of the background users; the detection
counts the 160 failures of `203.0.113.50`. "Час аналізу" in PCAP mode includes reading tshark's
output; for the same dataset analysed from an exported TSV it was 0.021 s (separate runs give
slightly different times: 0.6405 s here, 0.4781 s in 4.6).

The suppressed false positive of `noisy_legit` (same command on dataset `noisy_legit`, seed 1, volume
1 000): the last lines of the report of another run; the head of that report shows 66 attempts
(30 failed, 36 successful) and no detection:

```
[+] Атак підбору паролів не виявлено.
[i] Ігноровано (імовірне хибне спрацювання): 192.168.1.250 → 10.0.0.21:21
    Причина:                                  повторення одного й того самого облікового запису
    Невдалих спроб / унікальних облікових даних:30 / 1
    Фільтри Wireshark (display filter):
      # увесь FTP-трафік атаки
      ip.addr == 192.168.1.250 && ip.addr == 10.0.0.21 && tcp.port == 21 && frame.time_epoch >= 1700002995.606 && frame.time_epoch <= 1700003069.704
```

### 4.6 Real JSON report (same dataset, separate run with `--json`)

Passwords are not present; `top_password_hashes` are salted digests, so these values change on every
run (random salt). Key names are English, as in the code.

```json
{
  "tool": "ftpbf",
  "version": "2.0.0",
  "input": {
    "file": "bruteforce_success.pcap",
    "format": "pcap",
    "ports": [
      21
    ]
  },
  "summary": {
    "ftp_events": 1261,
    "tcp_streams": 92,
    "login_attempts": 196,
    "failed_logins": 160,
    "successful_logins": 36,
    "retransmissions_dropped": 0,
    "retransmitted_bytes": 0,
    "analysis_time_s": 0.4781,
    "attacks_detected": 1,
    "compromised": true
  },
  "detections": [
    {
      "attack_type": "brute_force",
      "severity": "critical",
      "server_ip": "10.0.0.21",
      "server_port": 21,
      "sources": [
        "203.0.113.50"
      ],
      "start_time": "2023-11-14T23:20:01.015Z",
      "end_time": "2023-11-14T23:20:56.098Z",
      "duration_s": 55.083,
      "failed_attempts": 160,
      "attempts_per_sec": 2.905,
      "median_inter_attempt_gap_s": 0.284,
      "tcp_streams": 56,
      "unique_users": 3,
      "unique_password_hashes": 160,
      "targeted_users": [
        "admin",
        "root",
        "ftp"
      ],
      "top_password_hashes": [
        {
          "hash": "d94da7f69516",
          "count": 1
        },
        {
          "hash": "1b2689d0036f",
          "count": 1
        },
        {
          "hash": "d7ef9472a34c",
          "count": 1
        }
      ],
      "compromised": true,
      "successful_logins": [
        {
          "time": "2023-11-14T23:21:00.096Z",
          "source_ip": "203.0.113.50",
          "username": "admin",
          "tcp_stream": 72,
          "failures_before": 160,
          "commands_after_login": 6
        }
      ],
      "post_compromise_commands": 6,
      "post_compromise_commands_by_type": {
        "DELE": 1,
        "LIST": 1,
        "RETR": 3,
        "STOR": 1
      },
      "wireshark_filters": {
        "all": "ip.addr == 203.0.113.50 && ip.addr == 10.0.0.21 && tcp.port == 21 && frame.time_epoch >= 1700003996.016 && frame.time_epoch <= 1700004065.097",
        "failed_logins": "ip.addr == 203.0.113.50 && ip.addr == 10.0.0.21 && tcp.port == 21 && frame.time_epoch >= 1700003996.016 && frame.time_epoch <= 1700004065.097 && ftp.response.code == 530",
        "successful_logins": "ip.addr == 203.0.113.50 && ip.addr == 10.0.0.21 && tcp.port == 21 && frame.time_epoch >= 1700003996.016 && frame.time_epoch <= 1700004065.097 && ftp.response.code == 230"
      }
    }
  ],
  "suppressed_false_positives": []
}
```

---

## 5. CLI reference

### 5.1 `python main.py --help` (unedited)

```
usage: ftpbf [-h] (-f FILE | --tsv TSV) [--port PORT[,PORT]] [-o OUTPUT]
             [--json] [--config CONFIG] [--tshark TSHARK]
             [--keep-retransmissions] [--export-tsv PATH] [--version]

FTP brute-force detector (tshark based)

options:
  -h, --help            show this help message and exit
  -f, --file FILE       PCAP/PCAPNG file (analysed through tshark)
  --tsv TSV             pre-exported tshark TSV file ('-' = stdin)
  --port PORT[,PORT]    FTP control port(s); repeatable (default: 21)
  -o, --output OUTPUT   save the JSON report to this file
  --json                print JSON to stdout instead of the console report
  --config CONFIG       JSON file overriding detection thresholds
  --tshark TSHARK       path to the tshark binary
  --keep-retransmissions
                        do not drop TCP retransmitted segments (default: drop
                        them)
  --export-tsv PATH     only run tshark and save the extracted fields to PATH,
                        then exit
  --version             show program's version number and exit
```

Exit codes: 0 on success; 1 on an error (`Помилка: ...` on stderr: tshark missing or failing, file
not readable, invalid config) or when `--export-tsv` is used without `-f`; 2 on an argument error.

### 5.2 Examples (real runs on the generated datasets of 4.5; `ex` = `--volume 1000 --seed 1`)

1. Analyse a PCAP, console report (output in 4.5):

   ```powershell
   python main.py -f bruteforce_success.pcap
   ```

2. Analyse a PCAP and also save the JSON report (spraying dataset; the console report is printed,
   followed by the line below). The detection found: `Password spraying (розпилення паролів)`,
   severity `Висока`, 120 failures, 40 usernames, 3 password digests, not compromised:

   ```powershell
   python main.py -f spraying.pcap -o spraying.json
   ```

   ```
   ПІДСУМОК: виявлено атак — 1; зі скомпрометованим обліковим записом — 0.

   JSON-звіт збережено: spraying.json
   ```

3. Run tshark once, keep the fields, analyse the TSV later with other thresholds:

   ```powershell
   python main.py -f bruteforce_success.pcap --export-tsv fields.tsv
   '{"bf_min_failures": 500, "ls_min_failures": 500}' | Out-File -Encoding ascii strict.json
   python main.py --tsv fields.tsv --config strict.json
   ```

   Output of the first command: `Збережено 1261 рядків у fields.tsv`. With the strict thresholds
   the same traffic gives (head of the report): 196 attempts (160 failed, 36 successful), analysis time
   0.021 s, and `[+] Атак підбору паролів не виявлено.`

Other options: `--json` prints only the JSON to stdout; `--port 21 --port 2121,2222` selects several
FTP ports; `--tshark "C:\Program Files\Wireshark\tshark.exe"` gives the tshark path (the default
Windows install folders and the `FTPBF_TSHARK` variable are also searched); `--keep-retransmissions`
disables the retransmission filter; `python -m ftpbf ...` is equivalent to `python main.py ...`.
Other commands used in this document:

```powershell
python tests\generate_pcap.py --out datasets --volume 10000 --seed 1        # datasets (all 13 scenarios)
python evaluation\evaluate.py --volumes 1000,10000,100000 --repeats 3       # section 4.2
python evaluation\real.py -f lab\captures\hydra_hit.pcap --labels lab\captures\hydra_hit.labels.json
.\lab\run-lab.ps1                                                           # Docker lab, section 4.4
```
