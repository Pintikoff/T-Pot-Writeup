# T-Pot Cowrie Log Analysis: MITRE ATT&CK Mapping

**Period:** 28 Nov – 8 Dec 2026
**Sensor:** T-Pot honeypot (Cowrie SSH/Telnet), Oracle Cloud VPS
**Data:** three Kibana Discover exports
- Commands: 10,000 `cowrie.command.input` rows, 28 Nov – 8 Dec (a second command export with 9,483 rows is a subset of this one)
- Logins and downloads: 10,000 `cowrie.login.*` and `cowrie.session.file_download` rows, 5 Dec 19:32 – 8 Dec 21:46 UTC

<img width="1917" height="987" alt="TPot_Input" src="https://github.com/user-attachments/assets/8f28207e-96c6-4160-bcf5-032c5f752244" />

---

## Summary

The honeypot was hit almost entirely by automated IoT botnets and pre-compromise scanners. Nobody behaved like a human operator. The 10,000 command rows cover 670 sessions from 244 source IPs. They map to **27 MITRE ATT&CK techniques across 10 tactics**.

- **Mirai-family bots dominate.** 99 IPs ran BusyBox checks and the classic `enable / system / shell / sh` telnet escape sequence before trying to drop ARM, MIPS and x86 payloads.
- **Default credentials were the way in (T1078.001, confirmed).** In 3 days there were 9,643 failed and 352 successful logins. The top successful pairs were `admin / admin` (115), `0 / 0` (54) and `root / 123456` (23). Many pairs are known IoT and ISP router defaults.
- **Cowrie captured 4 payloads.** These are `kla.sh`, `Linux64`, `install.sh` and `install_tm.sh`, each tied to a session in the command log.
- **Two binaries were rebuilt from the log.** Attackers pushed them in hex through `echo -ne`. One is an ARM downloader with the string `Nubila-iot-Malware` and a C2 at `5.175.221.19:9982`. The other is a UPX-packed MIPS ELF.
- **One real persistence attempt.** 144.22.238.238 planted an SSH key, locked it with `chattr +ai`, and installed scripts into a hidden `/usr/lib/.sysd-scan` folder.
- **Honeypot detection is common.** 19 IPs in five /24 ranges ran 99 sessions of scripted shell tests. Cowrie failed some of them (it logged `$((3+4))` as `(3+4`), so these scanners can likely tell it is a honeypot.

> **Scope note:** the command export and the login export each have exactly 10,000 rows, the default Kibana Discover export limit. The login export only reaches back to 5 Dec for that reason, and the real volume is larger.

---

## Attack campaigns

Seven distinct patterns account for almost all activity. Counts are rows in the command export.

| # | Campaign | Source IPs | Sessions | What it does |
|---|---|---|---|---|
| 1 | Mirai-family telnet/SSH bots | 99 IPs (e.g. 110.38.12.110, 222.139.12.136) | 173 | Escape a router CLI with `enable`, `system`, `shell`, `sh`, `linuxshell`. Touch `/var/run/.x`, `/tmp/.x` etc. to find a writable dir. Print a random marker via `/bin/busybox echo -e '\x..'` or call a fake applet (`/bin/busybox KONHK`) to confirm real BusyBox. |
| 2 | Echo-loader binary drops | 108.165.95.36, 36.35.166.187 | 3 | Rebuild an ELF on disk with thousands of `echo -ne "\x.." >> file` lines, then `chmod 777` and run it. Used when wget/curl are missing. |
| 3 | Downloader scripts | 213.193.244.210, 160.119.66.206, 106.105.83.36, 45.144.52.239, 85.112.90.171, 49.231.237.184, 182.176.81.49, 154.219.116.232 | ~20 | `cd /tmp`, then `wget` → `busybox wget` → `curl` → `tftp` fallback chain. Payloads: `kla.sh`, `dl.sh`, `i586`, `upnpsetup`, `Linux64`, `smhfatty.sh`. Arch passed in the URL (`k.php?a=mips`). |
| 4 | Shell capability fingerprinting | 19 IPs in 92.118.39.0/24, 195.178.110.0/24, 2.57.122.0/24, 80.94.92.0/24, 193.32.162.84 | 99 | Scripted tests tagged `check_<md5>`: echo, printf, positional args, shell functions, `$$`, `$((a*b+c))`. Wrong answers reveal an emulated shell. |
| 5 | SSH key persistence + hidden installer | 144.22.238.238 | 1 | Writes an ed25519 key to `authorized_keys`, makes it immutable with `chattr +ai`. Pulls `install.sh` and `install_tm.sh` from `del.sou.pp.ua` into `/usr/lib/.sysd-scan`. Installs Python 3, pipes `/tmp/bendi.py` into it, deletes it. |
| 6 | Outbound SSH scanner | 115.190.62.199 | 1 | Runs a binary named `sshd` from a hidden numeric folder with `nohup`, against 51 external IPs. Likely uses the host to brute-force others. |
| 7 | Targeted recon / stealer probes | 7 IPs (e.g. 95.220.210.211, 59.22.201.143) | 9 | Same script each time: `ps \| grep [Mm]iner`, list Telegram Desktop `tdata`, look for GSM/SMS modems, `locate D877F783D5D3EF8Cs` (a Telegram session file name), MikroTik `/ip cloud print`. |

**108.165.95.36** is the busiest single source (2,881 rows). Besides the ARM drop it ran a honeypot check: `cat /proc/self/{cmdline,mounts,environ,status}`, `/proc/self/net/*`, `ps aux | wc -l`. It also ran a competitor-killer loop: `kill -9` on every process whose memory map has no `.so` libraries, typical of rival statically linked bots. Then it wiped `/tmp` and fetched `smhfatty.sh` from its C2.

**Noise:** rows like `g & k | zpkfq` and `zalee` (43 each, Korean IP ranges) look like broken telnet negotiation bytes, not commands. HTTP header lines (`User-Agent: python-requests/2.6.0`) are web scanners that hit the SSH/telnet port.

---

## MITRE ATT&CK mapping

Every technique below is backed by log evidence, except the outbound part of T1110.001 (*inferred*) and T1498 (*likely goal*). Tactics follow the Enterprise matrix order.

| Tactic | Technique | Evidence | Campaign |
|---|---|---|---|
| Initial Access | T1133 External Remote Services | All sessions arrive over the exposed SSH/telnet services | All |
| Initial Access | **T1078.001 Default Accounts (confirmed)** | 352 `cowrie.login.success` events with default pairs such as `admin / admin`, `root / vizxv`, `root / hi3518`, `CMCCAdmin / aDm8H%MdA`; 150 of these sessions then ran commands | 1, 3, 4 |
| Execution | T1059.004 Unix Shell | `sh`, `sh -c '...'`, `sh kla.sh telnet`, `bash /tmp/install.sh`, `./Linux64` | All |
| Execution | T1059.006 Python | `cat /tmp/bendi.py \| python3 -` | 5 |
| Persistence | T1098.004 SSH Authorized Keys | `echo "ssh-ed25519 AAAA..." > ~/.ssh/authorized_keys` | 5 |
| Privilege Escalation | T1548.003 Sudo and Sudo Caching | `sudo ./upnpsetup`, `sudo pkill upnpsetup` | 3 |
| Defense Evasion | T1222.002 Linux File and Directory Permissions Modification | `chattr -ia` / `chattr +ai authorized_keys`, `chmod 777` on payloads | 2, 3, 5 |
| Defense Evasion | T1564.001 Hidden Files and Directories | `/usr/lib/.sysd-scan`, `./.2210422998656110449/sshd`, `/tmp/.z551386`, `/dev/shm/.x` | 1, 5, 6 |
| Defense Evasion | T1036.005 Match Legitimate Name or Location | Malware named `sshd`, `upnpsetup`, `update.armv5l`, folder `.sysd-scan` | 2, 3, 5, 6 |
| Defense Evasion | T1070.004 File Deletion | `rm -f /tmp/install.sh`, `rm -f /tmp/bendi.py`, `rm ./upnpsetup`, `cd /tmp; rm -rf *` | 2, 3, 5 |
| Defense Evasion | T1027.002 Software Packing | MIPS sample `catzhhlx` is UPX-packed (`UPX!` marker, entropy 7.7 bits/byte) | 2 |
| Defense Evasion | T1140 Deobfuscate/Decode Files or Information | Binaries delivered as `\x..` hex and decoded by `echo -ne` on the host | 2 |
| Defense Evasion | T1497.001 Virtualization/Sandbox Evasion: System Checks | `check_<md5>` shell tests, `/bin/busybox not_a_real_applet_xyz`, `/proc/self/*` reads, `echo $((6*7))` | 1, 2, 4 |
| Credential Access | T1110.001 Password Guessing | Inbound: 9,643 failed logins, 2,702 distinct username/password pairs in 3 days. Outbound (*inferred*): hidden `sshd` binary launched against 51 outside IPs | All, 6 |
| Discovery | T1082 System Information Discovery | `uname -s -v -n -r -m` (155 rows), `cat /proc/cpuinfo`, `. /etc/os-release`, `free -m` | All |
| Discovery | T1033 System Owner/User Discovery | `id`, `id -un`, `id -u` | 2, 3 |
| Discovery | T1057 Process Discovery | `ps -ef \| grep '[Mm]iner'`, loop over `/proc/[0-9]*/maps` | 2, 7 |
| Discovery | T1083 File and Directory Discovery | `cat /proc/mounts`, writable-dir test `>/tmp/.x && cd /tmp`, `ls -la ~/.local/share/TelegramDesktop/tdata`, `locate` | 1, 7 |
| Discovery | T1016 System Network Configuration Discovery | `ifconfig`, MikroTik `/ip cloud print` | 2, 7 |
| Discovery | T1049 System Network Connections Discovery | `cat /proc/net/tcp`, `/proc/self/net/{tcp,udp,unix,raw}` | 2 |
| Discovery | T1124 System Time Discovery | `date` | 2 |
| Collection | T1005 Data from Local System | Looks for Telegram session data and SMS spool/modem files (`/var/spool/sms/*`, `/dev/ttyGSM*`) | 7 |
| Command and Control | T1105 Ingress Tool Transfer | `wget`, `curl`, `busybox wget`, `tftp -g`, `scp -t /tmp/kqanJAI7`, echo-loader; 4 files captured in `cowrie.session.file_download` events | 2, 3, 5 |
| Command and Control | T1071.001 Web Protocols | Payloads over HTTP; ARM downloader builds `GET /%s HTTP/1.0` | 2, 3 |
| Command and Control | T1571 Non-Standard Port | C2 on `5.175.221.19:9982`, payload on `204.141.236.157:8080` | 2, 3 |
| Impact | T1496 Resource Hijacking | Checks for running miners; host enlisted as a bot node and as an SSH scanner | 6, 7 |
| Impact | T1498 Network Denial of Service (*likely goal*) | Mirai-family and Nubila bots are DDoS botnets; no attack traffic was seen here | 1, 2 |

The competitor-killer loop (`kill -9` on library-less processes) has no exact ATT&CK technique. It is bot-vs-bot eviction, so it is covered here only by T1057.

---

## Credentials used

The login export covers 5–8 Dec only (export cap). In that window bots tried 2,702 distinct username/password pairs. 88 of them were accepted by Cowrie, giving 352 successful logins across 352 sessions.

**Most frequent successful pairs**

| Username / password | Successful logins | Notes |
|---|---|---|
| `admin / admin` | 115 | Generic router/camera default |
| `0 / 0` | 54 | Bot sends `0` as both fields |
| `root / 123456` | 23 | Used by fingerprinting scanners (campaign 4) and Mirai bots |
| `root / 1234` | 9 | |
| `root / root` | 7 | Seen in Mirai-family sessions |
| `user / 1234` | 7 | |
| `*1 / $4` | 6 | Odd pair, possibly a bot template bug |
| `root / 123123` | 5 | |

**IoT and ISP router defaults seen in successful Mirai-family sessions:** `root / vizxv` (on the original Mirai credential list), `root / hi3518` (HiSilicon camera chip), `root / gpon`, `root / hg2x0`, `root / TeleCom_1234`, `CUAdmin / CUAdmin`, `CMCCAdmin / aDm8H%MdA`, `root / default`. These target cheap cameras, DVRs and fibre routers, which fits campaigns 1 and 3.

**Most tried overall (failed + successful):** usernames `root` (3,189 failed), `admin` (1,056), `ubuntu` (306), `user`, `test`, `deploy`. Top failed passwords: `123456` (513), `admin` (404), `1234` (211), `123` (208), `12345678` (124). The username `claude` was tried 54 times, so bots now also guess accounts named after AI tools.

**How the logins link to campaigns**

| Campaign | Session | Login used |
|---|---|---|
| 3 – `kla.sh` downloader | 7448d8a8508b (213.193.244.210) | `admin / (blank)` |
| 3 – `Linux64` push | fdff95ec6e88 (154.219.116.232) | `CMCCAdmin / aDm8H%MdA` (China Mobile router default) |
| 5 – SSH key persistence | 5ac3880de1c6 (144.22.238.238) | `root / LeitboGi0ro` (not a common default) |

Five "logins" have HTTP header lines as the username (`User-Agent: Mozilla/5.0 ...`). These are web scanners talking HTTP to the telnet port, and Cowrie reads their lines as credentials.

Note: in a honeypot, a successful login means Cowrie's user database accepted the pair. It shows which credentials the attackers tried, not which ones would work on a real device.

---

## Files Cowrie captured

Cowrie saved 4 unique files (5 download events). They sit on the sensor under `/home/cowrie/cowrie/dl/<sha256>`.

| Time (UTC) | URL | SHA-256 | Session / source |
|---|---|---|---|
| 7 Dec 08:53:21 | `https://del.sou.pp.ua/install_tm.sh` | `f62f2aa67f92c530178b0e39b16596fc9810aeda7ccee093d8433e15c7f3abce` | 5ac3880de1c6 / 144.22.238.238 |
| 7 Dec 08:53:20 | `https://del.sou.pp.ua/install.sh` | `f04343dea19a7571b3a7bb3e523b9d32d8e50d58201e60e7770e4a72648fbe64` | 5ac3880de1c6 / 144.22.238.238 |
| 6 Dec 20:21:22 | `http://154.219.116.232/Linux64` | `99ba7049ce11d496756a94b5b3754f85d68bde16d976d585667d5a25e9d6e21b` | fdff95ec6e88 / 154.219.116.232 |
| 5 Dec 21:42:08 | `http://85.121.148.131/bins/kla.sh` (fetched twice) | `e822f5ecc9c6ca5e8bce8a3d97cfbddd65fe4ed05488e27f9390903163364524` | 7448d8a8508b / 213.193.244.210 |

The two `del.sou.pp.ua` scripts are the most useful to read next. They should show what `install_tm.sh` actually installs into `/usr/lib/.sysd-scan`.

---

## Malware rebuilt from the log

Both echo-loader drops were reassembled byte for byte by replaying the `echo -ne` lines in time order (`>` starts the file, `>>` appends). Both files are complete ELF executables.

| File | Source IP | Size | Type | SHA-256 |
|---|---|---|---|---|
| `update.armv5l` | 108.165.95.36 (2 sessions, identical file) | 45,032 bytes | ELF 32-bit LSB, ARM, static, not stripped | `401229ebbb64a258d5db2b67afdbb5f32f0d77e3e3b8a4becb924b5c789ef73d` |
| `catzhhlx` | 36.35.166.187 | 42,240 bytes | ELF 32-bit MSB, MIPS-I, static, UPX-packed | `849284faa6da42e039a60e0dbf37736221a8bebc38c671575b48b1e4db41d8e9` |

**update.armv5l is a small stage-1 downloader.** Its strings show a hard-coded C2 `5.175.221.19:9982`, an HTTP request template `GET /%s HTTP/1.0`, the tag `Nubila-iot-Malware`, and a list of stage-2 names per CPU: `deathstarx86_64`, `deathstarmips`, `deathstararmv7l` and eight more. It writes to `/var/tmp` or `/dev/shm`. The attacker ran it as `./update.armv5l telnet`, a typical Mirai-style infection tag.

**catzhhlx needs unpacking first.** `upx -d` should restore it if the UPX headers are intact; bots often tamper with them to block that. The same session ran `passwd` and `cat /bin/ls|more`, which looks like a check that the shell is real before the drop.

---

## Indicators of compromise

Payload hosts and C2 are the highest-value indicators. Scanner source IPs rotate fast and age quickly.

| Type | Indicator | Context |
|---|---|---|
| C2 / payload | `5.175.221.19:9982` | Nubila downloader C2; serves `smhfatty.sh` |
| URL | `http://85.121.148.131/bins/kla.sh` | Mirai-style loader script |
| URL | `http://160.119.66.206/bins/kla.sh` | Same script, second host (also a source IP) |
| URL | `http://43.254.30.204/k.php?a=<arch>,<id>` | Saved as `upnpsetup`; per-arch payload |
| URL | `http://204.141.236.157:8080/i586` | x86 bot, run with `telnet` tag |
| URL | `http://154.219.116.232/Linux64` | Same IP is the attacker; marker `23BP_PUSH_OK` |
| Domain | `dl.atlas101.us.kg` | `dl.sh` via wget, curl, busybox and tftp |
| Domain | `del.sou.pp.ua` | `install.sh`, `install_tm.sh` |
| SSH key | `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHQGOxKK322AbGwPqefUy1MUBZTBJQF9brNg2ZoNy/66` | Backdoor key from 144.22.238.238 |
| Path | `/usr/lib/.sysd-scan/`, `/tmp/bendi.py`, `/tmp/kqanJAI7`, `./.2210422998656110449/sshd` | Dropped or hidden files |
| SHA-256 | `401229ebbb64a258d5db2b67afdbb5f32f0d77e3e3b8a4becb924b5c789ef73d` | `update.armv5l` (ARM) |
| SHA-256 | `849284faa6da42e039a60e0dbf37736221a8bebc38c671575b48b1e4db41d8e9` | `catzhhlx` (MIPS, UPX) |
| SHA-256 | `e822f5ecc9c6ca5e8bce8a3d97cfbddd65fe4ed05488e27f9390903163364524` | `kla.sh` (captured) |
| SHA-256 | `99ba7049ce11d496756a94b5b3754f85d68bde16d976d585667d5a25e9d6e21b` | `Linux64` (captured) |
| SHA-256 | `f04343dea19a7571b3a7bb3e523b9d32d8e50d58201e60e7770e4a72648fbe64` | `install.sh` (captured) |
| SHA-256 | `f62f2aa67f92c530178b0e39b16596fc9810aeda7ccee093d8433e15c7f3abce` | `install_tm.sh` (captured) |

Top source IPs by command rows: 108.165.95.36 (2,881), 36.35.166.187 (673), 92.118.39.77 (504), 195.178.110.232 (504), 195.178.110.217 (462), 2.57.122.150 (378), 80.94.92.234 (321).

---

## Next steps

- [x] Export `cowrie.login.*` and `cowrie.session.file_download` to confirm T1078.001 and collect saved payloads.
- [ ] Re-export logins for 28 Nov – 5 Dec (one export per day) to cover the whole period.
- [ ] Copy the 4 captured files out of `/home/cowrie/cowrie/dl/` (on the T-Pot host usually `~/tpotce/data/cowrie/downloads/`) and read `install.sh` and `install_tm.sh` in a VM.
- [ ] Run `upx -d` on `catzhhlx` in an isolated VM, then compare strings with `update.armv5l`.
- [ ] Look up both SHA-256 hashes and the C2 `5.175.221.19` on VirusTotal, MalwareBazaar and AbuseIPDB.
- [ ] Consider tweaking Cowrie so `$((...))` arithmetic works. That would make campaign 4's honeypot check fail and could pull in more second-stage activity.
