# 🛡️ Linux Security Checker v2.0

**Mini Project – Linux & Shell Programming (Cybersecurity Specialisation)**
**Platform:** Ubuntu / Debian | **Language:** Bash | **Lines of code:** ~600

An automated security-audit and hardening tool for Linux. It scans the system, scores it, explains every problem, **fixes it automatically (with permission)**, and produces a professional HTML dashboard.

---

## 1. Why this project?
Most Linux breaches happen because of *misconfiguration*, not zero-days: root SSH login enabled, no firewall, weak file permissions, unpatched packages. Auditing these manually takes hours. This tool does it in about 5 seconds and tells the administrator exactly what to change.

## 2. What makes it different (key features)
| Feature | Description |
|---|---|
| **14 audit modules, 49+ checks** | Users, passwords, SSH, firewall, ports, files, updates, services, kernel, logs, cron, integrity, hardening |
| **Severity-weighted score** | Every check has an ID and severity (CRITICAL / HIGH / MEDIUM / LOW). Score 0–100 and grade A–F |
| **Interactive menu + CLI flags** | Works like a real security tool |
| **3 report formats** | TXT, JSON (machine-readable), **HTML dashboard** with score ring, category bars, search and filter |
| **Auto-Harden mode** | Applies fixes after your confirmation, keeps `.lsc.bak` backups, re-scans and shows **before → after score** |
| **Dry-run mode** | Shows what *would* change, without changing anything |
| **File Integrity Monitor** | SHA-256 baseline of critical files; detects tampering (like Tripwire/AIDE, simplified) |
| **Attack detection** | Parses auth logs, lists top attacking IPs (SSH brute force) |
| **SUID backdoor detection** | Flags SUID binaries that don't belong to any installed package |
| **Safe by design** | Read-only by default; SSH changes are validated with `sshd -t` and rolled back on error |

## 3. Setup and Run (step by step)
```bash
mkdir ~/linux_security_checker && cd ~/linux_security_checker
# copy linux_security_checker.sh here, then:
chmod +x linux_security_checker.sh

sudo ./linux_security_checker.sh          # interactive menu
sudo ./linux_security_checker.sh -f       # full scan
sudo ./linux_security_checker.sh -k       # quick scan
sudo ./linux_security_checker.sh -b       # create integrity baseline
sudo ./linux_security_checker.sh -x -d -y # auto-harden DRY-RUN (safe preview)
sudo ./linux_security_checker.sh -x       # scan + auto-harden (asks each time)
sudo ./linux_security_checker.sh -f -q    # show only problems
./linux_security_checker.sh -h            # help
```
Reports are saved in `./reports/` as `lsc_<date>.txt / .json / .html`.
Open the dashboard: `xdg-open reports/lsc_*.html` (or double-click it in the file manager).

> If you see `bad interpreter` or `\r: command not found`, the file has Windows line endings. Fix: `sudo apt install dos2unix && dos2unix linux_security_checker.sh`

## 4. Recommended live demo (5 minutes)
1. `sudo ./linux_security_checker.sh -b` – create the integrity baseline.
2. Run a **full scan** from the menu – show the live colour output and the score.
3. Open the **HTML dashboard** in the browser – show the score ring, filters and search.
4. Choose **Scan + AUTO-HARDEN** – apply some fixes (`y`), install `ufw`, `fail2ban`.
5. Show the **Before → After** score improvement.
6. **Tamper demo:** `echo "1.2.3.4 hacker.com" | sudo tee -a /etc/hosts`, re-run the scan. The Integrity Monitor raises a **CRITICAL** alert. Then restore `/etc/hosts`.
7. Open the JSON file to show the output can be fed into other tools (SIEM, dashboards).

## 4a. How the scoring works
```
weight: CRITICAL=20  HIGH=12  MEDIUM=6  LOW=2
PASS earns the full weight, WARN earns half, FAIL earns 0
score = earned_points × 100 / possible_points
Grade: A ≥ 90   B ≥ 80   C ≥ 65   D ≥ 50   F < 50
```
A failed CRITICAL check (e.g. SSH root login) hurts the score 10× more than a failed LOW check, as in real risk assessment.

## 5. Architecture
```
            ┌────────────── main / menu / getopts ──────────────┐
            │                                                   │
      run_scan()  ──►  14 module functions (mod_users, mod_ssh …)
            │                    │
            │             pass() / warn() / fail()
            │                    │
            │             rec()  → stores ID, category, severity,
            │                      status, message, fix in arrays
            ▼
        summary()  ──►  score, grade, top risks
            │
   ┌────────┼─────────┬───────────┐
   ▼        ▼         ▼           ▼
  TXT      JSON      HTML      do_fix() → backups → re-scan → before/after
```

## 6. Linux & Shell concepts demonstrated
- **Bash:** functions, indexed and associative arrays, `case`, loops, here-documents, parameter expansion (`${var#pat}`, `${var,,}`), `getopts`, arithmetic `(( ))`, bitwise operators, `eval`, traps of exit status, process substitution
- **Text processing:** `grep`, `awk`, `sed`, `cut`, `sort`, `uniq`, `tr`, `head`
- **Files & permissions:** `stat`, `chmod`, `find -perm / -nouser`, SUID/SGID, sticky bit, umask
- **Users & auth:** `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/sudoers`, PAM, `/etc/login.defs`
- **Networking:** `ss`, ports, `ufw`, `iptables`
- **System:** `systemctl`, `sysctl`, `apt`, `dpkg`, `journalctl`, `/var/log/auth.log`
- **Cryptography:** SHA-256 hashing (`sha256sum`) for integrity
- **Output:** ANSI colours, progress bars, HTML + CSS + JavaScript generated from Bash, JSON generation

## 7. Security & ethics notes
- The default mode is **read-only**; nothing changes unless you choose Auto-Harden.
- Run it **only on systems you own or are authorised to audit.**
- Auto-harden takes backups (`*.lsc.bak`) and avoids risky changes (it will not disable SSH password login automatically, since that can lock you out).

## 8. Possible viva questions (with short answers)
| Question | Answer |
|---|---|
| Why is `/etc/shadow` 640? | It stores password hashes; only root and group `shadow` may read it |
| What is SUID? | A file permission (`4000`) that runs the program with the owner's privileges; attackers abuse unexpected SUID files |
| Why is `PermitRootLogin no` important? | Prevents direct brute-force attacks on the root account |
| What is the sticky bit? | On a world-writable dir like `/tmp`, users can delete only their own files |
| How does the integrity monitor work? | Saves SHA-256 hashes of critical files; later `sha256sum -c` detects any change |
| What does `sysctl randomize_va_space=2` do? | Enables full ASLR, making memory-exploits harder |
| How is the permission comparison done? | `(( (8#$actual & ~8#$max) == 0 ))` checks that no extra permission bits are set |
| Why write fixes into `sshd_config.d/00-…`? | sshd uses the first value found, so our drop-in overrides later files such as cloud-init |
| Why validate with `sshd -t`? | To avoid a broken config locking you out of SSH |

## 9. Limitations & future scope
- Ubuntu/Debian only (uses `apt`, `dpkg`)
- Integrity baseline covers 10 critical files (can be extended)
- Future work: CIS-benchmark mapping, e-mail/Telegram alerts, systemd timer for daily scans, Docker/container checks, rootkit detection, comparison of two reports, web UI

## 10. Conclusion
The project automates security auditing, risk scoring, remediation and reporting using only native Linux tools and Bash, demonstrating practical skills in system administration, shell scripting and cybersecurity hardening.

## 11. References
- CIS Ubuntu Linux Benchmark • Ubuntu Server Security Guide • Lynis (open-source auditing tool)
- `man sshd_config`, `man sysctl`, `man login.defs`, `man find`, `man sha256sum`
