#!/usr/bin/env bash
# ============================================================================
#   LINUX SECURITY CHECKER  v2.0
#   Mini Project : Linux & Shell Programming (Cybersecurity Specialisation)
#   Platform     : Ubuntu / Debian            Language : Bash
# ----------------------------------------------------------------------------
#   Features
#     * 14 audit modules, 60+ individual checks, each with an ID + severity
#     * Severity-weighted security score (0-100) and letter grade
#     * Interactive menu  +  command line options
#     * Reports : TXT  +  JSON  +  HTML dashboard (open in any browser)
#     * AUTO-HARDEN mode : applies fixes with confirmation, re-scans, and
#                          shows the BEFORE -> AFTER score
#     * File Integrity Monitor (SHA-256 baseline of critical config files)
#     * Detects SSH brute-force attackers, risky ports, SUID backdoors, etc.
#   Usage : sudo ./linux_security_checker.sh          (menu)
#           sudo ./linux_security_checker.sh -f       (full scan)
#           sudo ./linux_security_checker.sh -x       (scan + auto-harden)
#           ./linux_security_checker.sh -h            (help)
# ============================================================================

VERSION="2.0"
OUTDIR="./reports"
MODE="full"; FIX=0; DRY=0; QUIET=0; ASSUME_YES=0; MENU=1; DO_BASELINE=0

if [[ $EUID -eq 0 ]]; then BASEDIR="/var/lib/linux_sec_checker"; else BASEDIR="$HOME/.linux_sec_checker"; fi
BASEFILE="$BASEDIR/baseline.sha256"

# ----------------------------------------------------------------- colours --
if [[ -t 1 ]]; then
    RED=$'\e[31m'; GREEN=$'\e[32m'; YELLOW=$'\e[33m'; BLUE=$'\e[34m'
    MAGENTA=$'\e[35m'; CYAN=$'\e[36m'; BOLD=$'\e[1m'; DIM=$'\e[2m'; RESET=$'\e[0m'
else
    RED=""; GREEN=""; YELLOW=""; BLUE=""; MAGENTA=""; CYAN=""; BOLD=""; DIM=""; RESET=""
fi

# Severity weights (doubled so that WARN = half weight is always an integer)
declare -A WEIGHT=([CRITICAL]=20 [HIGH]=12 [MEDIUM]=6 [LOW]=2)

# ------------------------------------------------------------ state / reset --
reset_state() {
    R_ID=(); R_CAT=(); R_SEV=(); R_ST=(); R_MSG=(); R_FIX=()
    PASS=0; WARN=0; FAIL=0; EARN=0; POSS=0; MOD_N=0; FIXED=0
    CAT_ORDER=()
    unset CP CT SEVOPEN
    declare -gA CP CT SEVOPEN
    PORTS_LIST=""; TOP_IPS=""; SCORE=0
}
reset_state
BEFORE_SCORE=""

# ----------------------------------------------------------------- output ----
strip()    { sed 's/\x1b\[[0-9;]*m//g'; }
emit_raw() { printf '%b\n' "$1"; [[ -n $TXT ]] && printf '%b\n' "$1" | strip >> "$TXT"; }

bar() {   # bar <percent> <width>
    local pct=$1 w=${2:-20} f e i out=""
    f=$((pct * w / 100)); e=$((w - f))
    for ((i=0;i<f;i++)); do out+="█"; done
    for ((i=0;i<e;i++)); do out+="░"; done
    printf '%s' "$out"
}

banner() {
    clear 2>/dev/null
    echo "${CYAN}${BOLD}"
    cat <<'ART'
   _     ___ _   _ _   _ __  __   ____  _____ ____ _   _ ____  ___ _______   __
  | |   |_ _| \ | | | | |\ \/ /  / ___|| ____/ ___| | | |  _ \|_ _|_   _\ \ / /
  | |    | ||  \| | | | | \  /   \___ \|  _|| |   | | | | |_) || |  | |  \ V /
  | |___ | || |\  | |_| | /  \    ___) | |__| |___| |_| |  _ < | |  | |   | |
  |_____|___|_| \_|\___/ /_/\_\  |____/|_____\____|\___/|_| \_\___| |_|   |_|
              ____ _   _ _____ ____ _  _______ ____
             / ___| | | | ____/ ___| |/ / ____|  _ \
            | |   | |_| |  _|| |   | ' /|  _| | |_) |
            | |___|  _  | |__| |___| . \| |___|  _ <
             \____|_| |_|_____\____|_|\_\_____|_| \_\
ART
    echo "${RESET}${DIM}        Audit  •  Score  •  Report  •  Harden          v$VERSION${RESET}"
    echo
}

show_result() {  # id sev status msg fix
    local id=$1 sev=$2 st=$3 msg=$4 fix=$5 c line
    case $st in PASS) c=$GREEN;; WARN) c=$YELLOW;; FAIL) c=$RED;; esac
    line=$(printf "  [%s%-4s%s] %-7s %s%-8s%s %s" "$c" "$st" "$RESET" "$id" "$DIM" "$sev" "$RESET" "$msg")
    [[ -n $TXT ]] && printf '%s\n' "$line" | strip >> "$TXT"
    if [[ $QUIET -eq 1 && $st == PASS ]]; then return; fi
    printf '%s\n' "$line"
    if [[ -n $fix && $st != PASS ]]; then
        local ftxt="${fix#\# }"
        [[ $fix == \#* ]] && ftxt="(manual) $ftxt"
        printf '%s\n' "             ${DIM}↳ fix: $ftxt${RESET}"
        [[ -n $TXT ]] && printf '%s\n' "             -> fix: $ftxt" >> "$TXT"
    fi
}

rec() {  # id sev status msg fix
    local id=$1 sev=$2 st=$3 msg=$4 fix=$5 w=${WEIGHT[$2]}
    R_ID+=("$id"); R_CAT+=("$CAT"); R_SEV+=("$sev"); R_ST+=("$st"); R_MSG+=("$msg"); R_FIX+=("$fix")
    POSS=$((POSS + w))
    if [[ -z ${CT[$CAT]+x} ]]; then CAT_ORDER+=("$CAT"); CT[$CAT]=0; CP[$CAT]=0; fi
    CT[$CAT]=$((CT[$CAT] + 1))
    case $st in
        PASS) EARN=$((EARN + w));     PASS=$((PASS + 1)); CP[$CAT]=$((CP[$CAT] + 1)) ;;
        WARN) EARN=$((EARN + w / 2)); WARN=$((WARN + 1)) ;;
        FAIL) FAIL=$((FAIL + 1)) ;;
    esac
    show_result "$id" "$sev" "$st" "$msg" "$fix"
}
pass() { rec "$1" "$2" PASS "$3" ""; }          # id sev msg
warn() { rec "$1" "$2" WARN "$3" "$4"; }        # id sev msg fix
fail() { rec "$1" "$2" FAIL "$3" "$4"; }        # id sev msg fix

mod_start() {  # category title
    MOD_N=$((MOD_N + 1)); CAT=$1
    local pct=$((MOD_N * 100 / ${#MODS[@]}))
    emit_raw "\n${BOLD}${CYAN}▶ [$MOD_N/${#MODS[@]}] $2${RESET}  ${DIM}$(bar $pct 15) ${pct}%${RESET}"
}

# --------------------------------------------------------------- helpers -----
is_root() { [[ $EUID -eq 0 ]]; }

ssh_value() {
    local key="$1" val=""
    if command -v sshd >/dev/null 2>&1 && is_root; then
        val=$(sshd -T 2>/dev/null | awk -v k="${key,,}" '$1==k{print $2; exit}')
    fi
    if [[ -z $val && -f /etc/ssh/sshd_config ]]; then
        val=$(grep -iE "^\s*$key\s+" /etc/ssh/sshd_config | tail -1 | awk '{print $2}')
    fi
    echo "$val"
}

check_perm() {  # id sev file max
    local id=$1 sev=$2 file=$3 max=$4
    [[ -e $file ]] || return
    local actual; actual=$(stat -c "%a" "$file")
    if (( (8#$actual & ~8#$max) == 0 )); then
        pass "$id" "$sev" "$file permission is $actual (max allowed $max)"
    else
        fail "$id" "$sev" "$file permission is $actual (should be $max or stricter)" "chmod $max $file"
    fi
}

# ---- fix helper functions (used by auto-harden mode) -----------------------
ssh_set() {  # key value  -> writes a drop-in that is read BEFORE other files
    local k=$1 v=$2 main=/etc/ssh/sshd_config
    cp -n "$main" "$main.lsc.bak" 2>/dev/null
    if grep -qE '^\s*Include' "$main" 2>/dev/null; then
        mkdir -p /etc/ssh/sshd_config.d
        local d=/etc/ssh/sshd_config.d/00-lsc-hardening.conf
        sed -i "/^$k /d" "$d" 2>/dev/null; echo "$k $v" >> "$d"
        if ! sshd -t 2>/dev/null; then sed -i "/^$k /d" "$d"; return 1; fi
    else
        if grep -qiE "^\s*#?\s*$k\s" "$main"; then sed -i -E "s/^\s*#?\s*$k\s+.*/$k $v/I" "$main"
        else sed -i "1i $k $v" "$main"; fi
        if ! sshd -t 2>/dev/null; then cp "$main.lsc.bak" "$main"; return 1; fi
    fi
    systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
}
set_logindefs() {  # key value
    local k=$1 v=$2 f=/etc/login.defs
    cp -n "$f" "$f.lsc.bak" 2>/dev/null
    if grep -qE "^$k\s" "$f"; then sed -i -E "s/^$k\s+.*/$k\t$v/" "$f"; else printf '%s\t%s\n' "$k" "$v" >> "$f"; fi
}
set_sysctl() {  # key value
    sysctl -w "$1=$2" >/dev/null && echo "$1 = $2" >> /etc/sysctl.d/99-lsc-hardening.conf
}
INTEG_FILES=(/etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/sudoers /etc/ssh/sshd_config /etc/hosts /etc/fstab /etc/crontab /etc/login.defs)
create_baseline() {
    mkdir -p "$BASEDIR"; chmod 700 "$BASEDIR"; : > "$BASEFILE"
    local f n=0
    for f in "${INTEG_FILES[@]}"; do [[ -r $f ]] && { sha256sum "$f" >> "$BASEFILE"; n=$((n+1)); }; done
    chmod 600 "$BASEFILE"
    echo "Baseline of $n files saved to $BASEFILE"
}

# ============================================================== MODULES =======
mod_system() {
    mod_start System "System Information"
    HOST=$(hostname); ARCH=$(uname -m); KERNEL=$(uname -r)
    OSNAME=$( . /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-Linux}")
    UPTIME=$(uptime -p 2>/dev/null)
    MEM=$(free -h 2>/dev/null | awk '/Mem:/{print $3" / "$2}')
    DISK=$(df -h / 2>/dev/null | awk 'NR==2{print $3" / "$2" ("$5")"}')
    emit_raw "  Host   : $HOST          OS     : $OSNAME"
    emit_raw "  Kernel : $KERNEL     Arch   : $ARCH"
    emit_raw "  Uptime : $UPTIME     Memory : $MEM     Disk(/) : $DISK"
    if is_root; then pass SYS-01 LOW "Running as root - full audit possible"
    else warn SYS-01 MEDIUM "Not running as root - several checks are limited" "# Run with: sudo $0"; fi
    local used; used=$(df --output=pcent / 2>/dev/null | tail -1 | tr -dc '0-9')
    if [[ -n $used && $used -ge 90 ]]; then warn SYS-02 LOW "Root disk is ${used}% full (logs may stop)" "# Free disk space"
    else pass SYS-02 LOW "Root disk usage is healthy (${used:-?}%)"; fi
}

mod_users() {
    mod_start Users "User Account Security"
    local r; r=$(awk -F: '$3==0{print $1}' /etc/passwd)
    if [[ $r == "root" ]]; then pass USR-01 CRITICAL "Only 'root' has UID 0"
    else fail USR-01 CRITICAL "Extra accounts with UID 0: $(echo $r)" "# Remove/modify the extra UID 0 accounts"; fi

    if [[ -r /etc/shadow ]]; then
        local e; e=$(awk -F: '($2==""){print $1}' /etc/shadow)
        if [[ -z $e ]]; then pass USR-02 CRITICAL "No accounts with empty passwords"
        else fail USR-02 CRITICAL "Accounts with EMPTY password: $(echo $e)" "passwd -l $(echo $e | awk '{print $1}')"; fi
        local rs; rs=$(awk -F: '$1=="root"{print $2}' /etc/shadow)
        if [[ $rs == '!'* || $rs == '*' ]]; then pass USR-03 MEDIUM "Root password login is locked (use sudo)"
        else warn USR-03 MEDIUM "Root account has a usable password" "passwd -l root"; fi
    else
        warn USR-02 CRITICAL "Cannot read /etc/shadow (need root)" "# Run with sudo"
    fi

    local d; d=$(cut -d: -f3 /etc/passwd | sort | uniq -d)
    if [[ -z $d ]]; then pass USR-04 MEDIUM "No duplicate UIDs"; else fail USR-04 MEDIUM "Duplicate UIDs: $d" "# Fix /etc/passwd"; fi

    local sysl; sysl=$(awk -F: '$3<1000 && $1!="root" && $7 !~ /(nologin|false|sync|shutdown|halt)$/ {print $1}' /etc/passwd | tr '\n' ' ')
    if [[ -z $sysl ]]; then pass USR-05 MEDIUM "No system accounts have an interactive shell"
    else warn USR-05 MEDIUM "System accounts with login shell: $sysl" "# usermod -s /usr/sbin/nologin <user>"; fi

    local sg; sg=$(getent group sudo | cut -d: -f4)
    local n; n=$(echo "$sg" | tr ',' '\n' | grep -c .)
    emit_raw "  ${DIM}sudo group members: ${sg:-none}${RESET}"
    if [[ $n -le 3 ]]; then pass USR-06 LOW "Sudo group is small ($n members)"
    else warn USR-06 LOW "Many sudo users ($n) - apply least privilege" "# Review: getent group sudo"; fi
}

mod_password() {
    mod_start Passwords "Password Policy"
    local f=/etc/login.defs v
    v=$(grep -E "^PASS_MAX_DAYS" $f 2>/dev/null | awk '{print $2}')
    if [[ -n $v && $v -le 90 ]]; then pass PWD-01 MEDIUM "PASS_MAX_DAYS = $v (<= 90)"
    else warn PWD-01 MEDIUM "PASS_MAX_DAYS = ${v:-unset} (recommended <= 90)" "set_logindefs PASS_MAX_DAYS 90"; fi
    v=$(grep -E "^PASS_MIN_DAYS" $f 2>/dev/null | awk '{print $2}')
    if [[ -n $v && $v -ge 1 ]]; then pass PWD-02 LOW "PASS_MIN_DAYS = $v (>= 1)"
    else warn PWD-02 LOW "PASS_MIN_DAYS = ${v:-unset} (recommended >= 1)" "set_logindefs PASS_MIN_DAYS 1"; fi
    v=$(grep -E "^PASS_WARN_AGE" $f 2>/dev/null | awk '{print $2}')
    if [[ -n $v && $v -ge 7 ]]; then pass PWD-03 LOW "PASS_WARN_AGE = $v (>= 7)"
    else warn PWD-03 LOW "PASS_WARN_AGE = ${v:-unset} (recommended >= 7)" "set_logindefs PASS_WARN_AGE 7"; fi
    if grep -Rqs "pam_pwquality\|pam_cracklib" /etc/pam.d/; then pass PWD-04 MEDIUM "Password complexity (pwquality) configured"
    else warn PWD-04 MEDIUM "No password complexity module" "apt-get install -y libpam-pwquality"; fi
    if grep -Rqs "pam_faillock\|pam_tally2" /etc/pam.d/; then pass PWD-05 MEDIUM "Account lockout after failed logins configured"
    else warn PWD-05 MEDIUM "No account lockout (brute-force protection)" "# Configure pam_faillock in /etc/pam.d/common-auth"; fi
}

mod_ssh() {
    mod_start SSH "SSH Server Hardening"
    if ! command -v sshd >/dev/null 2>&1 && [[ ! -f /etc/ssh/sshd_config ]]; then
        pass SSH-00 LOW "OpenSSH server not installed (smaller attack surface)"; return
    fi
    local v
    v=$(ssh_value PermitRootLogin)
    case $v in
        no) pass SSH-01 CRITICAL "PermitRootLogin = no" ;;
        prohibit-password|without-password) warn SSH-01 CRITICAL "PermitRootLogin = $v (key only)" "ssh_set PermitRootLogin no" ;;
        *) fail SSH-01 CRITICAL "PermitRootLogin = ${v:-default}" "ssh_set PermitRootLogin no" ;;
    esac
    v=$(ssh_value PasswordAuthentication)
    if [[ $v == no ]]; then pass SSH-02 HIGH "PasswordAuthentication = no (key-only)"
    else warn SSH-02 HIGH "PasswordAuthentication = ${v:-yes}" "# Set up SSH keys first, then: ssh_set PasswordAuthentication no"; fi
    v=$(ssh_value PermitEmptyPasswords)
    if [[ $v == no || -z $v ]]; then pass SSH-03 CRITICAL "PermitEmptyPasswords = no"
    else fail SSH-03 CRITICAL "PermitEmptyPasswords = $v" "ssh_set PermitEmptyPasswords no"; fi
    v=$(ssh_value MaxAuthTries)
    if [[ -n $v && $v -le 4 ]]; then pass SSH-04 MEDIUM "MaxAuthTries = $v"
    else warn SSH-04 MEDIUM "MaxAuthTries = ${v:-6} (recommended <= 4)" "ssh_set MaxAuthTries 3"; fi
    v=$(ssh_value X11Forwarding)
    if [[ $v == no ]]; then pass SSH-05 LOW "X11Forwarding = no"
    else warn SSH-05 LOW "X11Forwarding = ${v:-yes}" "ssh_set X11Forwarding no"; fi
    v=$(ssh_value Port)
    if [[ -z $v || $v == 22 ]]; then warn SSH-06 LOW "SSH uses default port 22" "# Optional: change Port to cut bot noise"
    else pass SSH-06 LOW "SSH uses non-default port $v"; fi
}

mod_firewall() {
    mod_start Firewall "Firewall"
    if command -v ufw >/dev/null 2>&1; then
        local st; st=$(ufw status 2>/dev/null | head -1)
        if [[ $st == *"active"* && $st != *"inactive"* ]]; then pass FW-01 HIGH "UFW firewall is active"
        elif ! is_root; then warn FW-01 HIGH "Cannot read UFW status without root" "# Run with sudo"
        else fail FW-01 HIGH "UFW is installed but INACTIVE" "ufw --force enable"; fi
    elif command -v iptables >/dev/null 2>&1 && is_root && [[ $(iptables -S 2>/dev/null | wc -l) -gt 3 ]]; then
        pass FW-01 HIGH "iptables has rules loaded"
    else
        fail FW-01 HIGH "No firewall detected" "apt-get install -y ufw && ufw --force enable"
    fi
}

mod_network() {
    mod_start Network "Open Ports & Network Exposure"
    if ! command -v ss >/dev/null 2>&1; then warn NET-00 LOW "'ss' not available" "apt-get install -y iproute2"; return; fi
    PORTS_LIST=$(ss -tulnpH 2>/dev/null | awk '{p=$7; gsub(/users:\(\(|\)\)/,"",p); printf "%s  %s  %s\n",$1,$5,p}')
    local exposed; exposed=$(ss -tulnH 2>/dev/null | awk '{print $5}' | grep -Ev '^(127\.|\[::1\]|::1)')
    local cnt; cnt=$(echo "$exposed" | grep -c .)
    emit_raw "  ${DIM}Listening sockets:${RESET}"
    echo "$PORTS_LIST" | head -12 | while read -r l; do [[ -n $l ]] && emit_raw "    ${DIM}$l${RESET}"; done
    declare -A RISKY=([21]=FTP [23]=Telnet [25]=SMTP [69]=TFTP [111]=RPC [135]=MSRPC [139]=NetBIOS [445]=SMB [512]=rexec [513]=rlogin [514]=rsh [2049]=NFS [3306]=MySQL [5432]=PostgreSQL [5900]=VNC [6379]=Redis [27017]=MongoDB)
    local p found=0
    for p in "${!RISKY[@]}"; do
        if echo "$exposed" | grep -Eq ":$p$"; then
            fail "NET-$p" HIGH "Risky service exposed on port $p (${RISKY[$p]})" "# Stop the service or block port $p in the firewall"; found=1
        fi
    done
    [[ $found -eq 0 ]] && pass NET-01 HIGH "No commonly risky ports are exposed"
    if [[ $cnt -le 5 ]]; then pass NET-02 LOW "Small network footprint ($cnt externally reachable listeners)"
    else warn NET-02 LOW "$cnt externally reachable listeners - reduce attack surface" "# Disable unused services"; fi
}

PERMS=("/etc/passwd:644:FILE-01:HIGH" "/etc/shadow:640:FILE-02:CRITICAL" "/etc/group:644:FILE-03:MEDIUM"
       "/etc/gshadow:640:FILE-04:HIGH" "/etc/sudoers:440:FILE-05:HIGH" "/etc/ssh/sshd_config:644:FILE-06:MEDIUM"
       "/boot/grub/grub.cfg:444:FILE-07:LOW")
mod_files() {
    mod_start Files "Critical Files & Permissions"
    local e path max id sev
    for e in "${PERMS[@]}"; do IFS=: read -r path max id sev <<<"$e"; check_perm "$id" "$sev" "$path" "$max"; done

    local ww; ww=$(timeout 60 find /etc -xdev -type f -perm -0002 2>/dev/null | head -5)
    if [[ -z $ww ]]; then pass FILE-10 CRITICAL "No world-writable files in /etc"
    else fail FILE-10 CRITICAL "World-writable files in /etc: $(echo $ww)" "chmod o-w $(echo $ww)"; fi

    local wd; wd=$(timeout 60 find / -xdev -type d -perm -0002 ! -perm -1000 2>/dev/null | head -5)
    if [[ -z $wd ]]; then pass FILE-11 MEDIUM "No world-writable dirs without sticky bit"
    else warn FILE-11 MEDIUM "World-writable dirs w/o sticky bit: $(echo $wd)" "chmod +t $(echo $wd)"; fi

    local suid; suid=$(timeout 60 find / -xdev -type f -perm -4000 2>/dev/null)
    local sc; sc=$(echo "$suid" | grep -c .)
    emit_raw "  ${DIM}SUID binaries found: $sc${RESET}"
    if [[ $sc -le 30 ]]; then pass FILE-12 MEDIUM "SUID file count is normal ($sc)"
    else warn FILE-12 MEDIUM "High number of SUID files ($sc)" "# Review: find / -perm -4000"; fi
    if command -v dpkg-query >/dev/null 2>&1; then
        local odd="" f
        while read -r f; do [[ -n $f ]] && ! dpkg-query -S "$f" >/dev/null 2>&1 && odd+="$f "; done <<<"$suid"
        if [[ -z $odd ]]; then pass FILE-13 HIGH "Every SUID file belongs to an installed package"
        else fail FILE-13 HIGH "SUID files NOT owned by any package (possible backdoor): $odd" "# Investigate: chmod u-s <file>"; fi
    fi

    local un; un=$(timeout 60 find /etc /home /var /usr /opt -xdev \( -nouser -o -nogroup \) 2>/dev/null | head -3)
    if [[ -z $un ]]; then pass FILE-14 LOW "No unowned files"
    else warn FILE-14 LOW "Unowned files: $(echo $un)" "# chown a valid user/group"; fi

    local hd; hd=$(find /home -mindepth 1 -maxdepth 1 -type d -perm -0005 2>/dev/null | tr '\n' ' ')
    if [[ -z $hd ]]; then pass FILE-15 MEDIUM "Home directories are private"
    else warn FILE-15 MEDIUM "Home dirs readable by everyone: $hd" "chmod 750 $hd"; fi
}

mod_updates() {
    mod_start Updates "System Updates"
    if ! command -v apt >/dev/null 2>&1; then warn UPD-00 LOW "apt not found" ""; return; fi
    local up sec; up=$(apt list --upgradable 2>/dev/null | grep -vc "^Listing")
    sec=$(apt list --upgradable 2>/dev/null | grep -c -i security)
    if [[ $up -eq 0 ]]; then pass UPD-01 HIGH "No pending upgrades (per local cache)"
    elif [[ $up -le 10 && $sec -eq 0 ]]; then warn UPD-01 HIGH "$up packages upgradable" "apt-get update && apt-get -y upgrade"
    else fail UPD-01 HIGH "$up packages upgradable ($sec security)" "apt-get update && apt-get -y upgrade"; fi
    if dpkg -s unattended-upgrades >/dev/null 2>&1; then pass UPD-02 MEDIUM "Automatic security updates installed"
    else warn UPD-02 MEDIUM "Automatic security updates missing" "apt-get install -y unattended-upgrades"; fi
    if [[ -f /var/run/reboot-required ]]; then warn UPD-03 LOW "Reboot required to apply updates" "# sudo reboot"
    else pass UPD-03 LOW "No reboot pending"; fi
}

mod_services() {
    mod_start Services "Security Services & Risky Packages"
    local s i=0
    for s in apparmor fail2ban auditd; do
        i=$((i+1))
        if systemctl is-active --quiet "$s" 2>/dev/null; then pass "SVC-0$i" MEDIUM "$s service is running"
        else warn "SVC-0$i" MEDIUM "$s is not running" "apt-get install -y $s && systemctl enable --now $s"; fi
    done
    local bad="" p
    for p in telnetd rsh-server rsh-client nis tftpd xinetd talk ypserv; do dpkg -s "$p" >/dev/null 2>&1 && bad+="$p "; done
    if [[ -z $bad ]]; then pass SVC-10 HIGH "No insecure legacy packages installed"
    else fail SVC-10 HIGH "Insecure packages installed: $bad" "apt-get remove -y $bad"; fi
}

SYSCTLS=("net.ipv4.ip_forward:0:HIGH" "net.ipv4.conf.all.accept_redirects:0:MEDIUM" "net.ipv4.conf.all.send_redirects:0:MEDIUM"
         "net.ipv4.conf.all.accept_source_route:0:MEDIUM" "net.ipv4.icmp_echo_ignore_broadcasts:1:LOW"
         "net.ipv4.tcp_syncookies:1:MEDIUM" "kernel.randomize_va_space:2:HIGH" "fs.suid_dumpable:0:MEDIUM" "kernel.dmesg_restrict:1:LOW")
mod_kernel() {
    mod_start Kernel "Kernel & Network Hardening (sysctl)"
    local e k want sev cur n=0
    for e in "${SYSCTLS[@]}"; do
        IFS=: read -r k want sev <<<"$e"; n=$((n+1)); cur=$(sysctl -n "$k" 2>/dev/null)
        if [[ $cur == "$want" ]]; then pass "KRN-$(printf %02d $n)" "$sev" "$k = $cur"
        elif [[ -z $cur ]]; then continue
        else warn "KRN-$(printf %02d $n)" "$sev" "$k = $cur (recommended $want)" "set_sysctl $k $want"; fi
    done
}

mod_logs() {
    mod_start Logs "Login Activity & Attack Detection"
    local AUTH=""
    if [[ -r /var/log/auth.log ]]; then AUTH=$(cat /var/log/auth.log)
    elif command -v journalctl >/dev/null 2>&1 && is_root; then AUTH=$(journalctl -u ssh -u sshd --no-pager -q 2>/dev/null); fi
    if [[ -z $AUTH ]]; then warn LOG-01 LOW "No readable authentication log" "# Run as root / install rsyslog"; return; fi
    local failed; failed=$(grep -c "Failed password" <<<"$AUTH")
    if [[ $failed -eq 0 ]]; then pass LOG-01 HIGH "No failed password attempts logged"
    elif [[ $failed -lt 20 ]]; then warn LOG-01 HIGH "$failed failed password attempts" "apt-get install -y fail2ban"
    else fail LOG-01 HIGH "$failed failed attempts - possible BRUTE-FORCE attack" "apt-get install -y fail2ban"; fi
    TOP_IPS=$(grep "Failed password" <<<"$AUTH" | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' | sort | uniq -c | sort -rn | head -5)
    if [[ -n $TOP_IPS ]]; then emit_raw "  ${DIM}Top attacking IPs:${RESET}"; while read -r l; do emit_raw "    ${DIM}$l${RESET}"; done <<<"$TOP_IPS"; fi
    local rl; rl=$(grep -c "Accepted .* for root" <<<"$AUTH")
    if [[ $rl -eq 0 ]]; then pass LOG-02 HIGH "No successful direct root SSH logins"
    else warn LOG-02 HIGH "$rl successful root SSH logins found" "ssh_set PermitRootLogin no"; fi
}

mod_cron() {
    mod_start Cron "Scheduled Jobs (cron)"
    check_perm CRN-01 MEDIUM /etc/crontab 644
    local ww; ww=$(find /etc/cron* -xdev -type f -perm -0002 2>/dev/null | tr '\n' ' ')
    if [[ -z $ww ]]; then pass CRN-02 HIGH "No world-writable cron files"
    else fail CRN-02 HIGH "World-writable cron files: $ww" "chmod o-w $ww"; fi
}

mod_integrity() {
    mod_start Integrity "File Integrity Monitor (SHA-256)"
    if [[ ! -r $BASEFILE ]]; then warn INT-01 MEDIUM "No integrity baseline yet" "create_baseline"; return; fi
    local bad; bad=$(sha256sum -c "$BASEFILE" 2>&1 | grep -v ': OK$' | grep -v 'WARNING')
    local total; total=$(wc -l < "$BASEFILE")
    if [[ -z $bad ]]; then pass INT-01 CRITICAL "All $total monitored files match the baseline"
    else
        while read -r l; do [[ -n $l ]] && fail INT-02 CRITICAL "Integrity violation: $l" "# Investigate change; then: create_baseline"; done <<<"$bad"
    fi
}

mod_misc() {
    mod_start Hardening "Extra Hardening Checks"
    local nop; nop=$(grep -rhE '^[^#]*NOPASSWD' /etc/sudoers /etc/sudoers.d 2>/dev/null | head -3)
    if ! is_root; then warn MSC-01 HIGH "Cannot inspect sudoers without root" "# Run with sudo"
    elif [[ -z $nop ]]; then pass MSC-01 HIGH "No passwordless sudo (NOPASSWD) rules"
    else warn MSC-01 HIGH "NOPASSWD sudo rule present: $(echo $nop | head -c 80)" "# Remove NOPASSWD from /etc/sudoers.d"; fi
    local um; um=$(grep -E "^UMASK" /etc/login.defs 2>/dev/null | awk '{print $2}')
    if [[ $um == 027 || $um == 077 ]]; then pass MSC-02 LOW "Default UMASK is $um"
    else warn MSC-02 LOW "Default UMASK is ${um:-unset} (recommended 027)" "set_logindefs UMASK 027"; fi
    if grep -rqs "TMOUT" /etc/profile /etc/profile.d /etc/bash.bashrc; then pass MSC-03 LOW "Idle shell timeout (TMOUT) configured"
    else warn MSC-03 LOW "No idle shell timeout" "echo 'TMOUT=600; readonly TMOUT; export TMOUT' > /etc/profile.d/99-timeout.sh"; fi
    local dk; dk=$(getent group docker | cut -d: -f4)
    if [[ -z $dk ]]; then pass MSC-04 MEDIUM "No users in 'docker' group (root-equivalent)"
    else warn MSC-04 MEDIUM "Docker group members have root-level access: $dk" "# Review docker group"; fi
}

# ============================================================ SUMMARY =========
summary() {
    SCORE=0; [[ $POSS -gt 0 ]] && SCORE=$((EARN * 100 / POSS))
    if   [[ $SCORE -ge 90 ]]; then GRADE="A"; GWORD="EXCELLENT"; GC=$GREEN;  GHEX="#2ecc71"
    elif [[ $SCORE -ge 80 ]]; then GRADE="B"; GWORD="GOOD";      GC=$GREEN;  GHEX="#7bd88f"
    elif [[ $SCORE -ge 65 ]]; then GRADE="C"; GWORD="MODERATE";  GC=$YELLOW; GHEX="#f5b942"
    elif [[ $SCORE -ge 50 ]]; then GRADE="D"; GWORD="WEAK";      GC=$YELLOW; GHEX="#ff9a3c"
    else                           GRADE="F"; GWORD="CRITICAL";  GC=$RED;    GHEX="#ff5c6c"; fi
    local i
    SEVOPEN=([CRITICAL]=0 [HIGH]=0 [MEDIUM]=0 [LOW]=0)
    for i in "${!R_ID[@]}"; do [[ ${R_ST[$i]} != PASS ]] && SEVOPEN[${R_SEV[$i]}]=$((SEVOPEN[${R_SEV[$i]}] + 1)); done

    emit_raw "\n${BOLD}${CYAN}════════════════════ FINAL SUMMARY ════════════════════${RESET}"
    emit_raw "  Checks : $((PASS+WARN+FAIL))     ${GREEN}PASS $PASS${RESET}   ${YELLOW}WARN $WARN${RESET}   ${RED}FAIL $FAIL${RESET}"
    emit_raw "  Open issues by severity :  ${RED}CRITICAL ${SEVOPEN[CRITICAL]}${RESET}  ${RED}HIGH ${SEVOPEN[HIGH]}${RESET}  ${YELLOW}MEDIUM ${SEVOPEN[MEDIUM]}${RESET}  ${DIM}LOW ${SEVOPEN[LOW]}${RESET}"
    emit_raw "\n  ${BOLD}SECURITY SCORE : ${GC}${SCORE}/100   Grade ${GRADE} (${GWORD})${RESET}"
    emit_raw "  ${GC}[$(bar $SCORE 40)]${RESET}"
    [[ -n $BEFORE_SCORE ]] && emit_raw "  ${GREEN}${BOLD}Improvement after auto-hardening : ${BEFORE_SCORE} → ${SCORE}  (+$((SCORE-BEFORE_SCORE)))${RESET}"

    local shown=0 sv
    emit_raw "\n  ${BOLD}Top priority issues:${RESET}"
    for sv in CRITICAL HIGH MEDIUM; do
        for i in "${!R_ID[@]}"; do
            [[ ${R_ST[$i]} == FAIL && ${R_SEV[$i]} == $sv && $shown -lt 6 ]] && { emit_raw "   ${RED}✘${RESET} [${R_ID[$i]}] ${R_MSG[$i]}"; shown=$((shown+1)); }
        done
    done
    [[ $shown -eq 0 ]] && emit_raw "   ${GREEN}✔ No failed checks. Excellent!${RESET}"
}

# ============================================================ REPORTS =========
hesc() { local s=${1//&/&amp;}; s=${s//</&lt;}; s=${s//>/&gt;}; printf '%s' "$s"; }
jesc() { local s=${1//\\/\\\\}; s=${s//\"/\\\"}; s=${s//$'\t'/ }; printf '%s' "$s"; }

gen_json() {
    local i n=${#R_ID[@]}
    {
        printf '{\n  "tool": "Linux Security Checker", "version": "%s",\n  "host": "%s", "os": "%s", "kernel": "%s",\n' "$VERSION" "$(jesc "$HOST")" "$(jesc "$OSNAME")" "$(jesc "$KERNEL")"
        printf '  "date": "%s", "score": %d, "grade": "%s",\n' "$(date -Is)" "$SCORE" "$GRADE"
        printf '  "summary": {"pass": %d, "warn": %d, "fail": %d},\n  "results": [\n' "$PASS" "$WARN" "$FAIL"
        for i in "${!R_ID[@]}"; do
            printf '    {"id": "%s", "category": "%s", "severity": "%s", "status": "%s", "message": "%s", "fix": "%s"}' \
                "${R_ID[$i]}" "${R_CAT[$i]}" "${R_SEV[$i]}" "${R_ST[$i]}" "$(jesc "${R_MSG[$i]}")" "$(jesc "${R_FIX[$i]}")"
            [[ $((i+1)) -lt $n ]] && printf ','; printf '\n'
        done
        printf '  ]\n}\n'
    } > "$JSON"
}

gen_html() {
    local i c dash; dash=$(awk -v s="$SCORE" 'BEGIN{printf "%.1f", s*3.39292}')
    local bars="" pct p
    for c in "${CAT_ORDER[@]}"; do
        pct=$((CP[$c] * 100 / CT[$c])); p=$pct
        bars+="<div class=\"cb\"><span>$c</span><div class=\"tr\"><div class=\"fi\" style=\"width:${p}%;background:$( [[ $p -ge 80 ]] && echo '#2ecc71' || { [[ $p -ge 50 ]] && echo '#f5b942' || echo '#ff5c6c'; } )\"></div></div><b>${p}%</b></div>"
    done
    local risks="" shown=0 sv
    for sv in CRITICAL HIGH MEDIUM; do for i in "${!R_ID[@]}"; do
        [[ ${R_ST[$i]} == FAIL && ${R_SEV[$i]} == $sv && $shown -lt 8 ]] && { risks+="<li><span class=\"sev $sv\">$sv</span> <b>${R_ID[$i]}</b> $(hesc "${R_MSG[$i]}")</li>"; shown=$((shown+1)); }
    done; done
    [[ -z $risks ]] && risks="<li>No failed checks 🎉</li>"
    local imp=""; [[ -n $BEFORE_SCORE ]] && imp="<div class=\"imp\">🛠 Auto-hardening improved the score from <b>$BEFORE_SCORE</b> to <b>$SCORE</b> (+$((SCORE-BEFORE_SCORE)))</div>"
    {
cat <<EOF
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Linux Security Report - $(hesc "$HOST")</title>
<style>
:root{--bg:#0b1020;--card:#141b34;--card2:#1b2447;--tx:#e8ecff;--mut:#8f9bc7;--ok:#2ecc71;--wn:#f5b942;--bd:#ff5c6c;--ac:#6c8cff}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--tx);line-height:1.5}
header{padding:32px 28px;background:linear-gradient(120deg,#1a2a6c,#2b1f5c 60%,#0b1020)}
header h1{margin:0 0 6px;font-size:26px}header p{margin:0;color:#c5cdf5;font-size:14px}
main{max-width:1180px;margin:0 auto;padding:22px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:18px;margin-bottom:18px}
.card{background:var(--card);border:1px solid #232d57;border-radius:16px;padding:20px}
.card h3{margin:0 0 14px;font-size:13px;letter-spacing:.08em;text-transform:uppercase;color:var(--mut)}
.ring{display:flex;align-items:center;gap:22px}.ring svg{flex:none}
.big{font-size:34px;font-weight:700}.mut{color:var(--mut);font-size:13px}
.cnt{display:flex;gap:12px}.cnt div{flex:1;text-align:center;background:var(--card2);border-radius:12px;padding:14px 6px}
.cnt b{display:block;font-size:30px}.ok{color:var(--ok)}.wn{color:var(--wn)}.bd{color:var(--bd)}
.chips{display:flex;flex-wrap:wrap;gap:8px;margin-top:14px}
.sev{display:inline-block;padding:2px 9px;border-radius:99px;font-size:11px;font-weight:700}
.CRITICAL{background:#5a1020;color:#ff8c9a}.HIGH{background:#5a2a10;color:#ffb27a}.MEDIUM{background:#52450f;color:#f5d36b}.LOW{background:#1d3358;color:#8fb8ff}
.st{display:inline-block;padding:2px 9px;border-radius:6px;font-size:11px;font-weight:700}
.st.PASS{background:#10401f;color:#6be08f}.st.WARN{background:#52450f;color:#f5d36b}.st.FAIL{background:#5a1020;color:#ff8c9a}
.cb{display:grid;grid-template-columns:96px 1fr 44px;gap:10px;align-items:center;margin:8px 0;font-size:13px}
.tr{background:var(--card2);height:9px;border-radius:9px;overflow:hidden}.fi{height:100%;border-radius:9px}
ul{margin:0;padding-left:0;list-style:none}li{margin:7px 0;font-size:14px}
pre{margin:0;white-space:pre-wrap;font-size:12px;color:#b9c4f5;max-height:220px;overflow:auto}
table{width:100%;border-collapse:collapse;font-size:13px}th{background:var(--card2);text-align:left;padding:10px;position:sticky;top:0}
td{padding:9px 10px;border-bottom:1px solid #232d57;vertical-align:top}tr:hover td{background:#18214a}
code{background:#0b1020;padding:2px 6px;border-radius:5px;color:#9fe3b0;font-size:12px}.man{color:var(--mut);font-style:italic}
.tb{display:flex;gap:8px;margin-bottom:12px;flex-wrap:wrap}.tb button{background:var(--card2);color:var(--tx);border:1px solid #2c3870;border-radius:9px;padding:7px 14px;cursor:pointer}
.tb button.on{background:var(--ac);border-color:var(--ac);color:#fff}.tb input{flex:1;min-width:180px;background:var(--card2);border:1px solid #2c3870;color:var(--tx);border-radius:9px;padding:7px 12px}
.imp{background:#10401f;border:1px solid #2ecc71;border-radius:12px;padding:12px 16px;margin-bottom:18px}
.wrap{overflow-x:auto}footer{text-align:center;color:var(--mut);font-size:12px;padding:26px}
@media print{body{background:#fff;color:#000}.card,th,td{background:#fff!important;color:#000!important}header{background:#fff;color:#000}.tb{display:none}}
</style></head><body>
<header><h1>🛡️ Linux Security Audit Report</h1>
<p>$(hesc "$HOST") &nbsp;•&nbsp; $(hesc "$OSNAME") &nbsp;•&nbsp; Kernel $(hesc "$KERNEL") &nbsp;•&nbsp; $(date '+%d %b %Y, %H:%M') &nbsp;•&nbsp; Scan time ${DURATION}s</p></header>
<main>$imp
<div class="grid">
 <div class="card"><h3>Security Score</h3><div class="ring">
  <svg width="140" height="140" viewBox="0 0 140 140"><circle cx="70" cy="70" r="54" fill="none" stroke="#232d57" stroke-width="12"/>
  <circle cx="70" cy="70" r="54" fill="none" stroke="$GHEX" stroke-width="12" stroke-linecap="round" stroke-dasharray="$dash 339.292" transform="rotate(-90 70 70)"/>
  <text x="70" y="76" text-anchor="middle" fill="#fff" font-size="32" font-weight="700">$SCORE</text></svg>
  <div><div class="big" style="color:$GHEX">Grade $GRADE</div><div class="mut">$GWORD<br>score out of 100<br>(severity weighted)</div></div></div></div>
 <div class="card"><h3>Results</h3><div class="cnt"><div><b class="ok">$PASS</b><span class="mut">PASS</span></div><div><b class="wn">$WARN</b><span class="mut">WARN</span></div><div><b class="bd">$FAIL</b><span class="mut">FAIL</span></div></div>
  <div class="chips"><span class="sev CRITICAL">CRITICAL ${SEVOPEN[CRITICAL]}</span><span class="sev HIGH">HIGH ${SEVOPEN[HIGH]}</span><span class="sev MEDIUM">MEDIUM ${SEVOPEN[MEDIUM]}</span><span class="sev LOW">LOW ${SEVOPEN[LOW]}</span></div>
  <p class="mut" style="margin:14px 0 0">Open issues by severity. Total checks: $((PASS+WARN+FAIL))</p></div>
 <div class="card"><h3>Score by Category</h3>$bars</div>
</div>
<div class="grid">
 <div class="card"><h3>Top Priority Issues</h3><ul>$risks</ul></div>
 <div class="card"><h3>Listening Ports</h3><pre>$(hesc "${PORTS_LIST:-n/a}")</pre></div>
 <div class="card"><h3>Top Failed-Login IPs</h3><pre>$(hesc "${TOP_IPS:-No failed logins found}")</pre></div>
</div>
<div class="card"><h3>All Findings</h3>
<div class="tb"><button class="on" onclick="flt('ALL',this)">All</button><button onclick="flt('FAIL',this)">Failed</button><button onclick="flt('WARN',this)">Warnings</button><button onclick="flt('PASS',this)">Passed</button><input id="q" placeholder="Search findings..." oninput="ap()"></div>
<div class="wrap"><table id="t"><thead><tr><th>ID</th><th>Category</th><th>Severity</th><th>Status</th><th>Finding</th><th>Recommended fix</th></tr></thead><tbody>
EOF
for i in "${!R_ID[@]}"; do
    fx="${R_FIX[$i]}"; fxh=""
    if [[ -n $fx ]]; then
        if [[ $fx == \#* ]]; then fxh="<span class=\"man\">Manual: $(hesc "${fx#\# }")</span>"; else fxh="<code>$(hesc "$fx")</code>"; fi
    fi
    printf '<tr data-st="%s"><td>%s</td><td>%s</td><td><span class="sev %s">%s</span></td><td><span class="st %s">%s</span></td><td>%s</td><td>%s</td></tr>\n' \
        "${R_ST[$i]}" "${R_ID[$i]}" "${R_CAT[$i]}" "${R_SEV[$i]}" "${R_SEV[$i]}" "${R_ST[$i]}" "${R_ST[$i]}" "$(hesc "${R_MSG[$i]}")" "$fxh"
done
cat <<EOF
</tbody></table></div></div></main>
<footer>Generated by Linux Security Checker v$VERSION &nbsp;•&nbsp; Mini Project - Linux &amp; Shell Programming (Cybersecurity)</footer>
<script>
var cur='ALL';
function flt(s,b){cur=s;document.querySelectorAll('.tb button').forEach(function(x){x.classList.remove('on')});b.classList.add('on');ap();}
function ap(){var q=document.getElementById('q').value.toLowerCase();document.querySelectorAll('#t tbody tr').forEach(function(r){var ok=(cur=='ALL'||r.dataset.st==cur)&&r.textContent.toLowerCase().indexOf(q)>-1;r.style.display=ok?'':'none';});}
</script></body></html>
EOF
    } > "$HTML"
}

# ============================================================ AUTO-HARDEN =====
do_fix() {
    if ! is_root; then emit_raw "${RED}Auto-harden needs root. Run with sudo.${RESET}"; return 1; fi
    local i all=$ASSUME_YES ans tag=""; declare -A DONE
    [[ $DRY -eq 1 ]] && tag=" (DRY-RUN - nothing will change)"
    emit_raw "\n${BOLD}${MAGENTA}🛠  AUTO-HARDENING MODE${tag}${RESET}"
    emit_raw "${DIM}   Config backups are saved as *.lsc.bak. Answer: y=yes  n=no  a=all  q=quit${RESET}"
    for i in "${!R_ID[@]}"; do
        local fx=${R_FIX[$i]}
        [[ ${R_ST[$i]} == PASS || -z $fx || $fx == \#* || -n ${DONE[$fx]} ]] && continue
        DONE[$fx]=1
        if [[ $all -eq 0 ]]; then
            printf '\n  %s[%s]%s %s\n  %sCommand:%s %s\n  Apply? [y/N/a/q] ' "$BOLD" "${R_ID[$i]}" "$RESET" "${R_MSG[$i]}" "$DIM" "$RESET" "$fx"
            read -r ans
            case $ans in a|A) all=1 ;; q|Q) break ;; y|Y) ;; *) emit_raw "  ${DIM}skipped${RESET}"; continue ;; esac
        fi
        if [[ $DRY -eq 1 ]]; then emit_raw "  ${YELLOW}would run:${RESET} $fx"; continue; fi
        if eval "$fx" >/tmp/lsc_fix.log 2>&1; then emit_raw "  ${GREEN}✔ fixed${RESET} [${R_ID[$i]}]"; FIXED=$((FIXED+1))
        else emit_raw "  ${RED}✘ failed${RESET} [${R_ID[$i]}] see /tmp/lsc_fix.log"; fi
    done
    emit_raw "\n  Fixes applied: ${BOLD}$FIXED${RESET}"
}

# ============================================================ MAIN FLOW =======
run_scan() {
    reset_state
    case $MODE in
        quick) MODS=(system users ssh firewall network) ;;
        *)     MODS=(system users password ssh firewall network files updates services kernel logs cron integrity misc) ;;
    esac
    local m; for m in "${MODS[@]}"; do "mod_$m"; done
    summary
}

run_all() {
    mkdir -p "$OUTDIR"; local ts; ts=$(date +%Y%m%d_%H%M%S)
    TXT="$OUTDIR/lsc_$ts.txt"; JSON="$OUTDIR/lsc_$ts.json"; HTML="$OUTDIR/lsc_$ts.html"; : > "$TXT"
    BEFORE_SCORE=""; local t0=$SECONDS
    emit_raw "${BOLD}Linux Security Checker v$VERSION - scan started $(date)${RESET}"
    run_scan
    if [[ $FIX -eq 1 ]]; then
        do_fix
        if [[ $FIXED -gt 0 ]]; then
            BEFORE_SCORE=$SCORE
            # our own legitimate edits must not look like tampering -> refresh baseline
            [[ -f $BASEFILE && $DRY -eq 0 ]] && create_baseline >/dev/null
            emit_raw "\n${BOLD}${CYAN}↻ Re-scanning to measure improvement...${RESET}"
            QUIET=1; run_scan; QUIET=0
        fi
    fi
    DURATION=$((SECONDS - t0))
    gen_json; gen_html
    emit_raw "\n${BOLD}📄 Reports saved:${RESET}"
    emit_raw "   TXT  : $TXT\n   JSON : $JSON\n   HTML : ${GREEN}${BOLD}$HTML${RESET}   ${DIM}(open in a browser: xdg-open \"$HTML\")${RESET}"
    emit_raw "   ${DIM}Scan finished in ${DURATION}s${RESET}\n"
}

usage() {
cat <<EOF
Linux Security Checker v$VERSION

Usage: sudo $0 [options]       (no options = interactive menu)
  -f        Full scan (14 modules)
  -k        Quick scan (users, ssh, firewall, network)
  -x        Full scan + AUTO-HARDEN (asks before every fix)
  -d        Dry-run for -x (shows what would be changed)
  -y        Assume "yes" for all fixes (use with care)
  -b        Create / refresh the file-integrity baseline
  -q        Quiet: hide PASS lines
  -o DIR    Output directory for reports (default ./reports)
  -h        Help
EOF
exit 0
}

menu() {
    while true; do
        banner
        echo "  ${BOLD}1)${RESET} Full security scan        ${DIM}(14 modules)${RESET}"
        echo "  ${BOLD}2)${RESET} Quick scan                ${DIM}(5 modules)${RESET}"
        echo "  ${BOLD}3)${RESET} Scan + AUTO-HARDEN        ${DIM}(applies fixes with your confirmation)${RESET}"
        echo "  ${BOLD}4)${RESET} Scan + AUTO-HARDEN        ${DIM}(dry-run: show changes only)${RESET}"
        echo "  ${BOLD}5)${RESET} Create integrity baseline ${DIM}(SHA-256 of critical files)${RESET}"
        echo "  ${BOLD}6)${RESET} Show saved reports"
        echo "  ${BOLD}0)${RESET} Exit"
        printf '\n  Choose an option: '; read -r ch
        FIX=0; DRY=0; MODE=full
        case $ch in
            1) run_all ;;
            2) MODE=quick; run_all ;;
            3) FIX=1; run_all ;;
            4) FIX=1; DRY=1; ASSUME_YES=1; run_all; ASSUME_YES=0 ;;
            5) is_root || echo "  ${YELLOW}Tip: run with sudo to include /etc/shadow & sudoers${RESET}"; create_baseline ;;
            6) ls -lt "$OUTDIR" 2>/dev/null | head -12 ;;
            0) echo "  Goodbye!"; exit 0 ;;
            *) echo "  Invalid option" ;;
        esac
        printf '\n  Press Enter to return to the menu...'; read -r _
    done
}

while getopts ":fkxdybqo:h" opt; do
    case $opt in
        f) MENU=0; MODE=full ;;   k) MENU=0; MODE=quick ;;
        x) MENU=0; FIX=1 ;;       d) DRY=1 ;;
        y) ASSUME_YES=1 ;;        b) DO_BASELINE=1; MENU=0 ;;
        q) QUIET=1 ;;             o) OUTDIR="$OPTARG" ;;
        h) usage ;;               *) echo "Invalid option. Use -h"; exit 1 ;;
    esac
done

if [[ $DO_BASELINE -eq 1 ]]; then create_baseline; exit 0; fi
if [[ $MENU -eq 1 && -t 0 && -t 1 ]]; then menu; else banner; run_all; fi
