#!/usr/bin/env bash
# auto_enum.sh
# Automated, non-destructive enumeration driven by Nmap results (grepable output).
#
# Usage:
#   ./auto_enum.sh <target> [options]
#   ./auto_enum.sh -g <nmap_gnmap_file> <target> [options]
#
# Options:
#   --run-nmap        : run a quick nmap -sV -oG scan for the target (default if no -g)
#   -g <file>         : use an existing nmap grepable (.gnmap or -oG) file
#   --aggressive      : run more intrusive checks (e.g., nikto, some scripts)
#   --bruteforce      : enable brute-force modules (hydra/ncrack) - USE ONLY WITH PERMISSION
#   --outdir <dir>    : place output into <dir> (default ./enum_<target>_<ts>)
#   -h|--help         : show help
#
# Important: This script favors safe enumeration. Brute force / exploits are disabled unless --bruteforce is used.

set -euo pipefail
IFS=$'\n\t'

# ----- Helpers -----
usage(){
  sed -n '1,200p' <<'USAGE'
Usage:
  ./auto_enum.sh <target> [options]
  ./auto_enum.sh -g <nmap_gnmap_file> <target> [options]

Options:
  --run-nmap        : run a quick nmap -sV -oG scan for the target (default if no -g)
  -g <file>         : use an existing nmap grepable (.gnmap or -oG) file
  --aggressive      : run more intrusive checks (e.g., nikto)
  --bruteforce      : enable brute-force modules (hydra/ncrack) - USE ONLY WITH PERMISSION
  --outdir <dir>    : place output into <dir> (default ./enum_<target>_<ts>)
  -h|--help         : this help
Example:
  sudo ./auto_enum.sh 10.0.0.5 --run-nmap
  ./auto_enum.sh -g scan.gnmap example.com --aggressive
USAGE
  exit 1
}

# Print legal warning and confirm
legal_warning(){
  cat <<'WARN'
!!! LEGAL WARNING !!!
Only run this script against systems you own or have explicit written permission to test.
Unauthorized scanning or password attacks are illegal and unethical.
By continuing you confirm you have authorization.
WARN
}

confirm_authorized_or_exit(){
  # require an explicit env var to avoid accidental runs in some contexts? Instead we just print and continue.
  legal_warning
  sleep 1
}

# ----- Defaults -----
RUN_NMAP=false
NMAP_GNMAP_FILE=""
AGGRESSIVE=false
BRUTEFORCE=false
OUTDIR=""
TARGET=""
TS="$(date +%Y%m%d-%H%M%S)"

# ----- Parse args -----
if [[ $# -lt 1 ]]; then usage; fi

# simple parser
i=1
args=("$@")
while [[ $i -le $# ]]; do
  arg="${args[$((i-1))]}"
  case "$arg" in
    -h|--help) usage ;;
    --run-nmap) RUN_NMAP=true; i=$((i+1));;
    -g) NMAP_GNMAP_FILE="${args[$i]}"; i=$((i+2));;
    --aggressive) AGGRESSIVE=true; i=$((i+1));;
    --bruteforce) BRUTEFORCE=true; i=$((i+1));;
    --outdir) OUTDIR="${args[$i]}"; i=$((i+2));;
    *) 
      # assume it's the target if not set
      if [[ -z "$TARGET" && -z "$NMAP_GNMAP_FILE" ]] && [[ ! "$arg" =~ ^- ]]; then
        TARGET="$arg"
        i=$((i+1))
      elif [[ -n "$NMAP_GNMAP_FILE" && -z "$TARGET" && ! "$arg" =~ ^- ]]; then
        TARGET="$arg"
        i=$((i+1))
      else
        # unknown
        echo "Unknown argument: $arg"; usage
      fi
      ;;
  esac
done

if [[ -z "$TARGET" ]]; then
  echo "Target is required."
  usage
fi

if [[ -z "$OUTDIR" ]]; then
  OUTDIR="./enum_${TARGET}_${TS}"
fi
mkdir -p "$OUTDIR"

confirm_authorized_or_exit

# ----- Utility: check command -----
has_cmd(){ command -v "$1" >/dev/null 2>&1; }

log(){
  echo -e "[$(date +%H:%M:%S)] $*"
}

# ----- Run quick nmap if requested or no gnmap provided -----
if [[ -z "$NMAP_GNMAP_FILE" ]]; then
  if [[ "$RUN_NMAP" = false ]]; then
    # default to running nmap if no file provided
    RUN_NMAP=true
  fi
fi

if [[ "$RUN_NMAP" = true ]]; then
  if ! has_cmd nmap; then
    echo "nmap is required but not found in PATH. Please install nmap." >&2
    exit 2
  fi
  log "Running quick nmap -sV (top 1000 ports) against $TARGET..."
  NMAP_GNMAP_FILE="${OUTDIR}/nmap_quick.gnmap"
  sudo nmap -sS -sV --top-ports 1000 -oG "$NMAP_GNMAP_FILE" "$TARGET" | tee "${OUTDIR}/nmap_quick.stdout"
  log "Saved nmap grepable to $NMAP_GNMAP_FILE"
else
  if [[ ! -f "$NMAP_GNMAP_FILE" ]]; then
    echo "Provided nmap grepable file not found: $NMAP_GNMAP_FILE" >&2
    exit 2
  fi
fi

# ----- Parse grepable file for open ports/services -----
log "Parsing Nmap grepable output for open ports/services..."
# lines like: Host: 10.0.0.5 ()  Ports: 22/open/tcp//ssh//,80/open/tcp//http//,...
OPEN_PORTS_LINES=$(grep "/open/" "$NMAP_GNMAP_FILE" || true)
if [[ -z "$OPEN_PORTS_LINES" ]]; then
  log "No open ports found in Nmap output."
  exit 0
fi

# Extract port/proto/service pairs
declare -A SERVICES_BY_PORT
# iterate lines
while IFS= read -r line; do
  # extract the Hosts and Ports field
  # get part after "Ports: "
  ports_part="$(echo "$line" | sed -n 's/.*Ports: //p')"
  # split by comma
  IFS=',' read -ra portents <<< "$ports_part"
  for p in "${portents[@]}"; do
    # trim
    p="$(echo "$p" | xargs)"
    # format: 80/open/tcp//http// (nmap grepable)
    if [[ "$p" =~ ^([0-9]+)/open/([a-z]+)/.*//([^/]+)/.*$ ]]; then
      port="${BASH_REMATCH[1]}"
      proto="${BASH_REMATCH[2]}"
      svc="${BASH_REMATCH[3]}"
      SERVICES_BY_PORT["$port"]="$svc"
    else
      # try looser parse
      port="$(echo "$p" | cut -d'/' -f1)"
      svc="$(echo "$p" | cut -d'/' -f5)"
      if [[ -n "$port" && -n "$svc" ]]; then
        SERVICES_BY_PORT["$port"]="$svc"
      fi
    fi
  done
done <<< "$OPEN_PORTS_LINES"

# Print parsed services
log "Discovered services (port => service):"
for port in "${!SERVICES_BY_PORT[@]}"; do
  echo "  $port -> ${SERVICES_BY_PORT[$port]}"
done | sort

# ----- Tool runner functions (safe defaults) -----
run_cmd_save(){ 
  # run a cmd, tee to file in outdir
  out="$1"; shift
  cmd=( "$@" )
  log "Running: ${cmd[*]}"
  "${cmd[@]}" 2>&1 | tee "$out" || true
}

# HTTP/HTTPS helpers
do_http_enum(){
  local port=$1
  # build URL(s)
  proto="http"
  if [[ "$port" == "443" || "$port" =~ ^8.* || "$port" =~ ^4.* ]]; then
    # don't assume for other ports; we'll check both
    proto="https"
  fi

  # probe with httpx if available
  if has_cmd httpx; then
    run_cmd_save "${OUTDIR}/httpx_${port}.txt" httpx -silent -ports "$port" -status-code -title -vhost -o "${OUTDIR}/httpx_${port}_raw.txt" -u "${proto}://${TARGET}:${port}" || true
  elif has_cmd curl; then
    run_cmd_save "${OUTDIR}/curl_${port}.txt" curl -I --max-time 10 "${proto}://${TARGET}:${port}" || true
  fi

  # fingerprint
  if has_cmd whatweb; then
    run_cmd_save "${OUTDIR}/whatweb_${port}.txt" whatweb --no-errors -a 3 "${proto}://${TARGET}:${port}" || true
  fi

  # run nuclei if available (fast templates)
  if has_cmd nuclei; then
    run_cmd_save "${OUTDIR}/nuclei_${port}.txt" nuclei -u "${proto}://${TARGET}:${port}" -silent || true
  fi

  # directory brute (safe default: small wordlist). Use ffuf/gobuster if available.
  if has_cmd ffuf; then
    # use a small wordlist to be safe
    WORDLISTS=(/usr/share/wordlists/dirb/common.txt /usr/share/wordlists/dirb/big.txt)
    wl="${WORDLISTS[0]}"
    if [[ ! -f "$wl" ]]; then wl="/usr/share/wordlists/raft-small-directories.txt"; fi
    if [[ -f "$wl" ]]; then
      run_cmd_save "${OUTDIR}/ffuf_dirs_${port}.txt" ffuf -u "${proto}://${TARGET}:${port}/FUZZ" -w "$wl" -t 30 -mc 200 || true
    else
      log "No default wordlist found for ffuf/gobuster; skipping path brute."
    fi
  elif has_cmd gobuster; then
    wl="/usr/share/wordlists/dirb/common.txt"
    [[ -f "$wl" ]] && run_cmd_save "${OUTDIR}/gobuster_dirs_${port}.txt" gobuster dir -u "${proto}://${TARGET}:${port}" -w "$wl" -t 30 || true
  fi

  # nikto if aggressive
  if [[ "$AGGRESSIVE" = true ]] && has_cmd nikto; then
    run_cmd_save "${OUTDIR}/nikto_${port}.txt" nikto -h "${proto}://${TARGET}:${port}" || true
  fi

  # optionally print manual hint for sqlmap (not running automatically)
  echo "NOTE: To test for SQLi manually run: sqlmap -u 'http(s)://$TARGET:$port/<path>?id=1' --batch"
}

# SMB
do_smb_enum(){
  # list shares with smbclient
  if has_cmd smbclient; then
    run_cmd_save "${OUTDIR}/smbclient_shares.txt" smbclient -L "//${TARGET}" -N || true
  fi
  if has_cmd smbmap; then
    run_cmd_save "${OUTDIR}/smbmap.txt" smbmap -H "$TARGET" || true
  fi
  if has_cmd enum4linux; then
    run_cmd_save "${OUTDIR}/enum4linux.txt" enum4linux -a "$TARGET" || true
  fi
}

# SSH
do_ssh_enum(){
  # ssh-audit
  if has_cmd ssh-audit; then
    run_cmd_save "${OUTDIR}/ssh-audit.txt" ssh-audit "$TARGET" || true
  else
    if has_cmd nmap; then
      # nmap ssh-hostkey script (safe)
      run_cmd_save "${OUTDIR}/nmap_ssh_key.txt" nmap -sV --script=ssh-hostkey -p 22 "$TARGET" || true
    fi
  fi

  if [[ "$BRUTEFORCE" = true ]]; then
    if has_cmd hydra; then
      echo "Brute force enabled: hydra would be run against SSH (logging to ${OUTDIR})"
      # DO NOT auto-run; user must uncomment if they really want it
      echo "Hydra command (disabled by default): hydra -L users.txt -P passwords.txt -t 4 ssh://${TARGET} -o ${OUTDIR}/hydra_ssh.txt"
    fi
  fi
}

# FTP
do_ftp_enum(){
  if has_cmd ftp; then
    echo "Checking anonymous FTP (will attempt anonymous login)..." | tee "${OUTDIR}/ftp_check.txt"
    # try anonymous login with timeout using curlftpfs? fallback to ftp client
    if has_cmd curl; then
      curl --connect-timeout 10 "ftp://${TARGET}/" -I >> "${OUTDIR}/ftp_check.txt" 2>&1 || true
    fi
  fi
  if has_cmd nmap; then
    run_cmd_save "${OUTDIR}/nmap_ftp_scripts.txt" nmap -sV --script=ftp* -p 21 "$TARGET" || true
  fi
}

# DNS / subdomain
do_dns_enum(){
  if has_cmd dig; then
    run_cmd_save "${OUTDIR}/dig_axfr.txt" dig @"$TARGET" AXFR example.com || true
  fi
  if has_cmd amass; then
    run_cmd_save "${OUTDIR}/amass_enum.txt" amass enum -d "$TARGET" || true
  fi
  if has_cmd subfinder; then
    run_cmd_save "${OUTDIR}/subfinder.txt" subfinder -d "$TARGET" -silent || true
  fi
}

# SNMP
do_snmp_enum(){
  if has_cmd snmpwalk; then
    run_cmd_save "${OUTDIR}/snmpwalk_public.txt" snmpwalk -v2c -c public "$TARGET" || true
  fi
}

# LDAP
do_ldap_enum(){
  if has_cmd ldapsearch; then
    run_cmd_save "${OUTDIR}/ldap_anonymous.txt" ldapsearch -x -h "$TARGET" -s base -b "" || true
  fi
}

# Database checks (non-destructive)
do_db_enum(){
  # MySQL
  if has_cmd mysql; then
    # attempt to connect without password to see if unauth
    run_cmd_save "${OUTDIR}/mysql_check.txt" mysql -h "$TARGET" -P 3306 -e "status" || true
  fi
  # Mongo
  if has_cmd mongo; then
    run_cmd_save "${OUTDIR}/mongo_check.txt" mongo --host "$TARGET" --port 27017 --eval "db.runCommand({ping:1})" || true
  fi
  # Redis
  if has_cmd redis-cli; then
    run_cmd_save "${OUTDIR}/redis_check.txt" redis-cli -h "$TARGET" -p 6379 ping || true
  fi
}

# RDP
do_rdp_enum(){
  if has_cmd xfreerdp || has_cmd rdesktop; then
    echo "RDP service detected. You can try connecting with xfreerdp or rdesktop manually." | tee "${OUTDIR}/rdp_info.txt"
  fi
  if has_cmd nmap; then
    run_cmd_save "${OUTDIR}/nmap_rdp_scripts.txt" nmap -sV --script=rdp-* -p 3389 "$TARGET" || true
  fi
}

# SMTP
do_smtp_enum(){
  if has_cmd swaks; then
    run_cmd_save "${OUTDIR}/swaks.txt" swaks --server "$TARGET" --timeout 10 || true
  fi
  if has_cmd nmap; then
    run_cmd_save "${OUTDIR}/nmap_smtp_enum.txt" nmap -sV --script=smtp* -p 25 "$TARGET" || true
  fi
}

# Generic templated scan: nuclei on discovered host:port combos
do_generic_nuclei(){
  if has_cmd nuclei; then
    for port in "${!SERVICES_BY_PORT[@]}"; do
      svc="${SERVICES_BY_PORT[$port]}"
      # if HTTP-like try both http and https
      if [[ "$svc" =~ http|www|ssl ]]; then
        run_cmd_save "${OUTDIR}/nuclei_http_${port}.txt" nuclei -u "http://${TARGET}:${port}" -silent || true
        run_cmd_save "${OUTDIR}/nuclei_https_${port}.txt" nuclei -u "https://${TARGET}:${port}" -silent || true
      else
        # generic host scan for service banner
        run_cmd_save "${OUTDIR}/nuclei_host_${port}.txt" nuclei -target "${TARGET}:${port}" -silent || true
      fi
    done
  fi
}

# ----- Main: iterate through discovered services and call helpers -----
log "Starting service-driven enumeration..."
for port in $(printf "%s\n" "${!SERVICES_BY_PORT[@]}" | sort -n); do
  svc="${SERVICES_BY_PORT[$port]}"
  log "Handling $TARGET:$port ($svc)"

  case "$svc" in
    http|http-proxy|http-alt|www|https)
      do_http_enum "$port"
      ;;
    ssl|https?)
      do_http_enum "$port"
      ;;
    ssh)
      do_ssh_enum
      ;;
    ftp)
      do_ftp_enum
      ;;
    smb|microsoft-ds|netbios-ssn)
      do_smb_enum
      ;;
    domain|dns)
      do_dns_enum
      ;;
    snmp)
      do_snmp_enum
      ;;
    ldap)
      do_ldap_enum
      ;;
    ms-sql|mssql)
      do_db_enum
      ;;
    mysql)
      do_db_enum
      ;;
    mongodb)
      do_db_enum
      ;;
    redis)
      do_db_enum
      ;;
    rdp)
      do_rdp_enum
      ;;
    smtp)
      do_smtp_enum
      ;;
    sip)
      if has_cmd svmap; then
        run_cmd_save "${OUTDIR}/sipvicious_svmap.txt" svmap "$TARGET" || true
      fi
      ;;
    *)
      # fallback: run nmap service scripts for this port (safe by default)
      if has_cmd nmap; then
        run_cmd_save "${OUTDIR}/nmap_${port}_svc_scripts.txt" nmap -sV --script="default or safe" -p "$port" "$TARGET" || true
      fi
      ;;
  esac
done

# Run some post processing
do_generic_nuclei

# If aggressive, run a couple more tools
if [[ "$AGGRESSIVE" = true ]]; then
  if has_cmd gowitness; then
    run_cmd_save "${OUTDIR}/gowitness.txt" gowitness file -f "${OUTDIR}/httpx_${port}_raw.txt" || true
  fi
  log "Aggressive mode: ran additional non-destructive checks (nikto/gowitness if available)."
fi

# Bruteforce warning and hint (do not auto-run)
if [[ "$BRUTEFORCE" = true ]]; then
  log "BRUTEFORCE mode enabled. This script WILL NOT automatically launch password attacks, but will print recommended commands to run manually."
  if has_cmd hydra; then
    echo "Example hydra SSH test (edit user/pass lists and uncomment to run):" | tee "${OUTDIR}/bruteforce_example_cmds.txt"
    echo "hydra -L users.txt -P passwords.txt -t 4 ssh://${TARGET} -o ${OUTDIR}/hydra_ssh.txt" >> "${OUTDIR}/bruteforce_example_cmds.txt"
  fi
fi

# Final summary
log "Enumeration complete. Outputs saved to: $OUTDIR"
log "Files:"
ls -1 "$OUTDIR" | sed 's/^/  /'

cat <<EOF

Next steps / notes:
- Review the files in $OUTDIR for interesting findings.
- Manual follow-up: import Nmap XML into Burp/ZAP, review nuclei results, run targeted manual tests.
- To enable more intrusive tests (nikto/sqlmap/hydra) re-run with --aggressive or --bruteforce (only with permission).

Remember: DO NOT attack networks you are not authorized to test.
EOF

exit 0
