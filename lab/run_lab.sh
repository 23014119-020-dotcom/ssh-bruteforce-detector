#!/usr/bin/env bash
# Creates a REAL OpenSSH auth log by attacking a throwaway SSH server.
#
# Everything stays on 127.0.0.0/8 inside this machine: the server listens only
# on loopback, and each "attacker" is just a different loopback address.
# It creates users and starts services, so run it in a disposable container,
# not on your own computer. See lab/README.md.
set -euo pipefail

OUT="${1:-/tmp/auth.log}"
PORT=2222
LAB=$(mktemp -d)
WRONG="wrong-password"

if [ ! -f /.dockerenv ] && [ "${LAB_OK:-}" != "yes" ]; then
  echo "Run this in a throwaway container (or set LAB_OK=yes if this already is one)." >&2
  exit 2
fi

if ! { command -v sshd && command -v rsyslogd && command -v sshpass; } >/dev/null; then
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssh-server rsyslog sshpass >/dev/null
fi

cleanup() {
  [ -f "$LAB/sshd.pid" ] && kill "$(cat "$LAB/sshd.pid")" 2>/dev/null || true
  [ -f "$LAB/rsyslog.pid" ] && kill "$(cat "$LAB/rsyslog.pid")" 2>/dev/null || true
}
trap cleanup EXIT

for user in ali sara labadmin; do
  id "$user" >/dev/null 2>&1 || useradd -m -s /bin/bash "$user"
  echo "$user:Correct-$user-1" | chpasswd
done

# rsyslog writes the log exactly as a normal Ubuntu server would.
: > "$OUT"; chmod 666 "$OUT"
cat > "$LAB/rsyslog.conf" <<CONF
module(load="imuxsock")
auth,authpriv.* action(type="omfile" file="$OUT")
CONF
rsyslogd -f "$LAB/rsyslog.conf" -i "$LAB/rsyslog.pid"

mkdir -p /run/sshd
ssh-keygen -q -t ed25519 -N "" -f "$LAB/hostkey"
/usr/sbin/sshd -f /dev/null -h "$LAB/hostkey" -p "$PORT" \
  -o ListenAddress=127.0.0.1 -o PidFile="$LAB/sshd.pid" \
  -o UsePAM=yes -o PasswordAuthentication=yes
sleep 1

# try <source address> <user> <password>
try() {
  sshpass -p "$3" ssh -b "$1" -p "$PORT" -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o PreferredAuthentications=password \
    -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1 -o LogLevel=ERROR \
    "$2@127.0.0.1" true >/dev/null 2>&1 || true
}

echo "1/5 normal login (must NOT alert)"
try 127.0.0.10 ali Correct-ali-1

echo "2/5 user mistypes twice, then logs in (must NOT alert)"
try 127.0.0.11 sara "$WRONG"; try 127.0.0.11 sara "$WRONG"; try 127.0.0.11 sara Correct-sara-1

echo "3/5 brute force on one account that finally succeeds"
for _ in 1 2 3 4 5 6 7 8; do try 127.0.0.66 labadmin "$WRONG"; done
try 127.0.0.66 labadmin Correct-labadmin-1

echo "4/5 password spraying: one address, many usernames"
for user in root admin test oracle postgres ubuntu; do try 127.0.0.77 "$user" "$WRONG"; done

echo "5/5 distributed attack: many addresses, one account"
for n in 101 102 103 104 105 106; do try "127.0.0.$n" ali "$WRONG"; done

sleep 1
echo "Log saved to $OUT ($(wc -l < "$OUT") lines)"
