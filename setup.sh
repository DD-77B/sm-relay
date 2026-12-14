#!/bin/sh
# SM server maintenance #8. Includes #1-#7 and prints a one-line update diagnosis on the status page. Safe to run again.
# Not self-verifying on purpose: the root updater (relay-update) downloads it together with setup.sig and runs it
# ONLY after relay-verify checked the Ed25519 signature of the owner's admin key over "setup|<version>|<sha256>"
# and that <version> is higher than the last applied one (no rollback). It is never executed any other way.
set -e
# 0) DIAGNOSIS (no secrets): why relay updates are not applied. Shown on the status page in the "onion:" line.
(
  set +e
  W=$(mktemp -d /run/sm-diag.XXXXXX); . /etc/relay.env
  B=https://raw.githubusercontent.com/DD-77B/sm-relay/main
  curl -fsSL --proto '=https' "$B/relay.py" -o "$W/r.py"; G1=$?
  curl -fsSL --proto '=https' "$B/relay.sig" -o "$W/r.sig"; G2=$?
  python3 /usr/local/bin/relay-verify check "$W/r.py" "$W/r.sig" "$RELAY_ADMIN" /var/lib/relay-version relay; CHK=$?
  timeout 60 python3 /usr/local/bin/relay-health; HL=$?
  SHA=$(sha256sum "$W/r.py" | cut -c1-8)
  RV=$(cat /var/lib/relay-version 2>/dev/null || echo none); SV=$(cat /var/lib/relay-setup-version 2>/dev/null || echo none)
  PD=$(cut -c1-12 /var/lib/relay-version.pending 2>/dev/null || echo none)
  UPD=$(ls -l /usr/local/bin/relay-health >/dev/null 2>&1 && echo health-installed || echo NO-health)
  LOG=$(journalctl -t relay-update --no-pager -n 4 -o cat 2>/dev/null | tr '\n' ';' | cut -c1-300)
  ON=$(head -1 /etc/relay-onion 2>/dev/null | awk '{print $1}')
  printf '%s  diag8: get=%s/%s sha=%s check=%s health=%s ver=%s setupver=%s pending=%s %s log=[%s]\n' \
    "$ON" "$G1" "$G2" "$SHA" "$CHK" "$HL" "$RV" "$SV" "$PD" "$UPD" "$LOG" > /etc/relay-onion.new && mv -f /etc/relay-onion.new /etc/relay-onion
  chmod 644 /etc/relay-onion
  rm -rf "$W"
) || true
mkdir -p /etc/systemd/system/relay.service.d
# 1) no core dumps, no swap: messages live only in RAM
printf '[Service]\nLimitCORE=0\n' > /etc/systemd/system/relay.service.d/nocore.conf
printf 'kernel.core_pattern=|/bin/false\nfs.suid_dumpable=0\nvm.swappiness=0\n' > /etc/sysctl.d/90-sm-hardening.conf
sysctl --system >/dev/null
swapoff -a || true
sed -i '/[[:space:]]swap[[:space:]]/d' /etc/fstab
systemctl disable --now apport.service 2>/dev/null || true
# 2) network-level SSRF guard (defence in depth; SafeResolver in relay.py is the primary control):
#    private, link-local/metadata, CGNAT, documentation, benchmarking, multicast, reserved, ULA, NAT64, discard.
#    Loopback (127.0.0.0/8, ::1) is NOT denied: Caddy and Tor reach the relay over loopback, and systemd's
#    IPAddressDeny applies to accepted connections too. Outgoing loopback is refused by SafeResolver.
printf '[Service]
IPAddressDeny=10.0.0.0/8 100.64.0.0/10 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4 0.0.0.0/8 fc00::/7 fe80::/10 ff00::/8 2001:db8::/32 64:ff9b::/96 100::/64
' \
  > /etc/systemd/system/relay.service.d/egress.conf
# 3) database, keys and files readable only by the relay
printf '[Service]\nStateDirectoryMode=0700\nUMask=0077\n' > /etc/systemd/system/relay.service.d/perms.conf
chmod 700 /var/lib/private/relay 2>/dev/null || true
find /var/lib/private/relay -type f -exec chmod 600 {} \; 2>/dev/null || true
find /var/lib/private/relay -type d -exec chmod 700 {} \; 2>/dev/null || true
chmod 600 /etc/relay.env
systemctl daemon-reload
systemctl restart relay
# 4) hardened updater: private temp dir, version recorded only after a successful install, fail-closed counter
cat > /usr/local/bin/relay-update.new << 'SMUPD'
#!/bin/sh
# Updates only with a signature made by the owner's admin key in the app; never rolls back.
# - Downloads go to a fresh private directory (0700, root-only, tmpfs), removed on exit.
# - Every step is checked and logged (journalctl -t relay-update).
# - A transaction journal (/var/lib/relay-version.pending) is written BEFORE install; while it exists, no signed file
#   with a version <= the journalled one is accepted. After a crash or power loss it is resolved at the next run.
# - "Healthy" means the functional self-test passes (status+SQLite, WebSocket, queue, signed sub/ack/del, delivery, UDP).
set -u
. /etc/relay.env
[ -n "$RELAY_ADMIN" ] && [ "$RELAY_ADMIN" != "__ADMIN__" ] || exit 0
B=https://raw.githubusercontent.com/DD-77B/sm-relay/main
V=/usr/local/bin/relay-verify
H=/usr/local/bin/relay-health
R=/opt/relay/relay.py
VF=/var/lib/relay-version
log() { logger -t relay-update "$*"; }
healthy() {
  for i in 1 2 3 4 5 6 7 8 9 10; do sleep 2; python3 "$H" && return 0; done
  return 1
}
W=$(mktemp -d /run/relay-update.XXXXXXXX) || { log "mktemp failed"; exit 1; }
chmod 700 "$W"
trap 'rm -rf "$W"' EXIT INT TERM
get() { curl -fsSL --proto '=https' --max-filesize 2000000 "$B/$1" -o "$W/$1"; }

# ---- 0) unfinished transaction from a previous run (crash / power loss) ----
if [ -f "$VF.pending" ]; then
  if healthy; then
    python3 "$V" recover "$R" "$VF"; rc=$?
    [ $rc -eq 0 ] && log "recovered: journalled version recorded" || log "recovered: journal discarded (rc=$rc)"
  elif [ -f "$R.prev" ]; then
    log "recovery: installed relay unhealthy, restoring previous version"
    mv -f "$R.prev" "$R" && systemctl restart relay
    python3 "$V" recover "$R" "$VF"; log "recovery: journal resolved after rollback"
  else
    log "ERROR: unhealthy relay with a pending journal and no backup; journal kept"
  fi
fi

# ---- 1) relay program ----
if get relay.py && get relay.sig && python3 "$V" check "$W/relay.py" "$W/relay.sig" "$RELAY_ADMIN" "$VF" relay; then
  if cmp -s "$W/relay.py" "$R"; then
    # installed earlier but never recorded: record only if it is actually healthy
    if healthy && python3 "$V" commit "$W/relay.sig" "$VF"; then log "recorded already-installed version"
    else log "ERROR: could not confirm/record the installed version"; fi
  elif python3 -m py_compile "$W/relay.py"; then
    if ! cp -p "$R" "$R.prev"; then
      log "ERROR: backup failed, update skipped"
    elif ! python3 "$V" pending "$W/relay.sig" "$W/relay.py" "$VF"; then
      log "ERROR: could not write the transaction journal, update skipped"
    elif ! install -m 0755 "$W/relay.py" "$R.new" || ! sync || ! mv -f "$R.new" "$R"; then
      rm -f "$R.new"; python3 "$V" recover "$R" "$VF"; log "ERROR: install failed, update skipped"
    elif systemctl restart relay && healthy; then
      sync
      if python3 "$V" commit "$W/relay.sig" "$VF"; then log "relay updated"
      else log "ERROR: healthy but recording the version failed; the journal keeps it protected, will retry"; fi
    else
      log "ERROR: new relay unhealthy, rolling back"
      mv -f "$R.prev" "$R" && systemctl restart relay && healthy && log "rolled back" || log "ERROR: rollback unhealthy"
      python3 "$V" recover "$R" "$VF"
    fi
  else
    log "ERROR: downloaded relay.py does not compile"
  fi
fi

# ---- 2) maintenance script (root, once per new signed version) ----
if get setup.sh && get setup.sig \
   && python3 "$V" check "$W/setup.sh" "$W/setup.sig" "$RELAY_ADMIN" /var/lib/relay-setup-version setup; then
  if sh "$W/setup.sh" > /var/log/relay-setup.log 2>&1; then
    python3 "$V" commit "$W/setup.sig" /var/lib/relay-setup-version && log "maintenance applied" \
      || log "ERROR: maintenance ran but recording its version failed"
  else
    log "ERROR: maintenance script failed (see /var/log/relay-setup.log), will retry"
  fi
fi
exit 0
SMUPD
cat > /usr/local/bin/relay-verify.new << 'SMVER'
#!/usr/bin/env python3
"""Signed-update gate for the SM relay (runs as root).

  check   FILE SIGFILE ADMINKEY VERSIONFILE KIND  owner's Ed25519 signature over "KIND|VERSION|sha256(FILE)" is valid
                                                  and VERSION is higher than BOTH the recorded version and any pending one
  pending SIGFILE FILE VERSIONFILE                write the transaction journal VERSIONFILE.pending = "VERSION SHA256"
                                                  (before the file is installed)
  commit  SIGFILE VERSIONFILE                     record VERSION and clear the journal (after a successful health check)
  recover INSTALLEDFILE VERSIONFILE               after a crash/power loss: if the installed file is the one in the
                                                  journal, record its version; otherwise discard the journal
A missing version file means 0. A version or journal file that exists but cannot be read or parsed fails closed.
All writes are atomic (temp file, fsync, rename, fsync of the directory)."""
import base64, hashlib, os, sys
from nacl.signing import VerifyKey


def b64d(s): return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def read_sig(path):
    ver, sig = open(path).read().split()[:2]
    ver = int(ver)
    if ver < 1:
        raise ValueError("version")
    return ver, sig


def read_int(path):
    try:
        with open(path) as f:
            txt = f.read().strip()
    except FileNotFoundError:
        return 0
    v = int(txt)
    if v < 0:
        raise ValueError("version")
    return v


def read_pending(verfile):
    try:
        with open(verfile + ".pending") as f:
            ver, digest = f.read().split()[:2]
    except FileNotFoundError:
        return None
    ver = int(ver)
    if ver < 1 or len(digest) != 64:
        raise ValueError("journal")
    return ver, digest


def write_atomic(path, text):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    d = os.open(os.path.dirname(path) or ".", os.O_RDONLY)
    try:
        os.fsync(d)
    finally:
        os.close(d)


def remove_atomic(path):
    try:
        os.remove(path)
    except FileNotFoundError:
        return
    d = os.open(os.path.dirname(path) or ".", os.O_RDONLY)
    try:
        os.fsync(d)
    finally:
        os.close(d)


def floor(verfile):
    p = read_pending(verfile)
    return max(read_int(verfile), p[0] if p else 0)


def main(a):
    if a[0] == "check" and len(a) == 6:
        _, code, sigfile, admin, verfile, kind = a
        if kind not in ("relay", "setup"):
            return 1
        ver, sig = read_sig(sigfile)
        VerifyKey(b64d(admin)).verify((kind + "|" + str(ver) + "|" + sha(code)).encode(), b64d(sig))
        return 0 if ver > floor(verfile) else 1
    if a[0] == "pending" and len(a) == 4:
        _, sigfile, code, verfile = a
        ver, _ = read_sig(sigfile)
        write_atomic(verfile + ".pending", "%d %s" % (ver, sha(code)))
        return 0
    if a[0] == "commit" and len(a) == 3:
        _, sigfile, verfile = a
        ver, _ = read_sig(sigfile)
        if ver <= read_int(verfile):
            return 1
        write_atomic(verfile, str(ver))
        remove_atomic(verfile + ".pending")
        return 0
    if a[0] == "recover" and len(a) == 3:
        _, installed, verfile = a
        try:
            p = read_pending(verfile)
        except Exception:                                # unreadable journal (disk damage): discard it, the
            remove_atomic(verfile + ".pending")          # recorded version stays the floor; logged by the caller
            return 4
        if not p:
            return 0
        if sha(installed) == p[1] and p[0] > read_int(verfile):
            write_atomic(verfile, str(p[0]))
            remove_atomic(verfile + ".pending")
            return 0
        remove_atomic(verfile + ".pending")              # the journalled file is not what is installed
        return 3
    return 2


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except Exception:
        sys.exit(1)
SMVER
cat > /usr/local/bin/relay-health.new << 'SMHLT'
#!/usr/bin/env python3
"""Functional self-test of the running relay (root, loopback only). Exit 0 only if all of these work:
status page + SQLite, WebSocket hello, queue creation, signed subscribe, send, push delivery, signed ack, signed delete,
and (if enabled) the UDP transport answering a handshake."""
import asyncio, base64, os, socket, sys
import aiohttp
from nacl.signing import SigningKey
from nacl.public import PrivateKey


def b64e(b): return base64.urlsafe_b64encode(b).decode().rstrip("=")


async def ws_roundtrip():
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=20)) as s:
        async with s.get("http://127.0.0.1:8080/") as r:
            assert r.status == 200 and (await r.text()).startswith("relay ok")
        async with s.ws_connect("http://127.0.0.1:8080/ws") as ws:
            async def recv():
                return await ws.receive_json(timeout=5)
            hello = await recv()
            assert hello.get("op") == "hello"
            nonce, rk = hello["nonce"], SigningKey.generate()
            sig = lambda *p: b64e(rk.sign("|".join((nonce,) + p).encode()).signature)
            await ws.send_json({"op": "new", "id": 1, "rk": b64e(rk.verify_key.encode()),
                                "dh": b64e(PrivateKey.generate().public_key.encode())})
            q = await recv()
            assert q.get("op") == "ok" and q.get("rid") and q.get("sid")
            rid, sid = q["rid"], q["sid"]
            await ws.send_json({"op": "sub", "id": 2, "rid": rid, "sig": sig("sub", rid)})
            assert (await recv()).get("op") == "ok"
            await ws.send_json({"op": "send", "id": 3, "sid": sid, "body": "healthcheck"})
            ok = mid = None
            for _ in range(6):
                m = await recv()
                if m.get("op") == "ok" and m.get("id") == 3:
                    ok = True
                if m.get("op") == "msg" and m.get("rid") == rid:
                    mid = m["mid"]
                if ok and mid:
                    break
            assert ok and mid
            await ws.send_json({"op": "ack", "id": 4, "rid": rid, "mid": mid, "sig": sig("ack", rid, str(mid))})
            assert (await recv()).get("op") == "ok"
            await ws.send_json({"op": "del", "id": 5, "rid": rid, "sig": sig("del", rid)})
            assert (await recv()).get("op") == "ok"


def udp_handshake():
    port = 0
    try:
        for line in open("/etc/relay.self"):
            if line.startswith("RELAY_UDP_PORT="):
                port = int(line.split("=", 1)[1])
    except OSError:
        return True
    if not port:
        return True
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    try:
        s.sendto(os.urandom(240), ("127.0.0.1", port))      # padded hello: 32-byte ephemeral key + padding
        data, _ = s.recvfrom(2048)
        return len(data) >= 60
    except OSError:
        return False
    finally:
        s.close()


if __name__ == "__main__":
    try:
        asyncio.run(ws_roundtrip())
        sys.exit(0 if udp_handshake() else 1)
    except Exception:
        sys.exit(1)
SMHLT
chmod 755 /usr/local/bin/relay-update.new /usr/local/bin/relay-verify.new /usr/local/bin/relay-health.new
mv -f /usr/local/bin/relay-health.new /usr/local/bin/relay-health
mv -f /usr/local/bin/relay-verify.new /usr/local/bin/relay-verify
mv -f /usr/local/bin/relay-update.new /usr/local/bin/relay-update
# 5) voice calls: TURN relay (coturn) + short-lived credentials from the relay
cat > /usr/local/bin/relay-calls-setup << 'SMCALLS'
#!/bin/sh
# Voice calls for SM: coturn as a TURN relay. Clients get 1-hour credentials from the relay (shared secret, TURN
# REST API scheme); audio is end-to-end encrypted in the app, coturn only forwards opaque packets.
# Phones never talk to each other directly (relay-only ICE), so neither side learns the other's IP address.
set -e
command -v turnserver >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y coturn
F=/etc/relay-turn.secret
if [ ! -s "$F" ]; then (umask 077; head -c 32 /dev/urandom | base64 | tr -d '/+=\n' > "$F"); fi
SEC=$(cat "$F")
IP=$(curl -s --max-time 5 http://169.254.169.254/hetzner/v1/metadata/public-ipv4 || true)
umask 077
cat > /etc/turnserver.conf << CONF
listening-port=3478
${IP:+external-ip=$IP}
min-port=49160
max-port=49260
use-auth-secret
static-auth-secret=$SEC
realm=sm
fingerprint
no-cli
no-tls
no-dtls
no-multicast-peers
denied-peer-ip=0.0.0.0-0.255.255.255
denied-peer-ip=10.0.0.0-10.255.255.255
denied-peer-ip=100.64.0.0-100.127.255.255
denied-peer-ip=127.0.0.0-127.255.255.255
denied-peer-ip=169.254.0.0-169.254.255.255
denied-peer-ip=172.16.0.0-172.31.255.255
denied-peer-ip=192.168.0.0-192.168.255.255
user-quota=4
total-quota=200
max-bps=256000
stale-nonce=600
no-stdout-log
log-file=/dev/null
CONF
chown turnserver:turnserver /etc/turnserver.conf 2>/dev/null || chmod 644 /etc/turnserver.conf
[ -f /etc/default/coturn ] && sed -i 's/^#\?TURNSERVER_ENABLED=.*/TURNSERVER_ENABLED=1/' /etc/default/coturn
systemctl enable coturn
systemctl restart coturn
ufw allow 3478/udp
ufw allow 3478/tcp
ufw allow 49160:49260/udp
grep -q '^RELAY_TURN_SECRET=' /etc/relay.self || printf 'RELAY_TURN_SECRET=%s\nRELAY_TURN_PORT=3478\n' "$SEC" >> /etc/relay.self
chmod 600 /etc/relay.self
systemctl restart relay
echo "calls ready"
SMCALLS
chmod 755 /usr/local/bin/relay-calls-setup
/usr/local/bin/relay-calls-setup
echo "maintenance 7 done"
