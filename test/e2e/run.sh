#!/bin/sh
# End-to-end test on a Docker host (the NAS, or the runner in CI): a throwaway
# systemd "VPS" with two networks (eth0 = "internet", eth1 = "private network")
# and a client container that runs secure-setup against it. Covers: detection,
# nftables install, sshd hardening, Cloudflare ranges, apply + confirm,
# verification that the public port is closed, the automatic rollback, and
# undo.
# Usage: test/e2e/run.sh          (DOCKER_CONTEXT defaults to nas-docker)
#        E2E_IPV6=1 test/e2e/run.sh    the same over the server's IPv6 addresses
#        E2E_POST_QUANTUM=1 E2E_SERVER_IMAGE=secure-setup-e2e-server:trixie test/e2e/run.sh
#            with post_quantum_only, against a server image built from
#            Debian 13 (--build-arg DEBIAN=trixie), whose OpenSSH has ML-KEM
set -eu
cd "$(dirname "$0")/../.."
ctx=${DOCKER_CONTEXT:-nas-docker}
d() { docker --context "$ctx" "$@"; }
id="ss-e2e-$$"
srv="$id-server"; cli="$id-client"; pub="$id-a-public"; prv="$id-b-private"
cleanup() {
	d rm -f "$srv" "$cli" >/dev/null 2>&1 || true
	d network rm "$pub" "$prv" >/dev/null 2>&1 || true
}
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

echo "== build linux binary"
bin=${E2E_BINARY:-/tmp/secure-setup-linux-amd64}
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o "$bin" .

# Debian 12's OpenSSH (the default image) has no ML-KEM, so the run's own
# connection is classical there; post_quantum_only needs a newer server.
pq=${E2E_POST_QUANTUM:-0}
image=${E2E_SERVER_IMAGE:-secure-setup-e2e-server}
pqjson=false
[ "$pq" = 1 ] && pqjson=true

echo "== start server and client"
# With E2E_IPV6=1 both networks also carry IPv6, and the run reaches the
# server at those addresses only: the path of a server without public IPv4.
v6=${E2E_IPV6:-0}
if [ "$v6" = 1 ]; then
	d network create --ipv6 --subnet "${E2E_SUBNET_PUBLIC:-10.250.100.0/24}" --subnet "${E2E_SUBNET6_PUBLIC:-fd00:250:100::/64}" "$pub" >/dev/null
	d network create --ipv6 --subnet "${E2E_SUBNET_PRIVATE:-10.250.101.0/24}" --subnet "${E2E_SUBNET6_PRIVATE:-fd00:250:101::/64}" "$prv" >/dev/null
	addr=GlobalIPv6Address; daddr="ip6 daddr"
else
	d network create --subnet "${E2E_SUBNET_PUBLIC:-10.250.100.0/24}" "$pub" >/dev/null
	d network create --subnet "${E2E_SUBNET_PRIVATE:-10.250.101.0/24}" "$prv" >/dev/null
	addr=IPAddress; daddr="ip daddr"
fi
# Pinned names: a container restarted by its policy (the simulated reboot) can
# otherwise get its two cards in the other order (Docker 28 or newer).
ifname=com.docker.network.endpoint.ifname
d run -d --name "$srv" --restart unless-stopped --privileged --hostname e2e-vps --network "name=$pub,driver-opt=$ifname=eth0" "$image" >/dev/null
d network connect --driver-opt "$ifname=eth1" "$prv" "$srv"
d run -d --name "$cli" --network "$pub" secure-setup-e2e-client >/dev/null
d network connect "$prv" "$cli"
d cp "$bin" "$cli:/usr/local/bin/secure-setup"
d exec "$cli" sh -c 'mkdir -p /root/.ssh && chmod 700 /root/.ssh && ssh-keygen -q -t ed25519 -N "" -f /root/.ssh/id_ed25519'
pubkey=$(d exec "$cli" cat /root/.ssh/id_ed25519.pub)
d exec "$srv" sh -c "mkdir -p /root/.ssh && printf '%s\n' '$pubkey' > /root/.ssh/authorized_keys && chmod 600 /root/.ssh/authorized_keys"
pubip=$(d inspect -f "{{(index .NetworkSettings.Networks \"$pub\").$addr}}" "$srv")
prvip=$(d inspect -f "{{(index .NetworkSettings.Networks \"$prv\").$addr}}" "$srv")
[ -n "$pubip" ] && [ -n "$prvip" ] || fail "the server has no address on both networks"
# How the tool prints address and port: brackets around an IPv6 address.
if [ "$v6" = 1 ]; then pubhp="[$pubip]:22"; else pubhp="$pubip:22"; fi
echo "   server public $pubip (eth0), private $prvip (eth1)"
for i in $(seq 1 30); do
	if d exec "$srv" systemctl is-active --quiet ssh 2>/dev/null; then break; fi
	sleep 1
done
d exec "$srv" systemctl is-active --quiet ssh || fail "sshd did not start in the server container"
d exec "$cli" nc -z -w 5 "$pubip" 22 || fail "public ssh not reachable before the run"
d exec "$cli" nc -z -w 5 "$prvip" 22 || fail "private ssh not reachable before the run"

echo "== run 1: apply (existing private network stands in for the tailnet)"
# The plan names no real server: --host gives the address, and --host-key the
# key the server must present, here its Ed25519 key, which is not the kind a
# connection asks for first.
d exec -i "$cli" sh -c 'cat > /root/plan.json' <<JSON
{
  "update_system": true,
  "reboot": true,
  "post_quantum_only": $pqjson,
  "server": {"host": "192.0.2.1", "port": 22, "user": "root", "key_path": "/root/.ssh/id_ed25519"},
  "tailscale": {"admin_interface": "eth1", "udp_port": 41641, "use_existing_network": true, "admin_address": "$prvip"},
  "firewall": {"web_ports": [443], "public_tcp_ports": [2525], "allow_ping": true, "tailnet_ports": [22, 8080], "rollback_seconds": 30, "cloudflare_sync": true},
  "ssh": {"harden": true, "add_local_key": true}
}
JSON
fp=$(d exec "$srv" ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub | awk '{print $2}')
if d exec "$cli" secure-setup apply -f /root/plan.json --host "$pubip" --host-key "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" --yes >/tmp/e2e-run1-pin.log 2>&1; then
	cat /tmp/e2e-run1-pin.log; fail "a host key other than the pinned one was accepted"
fi
grep -q "host key mismatch.*the pinned host key is SHA256:AAAA" /tmp/e2e-run1-pin.log || { cat /tmp/e2e-run1-pin.log; fail "the wrong pin was not reported as a host key mismatch"; }
d exec "$srv" test -e /var/lib/secure-setup && fail "the server was touched although its host key was not the pinned one"
echo "   a wrong --host-key stops the run before the server is touched"
d exec "$cli" secure-setup apply -f /root/plan.json --host "$pubip" --host-key "$fp" --yes 2>&1 | tee /tmp/e2e-run1.log
grep -q "The server is locked down" /tmp/e2e-run1.log || fail "run 1 did not report success"
grep -qF "applying /root/plan.json to $pubhp" /tmp/e2e-run1.log || fail "--host did not replace the plan's address"
grep -q "==> Update the system" /tmp/e2e-run1.log && ! grep -q "Update the system: skipped" /tmp/e2e-run1.log || fail "run 1 did not update the system first"
grep -q "the server rebooted and is reachable over the private network again" /tmp/e2e-run1.log || fail "run 1 did not reboot"
grep -q "after the reboot: rules loaded, nftables enabled at boot" /tmp/e2e-run1.log || fail "run 1 did not check the server after the reboot"
echo "   rebooted (container restart) and the lockdown came back on its own"

echo "== assertions after run 1"
if d exec "$cli" nc -z -w 5 "$pubip" 22; then fail "public ssh still open"; else echo "   public ssh blocked"; fi
d exec "$cli" nc -z -w 5 "$prvip" 22 && echo "   private ssh open"
d exec "$cli" nc -z -w 5 "$prvip" 8080 2>/dev/null && fail "nothing listens on 8080, nc should not connect" || true
d exec "$srv" nft list chain inet secure_setup input | grep -Eq "iifname \"eth1\" $daddr $prvip tcp dport \\{ 22, 8080 \\} counter packets [0-9]+ bytes [0-9]+ accept" || fail "admin rule not bound to $prvip on eth1"
echo "   tailnet rule present, bound to $prvip"
# A port the plan opens to everyone lets the connection attempt through to
# the server (nothing listens, so it is refused at once); the port next to
# it is dropped like everything else.
out=$(d exec "$cli" nc -z -v -w 5 "$pubip" 2525 2>&1 || true)
echo "$out" | grep -qi "refused" || fail "public port 2525 is not open: $out"
out=$(d exec "$cli" nc -z -v -w 5 "$pubip" 2526 2>&1 || true)
echo "$out" | grep -qi "timed out" || fail "port 2526 is not dropped: $out"
echo "   public port 2525 open to everyone, 2526 dropped"
d exec "$srv" nft list set inet secure_setup cloudflare_v4 | grep -q '173.245.48.0/20' && echo "   cloudflare set populated"
d exec "$srv" sh -c 'systemctl is-enabled nftables' | grep -q enabled && echo "   nftables.service enabled"
d exec "$srv" systemctl is-active --quiet secure-setup-cloudflare-sync.timer && echo "   cloudflare sync timer active"
d exec "$srv" systemctl is-active --quiet secure-setup-rollback.timer && fail "rollback timer still armed" || echo "   rollback timer cancelled"
d exec "$srv" test -f /etc/ssh/sshd_config.d/00-secure-setup.conf && echo "   sshd drop-in present"
d exec "$srv" sh -c 'sshd -T | grep -qi "^passwordauthentication no"' && echo "   sshd password auth off"
ssh_cli() { d exec "$cli" ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 -i /root/.ssh/id_ed25519 "$@"; }
if [ "$pq" = 1 ]; then
	grep -q "key exchange mlkem768x25519-sha256: post-quantum" /tmp/e2e-run1.log || fail "run 1 did not report its post-quantum key exchange"
	grep -q "sshd's effective policy: post-quantum key exchange only" /tmp/e2e-run1.log || fail "run 1 did not verify that sshd accepts post-quantum key exchange only"
	grep -q "the running sshd takes no classical key exchange and offers ML-KEM (checked with a handshake)" /tmp/e2e-run1.log || fail "run 1 did not ask the running sshd for a classical key exchange"
	kex=$(d exec "$srv" sh -c 'sshd -T' | awk 'tolower($1)=="kexalgorithms"{print $2}')
	case ",$kex," in *,curve25519-sha256,* | *ecdh-sha2* | *diffie-hellman*) fail "sshd still offers classical key exchange: $kex" ;; esac
	# A client that knows classical key exchange only is refused; the
	# client image's OpenSSH 9.2 still gets in, with NTRU Prime.
	if out=$(ssh_cli -o KexAlgorithms=curve25519-sha256 "root@$prvip" true 2>&1); then fail "a classical key exchange was accepted"; fi
	echo "$out" | grep -q "no matching key exchange method" || fail "a classical client failed for another reason: $out"
	# The debug line comes before the login, so the login must succeed too.
	out=$(ssh_cli -v "root@$prvip" true 2>&1) || fail "OpenSSH 9.2 could not log in: $out"
	echo "$out" | grep -q "kex: algorithm: sntrup761x25519-sha512" || fail "OpenSSH 9.2 did not use NTRU Prime: $out"
	echo "   sshd: post-quantum key exchange only ($kex); a classical client is refused, OpenSSH 9.2 gets in with NTRU Prime"
else
	grep -q "key exchange curve25519-sha256 is not post-quantum: the server's sshd does not offer mlkem768x25519-sha256" /tmp/e2e-run1.log || fail "run 1 did not name its classical key exchange"
	echo "   run 1 named its classical key exchange (this OpenSSH has no ML-KEM)"
fi
d exec "$srv" grep -q 'Managed by secure-setup' /etc/nftables.conf && echo "   /etc/nftables.conf persisted"
d exec "$srv" test -f /etc/nftables.conf.secure-setup.bak && echo "   previous nftables.conf backed up"
# Automatic updates (on by default): apt sees the setting, its timer runs,
# and unattended-upgrades accepts the configuration.
grep -q "security updates install by themselves every day" /tmp/e2e-run1.log || fail "run 1 did not turn on automatic updates"
d exec "$srv" sh -c 'apt-config dump | grep -q "^APT::Periodic::Unattended-Upgrade \"1\";"' || fail "apt does not have unattended upgrades on"
d exec "$srv" systemctl is-active --quiet apt-daily-upgrade.timer || fail "apt-daily-upgrade.timer is not running"
d exec "$srv" unattended-upgrade --dry-run || fail "unattended-upgrade does not run with this configuration"
d exec "$srv" sh -c 'apt-config dump | grep -q "Origins-Pattern:: \"origin=Tailscale\";"' || fail "unattended-upgrades leaves Tailscale's repository alone"
echo "   automatic security updates on (unattended-upgrades)"

echo "== status of the locked-down server"
# -f: the address comes from the plan, here the private network's address.
d exec "$cli" secure-setup status -f /root/plan.json >/tmp/e2e-status.log 2>&1 || { cat /tmp/e2e-status.log; fail "status found problems after run 1"; }
sed 's/^/   /' /tmp/e2e-status.log
grep -q "TCP 22, 8080 on eth1 to $prvip only" /tmp/e2e-status.log || fail "status does not show the admin rule"
grep -Eq "TCP 443 from Cloudflare only \\([0-9]+ IPv4 and [0-9]+ IPv6 ranges, refreshed daily\\)" /tmp/e2e-status.log || fail "status does not show the web rule"
grep -q "TCP 2525, open to the whole internet" /tmp/e2e-status.log || fail "status does not show the public port"
grep -q "port 22, keys only" /tmp/e2e-status.log || fail "status does not show the sshd policy"
grep -q "Updates *install by themselves" /tmp/e2e-status.log || fail "status does not show the automatic updates"
grep -q "No problems found" /tmp/e2e-status.log || fail "status did not end with its verdict"
if [ "$pq" = 1 ]; then
	grep -q "Post-quantum     SSH: post-quantum key exchange only; this connection mlkem768x25519-sha256" /tmp/e2e-status.log || fail "status does not show the post-quantum-only sshd"
else
	grep -q "this connection curve25519-sha256" /tmp/e2e-status.log && grep -q "sshd offers NTRU Prime but no ML-KEM key exchange" /tmp/e2e-status.log || fail "status does not show what is missing for post-quantum SSH"
fi
d exec "$cli" secure-setup status --host "$prvip" --key /root/.ssh/id_ed25519 --json >/tmp/e2e-status.json 2>/dev/null || fail "status --json failed"
grep -q '"ok": true' /tmp/e2e-status.json && grep -q '"admin_address": "'"$prvip"'"' /tmp/e2e-status.json || { cat /tmp/e2e-status.json; fail "status --json lacks the verdict or the admin address"; }
grep -q '"sshd_source": "running"' /tmp/e2e-status.json || { cat /tmp/e2e-status.json; fail "status did not ask the running sshd for its key exchanges"; }
# Something breaks: status names it and exits with 1.
d exec "$srv" systemctl disable -q nftables
if d exec "$cli" secure-setup status -f /root/plan.json >/tmp/e2e-status-bad.log 2>&1; then cat /tmp/e2e-status-bad.log; fail "status missed a disabled nftables.service"; fi
grep -q "nftables.service is not enabled at boot" /tmp/e2e-status-bad.log || { cat /tmp/e2e-status-bad.log; fail "status did not name the problem"; }
d exec "$srv" systemctl enable -q nftables
echo "   status reports the lockdown, as text and JSON, and names a problem"

echo "== run 2: rules that would lock us out must roll back"
d exec -i "$cli" sh -c 'cat > /root/plan-bad.json' <<JSON
{
  "server": {"host": "$prvip", "port": 22, "user": "root", "key_path": "/root/.ssh/id_ed25519"},
  "update_system": false,
  "auto_updates": false,
  "reboot": false,
  "tailscale": {"admin_interface": "eth0", "udp_port": 41641, "use_existing_network": true, "admin_address": "$prvip"},
  "firewall": {"web_ports": [443], "allow_ping": true, "tailnet_ports": [22], "rollback_seconds": 30, "cloudflare_sync": true, "wan_interface": "eth1", "wan_interface_override": true},
  "ssh": {"harden": false, "add_local_key": false}
}
JSON
t0=$(date +%s)
if d exec "$cli" secure-setup apply -f /root/plan-bad.json --yes >/tmp/e2e-run2.log 2>&1; then
	cat /tmp/e2e-run2.log; fail "run 2 should have failed"
fi
took=$(($(date +%s) - t0))
tail -8 /tmp/e2e-run2.log
grep -q "rolled back" /tmp/e2e-run2.log || fail "run 2 did not report the rollback"
# The window is 30 s. Waiting it out a second time took well over 70 s.
[ "$took" -lt 60 ] || fail "run 2 took ${took}s: it did not end once the server had rolled back"
echo "   ended after ${took}s, once the server had rolled back"
d exec "$cli" nc -z -w 5 "$prvip" 22 && echo "   private ssh open again after rollback"
d exec "$srv" nft list chain inet secure_setup input | grep -Eq "iifname \"eth1\" $daddr $prvip tcp dport \\{ 22, 8080 \\} counter packets [0-9]+ bytes [0-9]+ accept" || fail "run 1 rules not restored"
echo "   previous (run 1) rules restored"
if d exec "$cli" nc -z -w 5 "$pubip" 22; then fail "public ssh open after rollback"; else echo "   public ssh still blocked"; fi
d exec "$srv" test -f /var/lib/secure-setup/rolled-back && echo "   rollback marker written"

echo "== undo"
d exec "$cli" secure-setup undo -f /root/plan.json --yes 2>&1 | sed 's/^/   /'
d exec "$srv" nft list table inet secure_setup >/dev/null 2>&1 && fail "table still present after undo" || echo "   table removed"
d exec "$cli" nc -z -w 5 "$pubip" 22 && echo "   public ssh open again"
d exec "$srv" test -f /etc/ssh/sshd_config.d/00-secure-setup.conf && fail "sshd drop-in still present" || echo "   sshd drop-in removed"
d exec "$srv" sh -c 'sshd -T' | grep -qi "^kexalgorithms .*curve25519-sha256" || fail "sshd's key exchanges are not back to its defaults"
d exec "$srv" test -f /etc/apt/apt.conf.d/52secure-setup-auto-upgrades && fail "automatic updates still on after undo" || echo "   automatic updates switched off"
d exec "$srv" systemctl is-enabled secure-setup-cloudflare-sync.timer >/dev/null 2>&1 && fail "sync timer still enabled" || echo "   sync timer removed"
if d exec "$cli" secure-setup status --host "$pubip" --key /root/.ssh/id_ed25519 >/tmp/e2e-status-undone.log 2>&1; then cat /tmp/e2e-status-undone.log; fail "status sees a lockdown after undo"; fi
grep -q "nothing of secure-setup is in place" /tmp/e2e-status-undone.log || { cat /tmp/e2e-status-undone.log; fail "status after undo"; }
echo "   status: nothing of secure-setup is in place"
echo
echo "E2E PASSED"
