package remote

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/niklas-schmidt-dev/secure-setup/internal/sshx"
)

const dropInPath = "/etc/ssh/sshd_config.d/00-secure-setup.conf"

// RevertSSHDScript undoes HardenSSHD; undo runs it too.
const RevertSSHDScript = "rm -f " + dropInPath + "\n" +
	"sed -i '/^" + includeMarker + "$/{N;d;}' /etc/ssh/sshd_config 2>/dev/null || true\n" +
	"systemctl reload-or-restart ssh 2>/dev/null || systemctl reload-or-restart sshd\n"

// AuthorizedKeys returns the user's authorized_keys content as sshd would
// read it: as that user, and empty when a symlink or a group- or
// world-writable home, ~/.ssh or file would make sshd ignore it.
func AuthorizedKeys(ctx context.Context, c Host, user string) (string, error) {
	script := fmt.Sprintf(`u=%s
home=$(getent passwd "$u" | cut -d: -f6)
[ -n "$home" ] || exit 0
f="$home/.ssh/authorized_keys"
[ -f "$f" ] && [ ! -L "$f" ] && [ ! -L "$home/.ssh" ] || exit 0
[ -z "$(find "$home" "$home/.ssh" "$f" -maxdepth 0 -perm /022 2>/dev/null)" ] || exit 0
if command -v runuser >/dev/null 2>&1; then
	runuser -u "$u" -- head -c 1048576 -- "$f" 2>/dev/null || true
else
	head -c 1048576 -- "$f" 2>/dev/null || true
fi`, sshx.Quote(user))
	return c.Output(ctx, script)
}

// AddAuthorizedKey appends one public key line for user.
func AddAuthorizedKey(ctx context.Context, c Host, user, line string, onLine func(string)) error {
	script := fmt.Sprintf(`
user=%s
home=$(getent passwd "$user" | cut -d: -f6)
[ -n "$home" ] || { echo "no home directory for $user" >&2; exit 1; }
mkdir -p "$home/.ssh"
chmod 700 "$home/.ssh"
touch "$home/.ssh/authorized_keys"
chmod 600 "$home/.ssh/authorized_keys"
printf '%%s\n' %s >> "$home/.ssh/authorized_keys"
chown -R "$user": "$home/.ssh"
echo "added public key to $home/.ssh/authorized_keys"
`, sshx.Quote(user), sshx.Quote(strings.TrimSpace(line)))
	if err := c.Script(ctx, script, onLine); err != nil {
		return fmt.Errorf("add authorized key: %w", err)
	}
	return nil
}

// includeMarker precedes the Include line secure-setup adds, so revert and
// undo can remove exactly that line again.
const includeMarker = "# secure-setup: added the next line"

// applySSHDScript validates the configuration with the drop-in in place and
// reloads sshd. If sshd rejects it, the drop-in and the Include line are
// removed again so the next sshd start sees the previous configuration.
const applySSHDScript = `
added=0
if ! grep -Eq '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf' /etc/ssh/sshd_config; then
	tmp=$(mktemp)
	{ echo '` + includeMarker + `'; echo 'Include /etc/ssh/sshd_config.d/*.conf'; cat /etc/ssh/sshd_config; } > "$tmp"
	cat "$tmp" > /etc/ssh/sshd_config
	rm -f "$tmp"
	added=1
	echo "added Include for sshd_config.d to /etc/ssh/sshd_config"
fi
sshd_bin=$(command -v sshd || echo /usr/sbin/sshd)
if ! "$sshd_bin" -t; then
	rm -f ` + dropInPath + `
	if [ "$added" = 1 ]; then sed -i '/^` + includeMarker + `$/{N;d;}' /etc/ssh/sshd_config; fi
	echo "sshd rejected the hardened configuration; it was left unchanged" >&2
	exit 1
fi
systemctl reload-or-restart ssh 2>/dev/null || systemctl reload-or-restart sshd
"$sshd_bin" -T 2>/dev/null | awk 'tolower($1)=="passwordauthentication"||tolower($1)=="permitrootlogin"||tolower($1)=="kbdinteractiveauthentication"{print "sshd: "tolower($1)" "$2}'
`

// unchangedError is a HardenSSHD error from before it wrote anything.
type unchangedError struct{ error }

func (e unchangedError) Unwrap() error { return e.error }

// SSHDUnchanged reports whether err came from HardenSSHD before it wrote
// anything. There is nothing to restore then, and its prev may not be what
// the server has: restoring it could delete an earlier run's drop-in.
func SSHDUnchanged(err error) bool {
	var u unchangedError
	return errors.As(err, &u)
}

// HardenSSHD installs the key-only drop-in and reloads sshd. It only
// tightens: a stricter PermitRootLogin already in effect is kept. With
// pqOnly the drop-in also limits key exchange to the post-quantum ones sshd
// offers. prev is the drop-in an earlier run left behind ("" if there was
// none); pass it to RestoreSSHD to undo only this run's change, unless
// SSHDUnchanged(err).
func HardenSSHD(ctx context.Context, c Host, pqOnly bool, onLine func(string)) (prev string, err error) {
	old, err := c.Output(ctx, "if [ -f "+dropInPath+" ]; then echo present; cat "+dropInPath+"; fi")
	if err != nil {
		return "", unchangedError{fmt.Errorf("read the current sshd drop-in: %w", err)}
	}
	if rest, ok := strings.CutPrefix(old, "present\n"); ok {
		prev = rest
	}
	cur, err := c.Output(ctx, `sshd_bin=$(command -v sshd || echo /usr/sbin/sshd); "$sshd_bin" -T 2>/dev/null | awk 'tolower($1)=="permitrootlogin"{print $2; exit}'`)
	if err != nil {
		return prev, unchangedError{fmt.Errorf("read the current sshd policy: %w", err)}
	}
	conf := asset("sshd-hardening.conf")
	switch cur = strings.TrimSpace(cur); cur {
	case "no", "forced-commands-only":
		conf = strings.Replace(conf, "PermitRootLogin prohibit-password", "PermitRootLogin "+cur, 1)
		onLine("keeping the stricter PermitRootLogin " + cur)
	}
	if pqOnly {
		keep, err := PostQuantumSSHD(ctx, c)
		if err != nil {
			return prev, unchangedError{err}
		}
		conf += "# post_quantum_only: no key exchange without a post-quantum part.\nKexAlgorithms " + strings.Join(keep, ",") + "\n"
		onLine("key exchange limited to " + strings.Join(keep, ", "))
	}
	if err := c.WriteFile(ctx, dropInPath, []byte(conf), "0644"); err != nil {
		return prev, err
	}
	onLine("wrote " + dropInPath)
	if err := c.Script(ctx, applySSHDScript, onLine); err != nil {
		if prev != "" {
			// The script removed the rejected drop-in; put the earlier one back.
			_ = c.WriteFile(ctx, dropInPath, []byte(prev), "0644")
		}
		return prev, fmt.Errorf("apply sshd hardening: %w", err)
	}
	return prev, nil
}

// SSHDKex lists the key exchanges sshd offers, in its order of preference.
func SSHDKex(ctx context.Context, c Host) ([]string, error) {
	out, err := c.Output(ctx, `sshd_bin=$(command -v sshd || echo /usr/sbin/sshd); "$sshd_bin" -T 2>/dev/null | awk 'tolower($1)=="kexalgorithms"{print $2; exit}'`)
	if err != nil {
		return nil, fmt.Errorf("read sshd's key exchanges: %w", err)
	}
	return strings.FieldsFunc(out, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }), nil
}

// MLKEMHint says where sshd gets ML-KEM key exchange from.
const MLKEMHint = "OpenSSH 9.9 and later have it (Debian 13, Ubuntu 26.04, RHEL 10); on RHEL 9 and its rebuilds, `update-crypto-policies --set DEFAULT:PQ` and a restart of sshd turn it on"

// PostQuantumSSHD lists the post-quantum key exchanges sshd offers, which
// post_quantum_only keeps, and fails when ML-KEM is not among them.
func PostQuantumSSHD(ctx context.Context, c Host) ([]string, error) {
	offered, err := SSHDKex(ctx, c)
	if err != nil {
		return nil, err
	}
	return postQuantumKex(offered)
}

// postQuantumKex picks the post-quantum key exchanges out of what sshd
// offers. It fails without ML-KEM: secure-setup's own client and current
// OpenSSH clients use that one, and NTRU Prime alone would lock them out.
func postQuantumKex(offered []string) ([]string, error) {
	var keep []string
	for _, k := range sshx.PostQuantumKex {
		if slices.Contains(offered, k) {
			keep = append(keep, k)
		}
	}
	if slices.Contains(keep, ssh.KeyExchangeMLKEM768X25519) {
		return keep, nil
	}
	has := "no post-quantum key exchange at all"
	if len(keep) > 0 {
		has = "only " + strings.Join(keep, ", ")
	}
	return nil, fmt.Errorf("post_quantum_only needs sshd to offer %s, without which secure-setup itself could not log in any more, but it offers %s. %s", ssh.KeyExchangeMLKEM768X25519, has, MLKEMHint)
}

// VerifyPostQuantumSSHD fails when sshd still offers a key exchange without
// a post-quantum part.
func VerifyPostQuantumSSHD(ctx context.Context, c Host) error {
	offered, err := SSHDKex(ctx, c)
	if err != nil {
		return err
	}
	if len(offered) == 0 {
		return errors.New("sshd -T shows no key exchanges")
	}
	var classical []string
	for _, k := range offered {
		if !sshx.IsPostQuantumKex(k) {
			classical = append(classical, k)
		}
	}
	if len(classical) > 0 {
		return fmt.Errorf("sshd still offers key exchange without a post-quantum part (%s); a KexAlgorithms line in /etc/ssh/sshd_config before its Include overrides the drop-in", strings.Join(classical, ", "))
	}
	return nil
}

// RunningSSHDKex asks the running sshd on laddr:port which key exchanges
// it offers (protocol markers left out) and, offered classical key
// exchanges only, which one it takes ("" when it refuses them all). Unlike
// sshd -T, this sees options given on sshd's command line.
//
// The question comes from the server itself, with its own OpenSSH client,
// which speaks every key exchange OpenSSH has. The server must route a TCP
// connection to laddr:port to itself (ip route get, with policy rules on
// protocol and port; Debian 12's iproute2 rejects "ipproto tcp", hence
// 6), so the connection
// never leaves it and nobody on the network can answer in sshd's place;
// over SSH, c is the run's authenticated session. NAT rules on the server
// are trusted like its sshd: whoever can change them can replace sshd.
func RunningSSHDKex(ctx context.Context, c Host, laddr string, port int) (offered []string, took string, err error) {
	if out, err := c.Output(ctx, fmt.Sprintf("ip route get %s ipproto 6 dport %d 2>/dev/null", sshx.Quote(laddr), port)); err != nil || !strings.HasPrefix(strings.TrimSpace(out), "local ") {
		return nil, "", fmt.Errorf("%s is not routed to this server itself, so asking sshd there could reach another machine", laddr)
	}
	out, err := c.Output(ctx, "ssh -Q kex")
	if err != nil {
		return nil, "", fmt.Errorf("the server's ssh client (openssh-client) is needed to ask its running sshd: %w", err)
	}
	var classical []string
	for _, k := range strings.Fields(out) {
		// A hybrid that IsPostQuantumKex does not know yet is offered
		// here too; sshd taking it fails the check, which is the safe side.
		if !sshx.IsPostQuantumKex(k) {
			classical = append(classical, k)
		}
	}
	if len(classical) == 0 {
		return nil, "", fmt.Errorf("the server's ssh client lists no classical key exchange to ask sshd with (%q)", out)
	}
	// No configuration and no authentication method: the answer is sshd's
	// list and the key exchange, then a refused login. "; true" keeps that
	// from failing.
	out, err = c.Output(ctx, "ssh -vv -F none -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o GlobalKnownHostsFile=/dev/null -o ConnectTimeout=10 "+
		"-o PubkeyAuthentication=no -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no -o GSSAPIAuthentication=no -o HostbasedAuthentication=no "+
		"-o KexAlgorithms="+strings.Join(classical, ",")+fmt.Sprintf(" -p %d ", port)+sshx.Quote(laddr)+" true 2>&1; true")
	if err != nil {
		return nil, "", fmt.Errorf("ask sshd for its key exchanges: %w", err)
	}
	return runningKexAnswer(out)
}

// runningKexAnswer reads the ssh -vv output of RunningSSHDKex.
func runningKexAnswer(out string) (offered []string, took string, err error) {
	lines := strings.Split(out, "\n")
	seen := false
	for i, l := range lines {
		if strings.Contains(l, "peer server KEXINIT proposal") && i+1 < len(lines) {
			if _, list, ok := strings.Cut(lines[i+1], "KEX algorithms: "); ok {
				seen = true
				for _, k := range strings.Split(strings.TrimSpace(list), ",") {
					if k != "" && !kexMarker(k) {
						offered = append(offered, k)
					}
				}
			}
		}
		if _, k, ok := strings.Cut(l, "kex: algorithm: "); ok && strings.TrimSpace(k) != "(no match)" {
			took = strings.TrimSpace(k)
		}
	}
	if !seen {
		last := ""
		for _, l := range lines {
			if l = strings.TrimSpace(l); l != "" {
				last = l
			}
		}
		return nil, "", fmt.Errorf("no key exchange answer from sshd: %s", Printable(last))
	}
	return offered, took, nil
}

// SSHDClassicalKex names a key exchange without a post-quantum part that
// the running sshd on laddr:port takes or offers, or returns "" when there
// is none. See RunningSSHDKex.
func SSHDClassicalKex(ctx context.Context, c Host, laddr string, port int) (string, error) {
	offered, took, err := RunningSSHDKex(ctx, c, laddr, port)
	if err != nil || took != "" {
		return took, err
	}
	for _, k := range offered {
		if !sshx.IsPostQuantumKex(k) {
			return k, nil
		}
	}
	return "", nil
}

// kexMarker reports whether name is one of the protocol extensions that
// ride along in the key exchange list (RFC 8308, OpenSSH's strict KEX)
// rather than a key exchange.
func kexMarker(name string) bool {
	return strings.HasPrefix(name, "ext-info-") || strings.HasPrefix(name, "kex-strict-")
}

// RestoreSSHD undoes one HardenSSHD call: it puts back the drop-in an
// earlier run left (prev), or removes the drop-in and Include line when
// there was none.
func RestoreSSHD(ctx context.Context, c Host, prev string, onLine func(string)) error {
	if prev == "" {
		return RevertSSHD(ctx, c, onLine)
	}
	if err := c.WriteFile(ctx, dropInPath, []byte(prev), "0644"); err != nil {
		return fmt.Errorf("restore sshd drop-in: %w", err)
	}
	if err := c.Script(ctx, "systemctl reload-or-restart ssh 2>/dev/null || systemctl reload-or-restart sshd\necho \"restored the earlier "+dropInPath+"\"", onLine); err != nil {
		return fmt.Errorf("restore sshd drop-in: %w", err)
	}
	return nil
}

// VerifySSHD checks the policy sshd applies to a login by user from each
// peer address on laddr:port, Match blocks included, and fails when any of
// them still allows password or keyboard-interactive authentication, or
// does not show it at all.
func VerifySSHD(ctx context.Context, c Host, user, laddr string, port int, peers ...string) error {
	for _, peer := range peers {
		spec := fmt.Sprintf("user=%s,host=%s,addr=%s,laddr=%s,lport=%d", user, peer, peer, laddr, port)
		out, err := c.Output(ctx, `sshd_bin=$(command -v sshd || echo /usr/sbin/sshd); "$sshd_bin" -T -C `+sshx.Quote(spec))
		if err != nil {
			return fmt.Errorf("sshd -T -C %s: %w", spec, err)
		}
		seen := 0
		for _, line := range strings.Split(out, "\n") {
			// OpenSSH 10.4 and later print the keywords as sshd_config
			// spells them (PasswordAuthentication), earlier versions in
			// lower case.
			f := strings.Fields(line)
			if len(f) != 2 {
				continue
			}
			switch k := strings.ToLower(f[0]); k {
			case "passwordauthentication", "kbdinteractiveauthentication":
				seen++
				if f[1] != "no" {
					return fmt.Errorf("sshd still allows %s for %s from %s (an earlier directive or a Match block overrides the drop-in)", k, user, peer)
				}
			}
		}
		if seen < 2 {
			return fmt.Errorf("sshd -T -C %s does not show whether password and keyboard-interactive login are off", spec)
		}
	}
	// The probes only see the connections they describe; a Match block for
	// another user or address range would stay invisible to them.
	out, err := c.Output(ctx, matchPasswordScript("/etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf"))
	if err != nil {
		return fmt.Errorf("check sshd_config for Match blocks: %w", err)
	}
	if found := strings.TrimSpace(out); found != "" {
		return fmt.Errorf("a Match block may still allow password login (%s); remove it or set it to no", strings.ReplaceAll(found, "\n", "; "))
	}
	return nil
}

// matchPasswordScript prints every line in files (a shell word list, globs
// allowed) that turns password or keyboard-interactive login on inside a
// Match block. Include targets outside sshd_config.d are scanned too, one
// level deep; an Include inside a Match block, a deeper or a quoted Include
// is printed as well, because what it pulls in is not checked.
func matchPasswordScript(files string) string {
	return `scan() {
	follow=$1; shift
	for f in "$@"; do
		[ -f "$f" ] || continue
		awk -v f="$f" -v follow="$follow" '{ l = $0; sub(/^[ \t]+/, "", l); gsub(/[ \t]*=[ \t]*/, " ", l); n = split(l, w, /[ \t]+/) }
			tolower(w[1]) == "match" { m = 1; next }
			m && tolower(w[1]) == "include" { print f ":" FNR ": " l " (an Include inside a Match block)"; next }
			tolower(w[1]) == "include" { for (i = 2; i <= n; i++) if (index(w[i], "\"") > 0) print f ":" FNR ": " l " (a quoted Include)"; else if (w[i] != "/etc/ssh/sshd_config.d/*.conf" && w[i] != "sshd_config.d/*.conf") { if (follow == 1) print "INCLUDE " w[i]; else print f ":" FNR ": " l " (a nested Include)" }; next }
			m && n >= 2 && tolower(w[1]) ~ /^(passwordauthentication|kbdinteractiveauthentication|challengeresponseauthentication)$/ && tolower(w[2]) != "no" { print f ":" FNR ": " l }' "$f"
	done
}
out=$(scan 1 ` + files + `)
printf '%s\n' "$out" | grep -v '^INCLUDE ' | grep . || true
set --
set -f
for a in $(printf '%s\n' "$out" | sed -n 's/^INCLUDE //p'); do
	case $a in /*) ;; *) a=/etc/ssh/$a ;; esac
	set +f
	for f in $a; do set -- "$@" "$f"; done
	set -f
done
set +f
if [ $# -gt 0 ]; then scan 0 "$@"; fi`
}

// RevertSSHD removes the drop-in and the Include line secure-setup added,
// and reloads sshd.
func RevertSSHD(ctx context.Context, c Host, onLine func(string)) error {
	script := RevertSSHDScript + "echo \"removed " + dropInPath + "\""
	if err := c.Script(ctx, script, onLine); err != nil {
		return fmt.Errorf("revert sshd hardening: %w", err)
	}
	return nil
}
