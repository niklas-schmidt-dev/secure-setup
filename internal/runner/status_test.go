package runner

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strconv"
	"strings"
	"testing"

	"github.com/niklas-schmidt-dev/secure-setup/internal/remote"
)

// statusHost prints the state lines of a server and answers the checks like
// lockdownHost.
type statusHost struct {
	*lockdownHost
	state []string
}

func (h statusHost) Script(_ context.Context, _ string, onLine func(string)) error {
	for _, l := range h.state {
		onLine(l)
	}
	return nil
}

// lockedDown is what a server shows after a run with the default plan, with
// the input chain as nft 1.0.6 lists it.
func lockedDown() []string {
	return []string{
		"HOSTNAME=vps", "PRETTY=Debian GNU/Linux 12 (bookworm)", "TABLE=1",
		"RULE=chain input {",
		"RULE=type filter hook input priority filter; policy drop;",
		`RULE=iif "lo" accept`,
		"RULE=ct state established,related accept",
		"RULE=udp dport 41641 accept",
		`RULE=iifname "tailscale0" tcp dport { 22, 8080 } counter packets 3 bytes 180 accept`,
		"RULE=ip saddr @cloudflare_v4 tcp dport { 443 } accept",
		"RULE=ip6 saddr @cloudflare_v6 tcp dport { 443 } accept",
		"CF4=15", "CF6=7", "NFT_BOOT=enabled", "PERSISTED=1", "SYNC_TIMER=active", "SYNC_RESULT=success",
		"HARDENED=1", "SSHPORT=22", "TAILSCALE=1",
	}
}

func without(lines []string, prefix string) []string {
	var out []string
	for _, l := range lines {
		if !strings.HasPrefix(l, prefix) {
			out = append(out, l)
		}
	}
	return out
}

func TestReadStatus(t *testing.T) {
	st, err := ReadStatus(context.Background(), statusHost{goodHost(), lockedDown()})
	if err != nil || !st.OK || len(st.Problems) != 0 {
		t.Fatalf("a locked-down server reported %v, %q", err, st.Problems)
	}
	if st.AdminInterface != "tailscale0" || st.AdminPorts != "22, 8080" || st.WebPorts != "443" || st.CloudflareV4 != 15 || !st.KeysOnly || st.Tailscale != "Running" {
		t.Fatalf("status %+v", st)
	}
	text := st.Text()
	for _, want := range []string{"vps (Debian GNU/Linux 12 (bookworm))", "TCP 22, 8080 on tailscale0 only", "TCP 443 from Cloudflare only (15 IPv4 and 7 IPv6 ranges, refreshed daily)", "No problems found."} {
		if !strings.Contains(text, want) {
			t.Errorf("report lacks %q:\n%s", want, text)
		}
	}
	// --json prints the same, with an empty list when nothing is wrong.
	data, _ := json.Marshal(st)
	if !strings.Contains(string(data), `"ok":true`) || !strings.Contains(string(data), `"problems":[]`) {
		t.Fatalf("json %s", data)
	}

	// An existing private network: the admin rule carries its address, and
	// newer nft versions print a single port without braces.
	lines := append(without(lockedDown(), `RULE=iifname`), `RULE=iifname "eth1" ip daddr 10.0.0.5 tcp dport 22 counter packets 0 bytes 0 accept`)
	st, _ = ReadStatus(context.Background(), statusHost{goodHost(), lines})
	if !st.OK || st.AdminInterface != "eth1" || st.AdminAddress != "10.0.0.5" || st.AdminPorts != "22" {
		t.Fatalf("existing network: %+v", st)
	}

	// Ports the plan opened to everyone are named as such; the rule for
	// Tailscale's own UDP port is not one of them.
	lines = append(lockedDown(), `RULE=tcp dport { 25, 587 } accept comment "public"`, `RULE=udp dport 51820 accept comment "public"`)
	st, _ = ReadStatus(context.Background(), statusHost{goodHost(), lines})
	if !st.OK || st.PublicPorts != "TCP 25, 587 and UDP 51820" || !strings.Contains(st.Text(), "TCP 25, 587 and UDP 51820, open to the whole internet") {
		t.Fatalf("public ports: %q\n%s", st.PublicPorts, st.Text())
	}
	if plain, _ := ReadStatus(context.Background(), statusHost{goodHost(), lockedDown()}); plain.PublicPorts != "" {
		t.Fatalf("public ports on a server without any: %q", plain.PublicPorts)
	}

	for name, c := range map[string]struct {
		lines []string
		host  func(*lockdownHost)
		want  string
	}{
		"rules gone":         {lines: without(without(lockedDown(), "TABLE"), "RULE"), host: func(h *lockdownHost) { h.table = "" }, want: "the firewall rules are not loaded"},
		"policy accept":      {lines: append(without(lockedDown(), "RULE=type"), "RULE=type filter hook input priority filter; policy accept;"), want: "does not drop by default"},
		"no admin rule":      {lines: without(lockedDown(), "RULE=iifname"), want: "no rule for the private network"},
		"sshd port left out": {lines: append(without(lockedDown(), "RULE=iifname"), `RULE=iifname "tailscale0" tcp dport 8080 counter packets 0 bytes 0 accept`), want: "does not let sshd's port 22 in"},
		"not persisted":      {lines: without(lockedDown(), "PERSISTED"), want: "would not survive a reboot"},
		"not confirmed":      {lines: append(lockedDown(), "ROLLBACK_PENDING=1"), want: "still wait for their confirmation"},
		"empty ranges":       {lines: append(without(without(lockedDown(), "CF4"), "CF6"), "CF4=0", "CF6=0"), want: "the Cloudflare ranges are empty"},
		"refresh failed":     {lines: append(without(lockedDown(), "SYNC_RESULT"), "SYNC_RESULT=exit-code"), want: "refresh of the Cloudflare ranges failed (exit-code)"},
		"tailscale stopped":  {lines: lockedDown(), host: func(h *lockdownHost) { h.tsState = "Stopped" }, want: "tailscale is in state Stopped"},
		"passwords back on":  {lines: lockedDown(), host: func(h *lockdownHost) { h.passwords = "yes" }, want: "sshd still allows passwordauthentication"},
		"nothing set up yet": {lines: []string{"HOSTNAME=vps", "SSHPORT=22", "NFT_BOOT=disabled"}, want: "nothing of secure-setup is in place"},
	} {
		h := goodHost()
		if c.host != nil {
			c.host(h)
		}
		st, err := ReadStatus(context.Background(), statusHost{h, c.lines})
		if err != nil || st.OK || len(st.Problems) != 1 || !strings.Contains(st.Problems[0], c.want) {
			t.Errorf("%s: err %v, problems %q", name, err, st.Problems)
		}
		if !strings.Contains(st.Text(), "Problems:\n  - ") {
			t.Errorf("%s: report does not list the problem:\n%s", name, st.Text())
		}
	}
}

// kexHost is a statusHost whose connection negotiated kex, as an SSH
// connection from this computer reports it.
type kexHost struct {
	statusHost
	kex string
}

func (h kexHost) KeyExchange() string { return h.kex }

const openSSH10Kex = "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521"

// The report says per kind of connection how much is post-quantum, and gives
// advice where an update would help, without calling that a lockdown problem.
func TestStatusPostQuantum(t *testing.T) {
	defer func(f func(context.Context, remote.Host, string, int) runningSSHD) { askSSHD = f }(askSSHD)
	tunnel := func(lines []string) []string {
		return append(without(lines, "RULE=ip"), "TUNNEL=1")
	}
	peers := `{"a":{"HostName":"laptop","LastProtocol":"wg-v1-ts-pqh-v1"},"b":{"HostName":"phone","Protocol":"wg-v1"},"c":{"HostName":"idle"}}`
	for name, c := range map[string]struct {
		lines     []string
		kex       string
		peers     string
		running   []string // what the running sshd offers; nil: what SSHD_KEX says
		took      string   // the classical key exchange it takes
		askErr    error    // asking the running sshd fails
		want      []string // in the report
		wantNotes []string // in the advice, in this order
	}{
		"current": {
			lines: tunnel(append(lockedDown(), "SSHD_KEX="+openSSH10Kex, "TS_VERSION=1.106.4", "CLOUDFLARED=cloudflared version 2026.12.0 (built 2026-12-03-1500 UTC)")),
			kex:   "mlkem768x25519-sha256", peers: peers,
			want: []string{
				"Post-quantum     SSH: post-quantum key exchange offered, classical still accepted; this connection mlkem768x25519-sha256",
				"Tailscale 1.106.4: post-quantum handshake with 1 of 2 devices that connected lately",
				"Tunnel: cloudflared 2026.12.0, post-quantum key exchange preferred",
			},
			wantNotes: []string{"1 of 2 devices connected without the post-quantum WireGuard handshake"},
		},
		"post_quantum_only": {
			lines: tunnel(append(lockedDown(), "SSHD_KEX=mlkem768x25519-sha256,sntrup761x25519-sha512", "TS_VERSION=1.106.4", "CLOUDFLARED=cloudflared version 2026.12.0", "TUNNEL_PQ=1", "TUNNEL_PQ_RUNNING=yes")),
			want:  []string{"SSH: post-quantum key exchange only\n", "none connected lately", "post-quantum key exchange required\n"},
		},
		"post_quantum_only, not in effect": {
			lines:   tunnel(append(lockedDown(), "SSHD_KEX=mlkem768x25519-sha256,sntrup761x25519-sha512", "CLOUDFLARED=cloudflared version 2026.12.0", "TUNNEL_PQ=1", "TUNNEL_PQ_RUNNING=no")),
			running: []string{"mlkem768x25519-sha256", "curve25519-sha256"}, took: "curve25519-sha256",
			want: []string{"SSH: post-quantum key exchange offered, classical still accepted\n", "post-quantum key exchange required by its unit, not yet by the running cloudflared"},
			wantNotes: []string{
				"the running sshd offers mlkem768x25519-sha256, curve25519-sha256, not what its configuration says (mlkem768x25519-sha256, sntrup761x25519-sha512): an option on sshd's command line (-o KexAlgorithms) outranks the configuration",
				"the running cloudflared was started without that: `systemctl restart secure-setup-cloudflared`",
			},
		},
		"classical override of a default configuration": {
			lines:   append(lockedDown(), "SSHD_KEX="+openSSH10Kex),
			running: []string{"curve25519-sha256"}, took: "curve25519-sha256",
			want:      []string{"SSH: classical key exchange only\n"},
			wantNotes: []string{"the running sshd offers curve25519-sha256, not what its configuration says", "sshd offers no post-quantum key exchange"},
		},
		"same kind, different list": {
			lines:   append(lockedDown(), "SSHD_KEX="+openSSH10Kex),
			running: []string{"sntrup761x25519-sha512", "curve25519-sha256"}, took: "curve25519-sha256",
			want:      []string{"SSH: post-quantum key exchange offered, classical still accepted\n"},
			wantNotes: []string{"the running sshd offers sntrup761x25519-sha512, curve25519-sha256, not what its configuration says", "sshd offers NTRU Prime but no ML-KEM key exchange"},
		},
		"sshd not asked, classical configuration": {
			lines:     append(lockedDown(), "SSHD_KEX=curve25519-sha256,ecdh-sha2-nistp256"),
			askErr:    errors.New("no ssh client"),
			want:      []string{"SSH: classical key exchange only (sshd's configuration; the running sshd could not be asked: no ssh client)"},
			wantNotes: []string{"according to sshd's configuration (the running sshd could not be asked), sshd offers no post-quantum key exchange"},
		},
		"sshd not asked": {
			lines:  append(lockedDown(), "SSHD_KEX=mlkem768x25519-sha256"),
			askErr: errors.New("no ssh client"),
			want:   []string{"SSH: post-quantum key exchange only (sshd's configuration; the running sshd could not be asked: no ssh client)"},
		},
		"Ubuntu 24.04": {
			lines: tunnel(append(lockedDown(), "SSHD_KEX=sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp256", "TS_VERSION=1.104.7", "CLOUDFLARED=cloudflared version 2025.4.0")),
			kex:   "curve25519-sha256",
			want:  []string{"this connection curve25519-sha256", "Tailscale 1.104.7: no post-quantum handshake (1.106 and later have it)", "post-quantum key exchange over QUIC only"},
			wantNotes: []string{
				"sshd offers NTRU Prime but no ML-KEM key exchange",
				"Tailscale 1.104.7 predates the post-quantum WireGuard handshake",
				"cloudflared 2025.4.0 makes a post-quantum key exchange over QUIC only",
			},
		},
		"old": {
			lines:     append(lockedDown(), "SSHD_KEX=curve25519-sha256,ecdh-sha2-nistp256"),
			want:      []string{"SSH: classical key exchange only"},
			wantNotes: []string{"sshd offers no post-quantum key exchange"},
		},
		"Rocky 9": {
			lines:     append(lockedDown(), "SSHD_KEX=curve25519-sha256,ecdh-sha2-nistp256", "CRYPTO_POLICY=DEFAULT"),
			want:      []string{"SSH: classical key exchange only"},
			wantNotes: []string{"the system crypto policy DEFAULT leaves ML-KEM out: `update-crypto-policies --set DEFAULT:PQ` and a restart of sshd add it"},
		},
		"Rocky 9 with the PQ policy": {
			lines: append(lockedDown(), "SSHD_KEX=mlkem768x25519-sha256,curve25519-sha256", "CRYPTO_POLICY=DEFAULT:PQ"),
			want:  []string{"SSH: post-quantum key exchange offered"},
		},
	} {
		asked := ""
		askSSHD = func(_ context.Context, _ remote.Host, laddr string, port int) runningSSHD {
			asked = net.JoinHostPort(laddr, strconv.Itoa(port))
			if c.running == nil {
				return runningSSHD{offered: configuredKex(c.lines), took: c.took, err: c.askErr}
			}
			return runningSSHD{offered: c.running, took: c.took, err: c.askErr}
		}
		h := goodHost()
		h.tsPeers = c.peers
		st, err := ReadStatus(context.Background(), kexHost{statusHost{h, c.lines}, c.kex})
		if asked == "" {
			t.Errorf("%s: the running sshd was not asked", name)
		}
		if err != nil || !st.OK {
			t.Fatalf("%s: post-quantum advice made a problem: %v %q", name, err, st.Problems)
		}
		text := st.Text()
		for _, want := range c.want {
			if !strings.Contains(text, want) {
				t.Errorf("%s: report lacks %q:\n%s", name, want, text)
			}
		}
		if len(st.PostQuantum.Notes) != len(c.wantNotes) {
			t.Fatalf("%s: notes %q", name, st.PostQuantum.Notes)
		}
		for i, want := range c.wantNotes {
			if !strings.Contains(st.PostQuantum.Notes[i], want) || !strings.Contains(text, "Post-quantum advice:\n") {
				t.Errorf("%s: note %d is %q, want %q", name, i, st.PostQuantum.Notes[i], want)
			}
		}
	}
	// On the server itself there is no connection to report, and --json
	// keeps an empty list.
	askSSHD = func(context.Context, remote.Host, string, int) runningSSHD {
		return runningSSHD{offered: strings.Split(openSSH10Kex, ",")}
	}
	st, _ := ReadStatus(context.Background(), statusHost{goodHost(), append(lockedDown(), "SSHD_KEX="+openSSH10Kex)})
	data, _ := json.Marshal(st)
	if st.PostQuantum.Connection != "" || strings.Contains(st.Text(), "this connection") || !strings.Contains(string(data), `"sshd":"offered"`) || !strings.Contains(string(data), `"sshd_source":"running"`) || !strings.Contains(string(data), `"notes":[]`) {
		t.Fatalf("local status: %s\n%s", data, st.Text())
	}
}

func TestVersionAtLeast(t *testing.T) {
	for _, c := range []struct {
		v, min string
		want   bool
	}{
		{"1.106.4", "1.106", true}, {"1.106.0", "1.106", true}, {"1.105.9", "1.106", false},
		{"1.2.3", "1.106", false}, {"2026.12.0", "2026.5", true}, {"2026.4.2", "2026.5", false},
		{"2024.1.0", "2024.1", true}, {"", "1.0", false}, {"1.x.0", "1.0", false},
	} {
		if got := remote.VersionAtLeast(c.v, c.min); got != c.want {
			t.Errorf("VersionAtLeast(%q, %q) = %v", c.v, c.min, got)
		}
	}
}

// When `tailscale status` does not answer, the report says the devices are
// unknown instead of claiming that none connected lately.
func TestPostQuantumTailscaleUnknown(t *testing.T) {
	s := &remote.State{TailscaleVersion: "1.106.4"}
	for name, c := range map[string]struct {
		ts   *remote.TSStatus
		want string
	}{
		"no answer":  {want: "which devices used it is unknown (`tailscale status` did not answer)"},
		"no devices": {ts: &remote.TSStatus{}, want: "none connected lately"},
	} {
		pq := readPostQuantum(s, runningSSHD{}, c.ts, "")
		var text []string
		pq.lines(func(_, v string) { text = append(text, v) }, false)
		if got := strings.Join(text, "\n"); !strings.Contains(got, c.want) || pq.TailscalePeersUnknown != (c.ts == nil) {
			t.Errorf("%s: %q, unknown %v", name, got, pq.TailscalePeersUnknown)
		}
	}
	if pq := readPostQuantum(&remote.State{}, runningSSHD{}, nil, ""); pq.TailscalePeersUnknown {
		t.Error("devices unknown without Tailscale")
	}
}

// configuredKex is the SSHD_KEX list of state lines.
func configuredKex(lines []string) []string {
	for _, l := range lines {
		if v, ok := strings.CutPrefix(l, "SSHD_KEX="); ok {
			return strings.Split(v, ",")
		}
	}
	return nil
}

// The tunnel line tells a requirement in effect from one that is only in
// the unit, and says when cloudflared is stopped or could not be checked.
func TestPostQuantumTunnelRunning(t *testing.T) {
	for running, want := range map[string]string{
		"yes":     "post-quantum key exchange required",
		"no":      "post-quantum key exchange required by its unit, not yet by the running cloudflared",
		"stopped": "post-quantum key exchange required by its unit; cloudflared is not running",
		"":        "post-quantum key exchange required by its unit; the running cloudflared could not be checked",
	} {
		s := &remote.State{TunnelUnit: true, TunnelPQ: true, TunnelPQRunning: running, Cloudflared: "2026.12.0"}
		pq := readPostQuantum(s, runningSSHD{}, nil, "")
		var got string
		pq.lines(func(_, v string) {
			if strings.HasPrefix(v, "Tunnel:") {
				got = v
			}
		}, true)
		if got != "Tunnel: cloudflared 2026.12.0, "+want {
			t.Errorf("%q: %q", running, got)
		}
		if advised := len(pq.Notes) > 0 && strings.Contains(pq.Notes[0], "started without that"); advised != (running == "no") {
			t.Errorf("%q: notes %q", running, pq.Notes)
		}
	}
}

// After an update the installed cloudflared is not the running one yet:
// the tunnel line says so, and a restart is advised.
func TestPostQuantumTunnelStale(t *testing.T) {
	s := &remote.State{TunnelUnit: true, TunnelStale: true, Cloudflared: "2026.12.0"}
	pq := readPostQuantum(s, runningSSHD{}, nil, "")
	var got string
	pq.lines(func(_, v string) {
		if strings.HasPrefix(v, "Tunnel:") {
			got = v
		}
	}, true)
	if got != "Tunnel: cloudflared 2026.12.0 installed, not yet running; once restarted, post-quantum key exchange preferred" {
		t.Errorf("line %q", got)
	}
	if len(pq.Notes) != 1 || !strings.Contains(pq.Notes[0], "the running cloudflared still is the binary from before") || !strings.Contains(pq.Notes[0], "systemctl restart secure-setup-cloudflared") {
		t.Errorf("notes %q", pq.Notes)
	}
}
