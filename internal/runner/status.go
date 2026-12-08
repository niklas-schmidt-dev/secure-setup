package runner

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/niklas-schmidt-dev/secure-setup/internal/remote"
	"github.com/niklas-schmidt-dev/secure-setup/internal/sshx"
)

// Status is what `secure-setup status` reports: what the server shows of the
// lockdown, and what is wrong with it. It is read from the server itself, so
// it needs no plan and works for a server set up by an earlier version.
type Status struct {
	Hostname        string      `json:"hostname"`
	System          string      `json:"system"`
	OK              bool        `json:"ok"`
	Problems        []string    `json:"problems"`
	FirewallLoaded  bool        `json:"firewall_loaded"`
	EnabledAtBoot   bool        `json:"enabled_at_boot"`
	RollbackPending bool        `json:"rollback_pending"`
	RolledBack      string      `json:"rolled_back,omitempty"`
	AdminInterface  string      `json:"admin_interface,omitempty"`
	AdminAddress    string      `json:"admin_address,omitempty"`
	AdminPorts      string      `json:"admin_ports,omitempty"`
	WebPorts        string      `json:"web_ports,omitempty"`
	PublicPorts     string      `json:"public_ports,omitempty"`
	CloudflareV4    int         `json:"cloudflare_v4_ranges"`
	CloudflareV6    int         `json:"cloudflare_v6_ranges"`
	CloudflareSync  bool        `json:"cloudflare_refresh"`
	Tunnel          string      `json:"tunnel,omitempty"` // "connected" or "not connected"
	Tailscale       string      `json:"tailscale,omitempty"`
	TailscaleIP     string      `json:"tailscale_ip,omitempty"`
	TailscaleName   string      `json:"tailscale_name,omitempty"`
	TailscaleSSH    bool        `json:"tailscale_ssh"`
	KeysOnly        bool        `json:"sshd_keys_only"`
	SSHPort         int         `json:"sshd_port"`
	AutoUpdates     bool        `json:"automatic_updates"`
	RebootRequired  bool        `json:"reboot_required"`
	PostQuantum     PostQuantum `json:"post_quantum"`
}

// PostQuantum tells how much of the server's traffic has a post-quantum key
// exchange, which keeps a recording of it confidential once quantum
// computers break the classical ones. Its notes are advice, not problems
// of the lockdown.
type PostQuantum struct {
	// SSHD is "only" when sshd accepts post-quantum key exchange only,
	// "offered" when it accepts classical ones too, "none" without any, and
	// "unknown" when sshd did not say.
	SSHD    string   `json:"sshd"`
	SSHDKex []string `json:"sshd_kex"` // what sshd offers, in its order
	// SSHDSource says where SSHD and SSHDKex come from: "running" when the
	// running sshd was asked, "configuration" (sshd -T) when it could not
	// be, for SSHDAskError. An option on sshd's command line only shows in
	// the first.
	SSHDSource   string `json:"sshd_source"`
	SSHDAskError string `json:"sshd_ask_error,omitempty"`
	// Connection is the key exchange of the connection status came over.
	Connection       string `json:"connection_kex,omitempty"`
	TailscaleVersion string `json:"tailscale_version,omitempty"`
	// TailscalePeers counts the devices with a WireGuard session now or
	// last time, TailscalePQPeers those whose handshake was post-quantum.
	TailscalePeers   int `json:"tailscale_peers"`
	TailscalePQPeers int `json:"tailscale_post_quantum_peers"`
	// TailscalePeersUnknown is set when `tailscale status` did not answer,
	// so the counts above say nothing.
	TailscalePeersUnknown bool   `json:"tailscale_peers_unknown,omitempty"`
	Cloudflared           string `json:"cloudflared_version,omitempty"`
	TunnelRequired        bool   `json:"tunnel_post_quantum_required"`
	// TunnelRunning is "yes" or "no" for whether the running cloudflared
	// was started with the requirement (a unit changed since its start is
	// not in effect), "stopped" when none runs, and "" when unknown.
	TunnelRunning string `json:"tunnel_post_quantum_running,omitempty"`
	// TunnelStale is set when cloudflared was updated but the running one
	// still is the earlier binary: Cloudflared is the installed version.
	TunnelStale bool     `json:"tunnel_binary_replaced,omitempty"`
	Notes       []string `json:"notes"`
}

// The versions that make a post-quantum key exchange by themselves.
const (
	tailscalePQ       = "1.106"  // with peers on 1.106 or later
	cloudflaredPQQUIC = "2024.1" // over QUIC
	cloudflaredPQ     = "2026.5" // over HTTP/2 too
)

// runningSSHD is what the running sshd said when asked: the key exchanges
// it offers and the classical one it took, or why it could not be asked.
type runningSSHD struct {
	offered []string
	took    string
	err     error
}

// askSSHD asks the running sshd from the server; tests replace it.
var askSSHD = func(ctx context.Context, host remote.Host, laddr string, port int) runningSSHD {
	offered, took, err := remote.RunningSSHDKex(ctx, host, laddr, port)
	return runningSSHD{offered, took, err}
}

// sameSet reports whether a and b hold the same names, in any order.
func sameSet(a, b []string) bool {
	x, y := slices.Clone(a), slices.Clone(b)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(slices.Compact(x), slices.Compact(y))
}

// kexClass sorts a list of key exchanges into SSHD's words.
func kexClass(kex []string) string {
	hybrid := 0
	for _, k := range kex {
		if sshx.IsPostQuantumKex(k) {
			hybrid++
		}
	}
	switch {
	case len(kex) == 0:
		return "unknown"
	case hybrid == 0:
		return "none"
	case hybrid == len(kex):
		return "only"
	}
	return "offered"
}

// readPostQuantum describes what s, the running sshd and ts show of
// post-quantum key exchange; conn is the status connection's key exchange
// ("" on the server itself).
func readPostQuantum(s *remote.State, run runningSSHD, ts *remote.TSStatus, conn string) PostQuantum {
	pq := PostQuantum{SSHDKex: s.SSHDKex, SSHDSource: "configuration", Connection: conn, TailscaleVersion: s.TailscaleVersion, Cloudflared: s.Cloudflared, TunnelRequired: s.TunnelPQ, TunnelRunning: s.TunnelPQRunning, TunnelStale: s.TunnelStale, Notes: []string{}}
	note := func(n string) { pq.Notes = append(pq.Notes, n) }
	if run.err != nil {
		pq.SSHDAskError = shortErr(run.err)
	} else {
		pq.SSHDKex, pq.SSHDSource = run.offered, "running"
		if run.took != "" && !slices.Contains(pq.SSHDKex, run.took) {
			pq.SSHDKex = append(pq.SSHDKex, run.took)
		}
	}
	if pq.SSHDKex == nil {
		pq.SSHDKex = []string{}
	}
	kex := pq.SSHDKex
	pq.SSHD = kexClass(kex)
	hybrid := 0
	for _, k := range kex {
		if sshx.IsPostQuantumKex(k) {
			hybrid++
		}
	}
	if pq.SSHDSource == "running" && len(s.SSHDKex) > 0 && !sameSet(kex, s.SSHDKex) {
		note("the running sshd offers " + strings.Join(kex, ", ") + ", not what its configuration says (" + strings.Join(s.SSHDKex, ", ") + "): an option on sshd's command line (-o KexAlgorithms) outranks the configuration; restart sshd without it")
	}
	// Advice from the configuration says so: the running sshd may differ.
	sshdNote := note
	if pq.SSHDSource == "configuration" {
		sshdNote = func(n string) { note("according to sshd's configuration (the running sshd could not be asked), " + n) }
	}
	switch {
	case len(kex) == 0 || slices.Contains(kex, ssh.KeyExchangeMLKEM768X25519):
	case s.CryptoPolicy != "" && !strings.Contains(s.CryptoPolicy, ":PQ"):
		// RHEL 9 has ML-KEM in its OpenSSH, but its policy leaves it out.
		sshdNote("sshd's key exchange is not post-quantum because the system crypto policy " + s.CryptoPolicy + " leaves ML-KEM out: `update-crypto-policies --set " + s.CryptoPolicy + ":PQ` and a restart of sshd add it")
	case hybrid == 0:
		sshdNote("sshd offers no post-quantum key exchange, so a recording of an SSH session could be decrypted once quantum computers break today's key exchange; OpenSSH 9.9 and later offer ML-KEM (Debian 13, Ubuntu 26.04, RHEL 10)")
	default:
		sshdNote("sshd offers NTRU Prime but no ML-KEM key exchange: plain ssh from OpenSSH 9.0 or later is post-quantum here, secure-setup's own connections are not. OpenSSH 9.9 or later adds ML-KEM (Debian 13, Ubuntu 26.04, RHEL 10)")
	}
	if ts == nil {
		pq.TailscalePeersUnknown = s.TailscaleVersion != ""
	} else {
		for _, n := range ts.Peer {
			switch n.SessionProtocol() {
			case "":
			case remote.TSProtocolPQ:
				pq.TailscalePeers++
				pq.TailscalePQPeers++
			default:
				pq.TailscalePeers++
			}
		}
	}
	if v := s.TailscaleVersion; v != "" {
		switch {
		case !remote.VersionAtLeast(v, tailscalePQ):
			note("Tailscale " + v + " predates the post-quantum WireGuard handshake; " + tailscalePQ + " and later have it (`tailscale update`)")
		case pq.TailscalePQPeers < pq.TailscalePeers:
			note(fmt.Sprintf("%d of %d devices connected without the post-quantum WireGuard handshake: it needs Tailscale %s or later on both ends", pq.TailscalePeers-pq.TailscalePQPeers, pq.TailscalePeers, tailscalePQ))
		}
	}
	if s.TunnelPQ && s.TunnelPQRunning == "no" {
		note("the tunnel's unit requires a post-quantum key exchange, but the running cloudflared was started without that: `systemctl restart " + remote.TunnelUnit + "` puts it into effect")
	}
	if s.TunnelUnit && s.TunnelStale {
		note("cloudflared was updated, but the running cloudflared still is the binary from before; what the tunnel line says about " + orUnknown(s.Cloudflared) + " holds after `systemctl restart " + remote.TunnelUnit + "`")
	}
	if v := s.Cloudflared; s.TunnelUnit && v != "" {
		switch {
		case !remote.VersionAtLeast(v, cloudflaredPQQUIC):
			note("cloudflared " + v + " makes no post-quantum key exchange with Cloudflare; " + cloudflaredPQ + " and later make one over QUIC and HTTP/2")
		case !remote.VersionAtLeast(v, cloudflaredPQ):
			note("cloudflared " + v + " makes a post-quantum key exchange over QUIC only, not when it falls back to HTTP/2; " + cloudflaredPQ + " and later cover both")
		}
	}
	return pq
}

// ReadStatus looks at host and lists what is wrong with its lockdown.
func ReadStatus(ctx context.Context, host remote.Host) (*Status, error) {
	s, err := remote.ReadState(ctx, host)
	if err != nil {
		return nil, err
	}
	st := &Status{
		Hostname:        s.Hostname,
		System:          s.PrettyName,
		FirewallLoaded:  s.TableLoaded,
		EnabledAtBoot:   s.NFTAtBoot,
		RollbackPending: s.RollbackPending,
		RolledBack:      s.RolledBack,
		AdminInterface:  s.AdminInterface,
		AdminAddress:    s.AdminAddress,
		AdminPorts:      s.AdminPorts,
		WebPorts:        s.WebPorts,
		PublicPorts:     s.PublicPorts,
		CloudflareV4:    s.CloudflareV4,
		CloudflareV6:    s.CloudflareV6,
		CloudflareSync:  s.SyncTimer,
		KeysOnly:        s.Hardened,
		SSHPort:         s.SSHPort,
		AutoUpdates:     s.AutoUpdates,
		RebootRequired:  s.Reboot,
		Problems:        []string{},
	}
	// An admin rule without an address is Tailscale's: its interface carries
	// nothing but the tailnet.
	onTailscale := s.Tailscale && s.AdminAddress == "" && (s.AdminInterface != "" || !s.TableLoaded)
	admin := s.AdminAddress
	var ts *remote.TSStatus
	if s.Tailscale {
		var err error
		if ts, err = remote.TailscaleStatus(ctx, host); err == nil {
			st.Tailscale = remote.Printable(ts.BackendState)
			st.TailscaleName = remote.Printable(strings.TrimSuffix(ts.Self.DNSName, "."))
			for _, ip := range ts.Self.TailscaleIPs {
				if !strings.Contains(ip, ":") {
					st.TailscaleIP = remote.Printable(ip)
				}
			}
		}
		st.TailscaleSSH = remote.TailscaleSSHOn(ctx, host)
		if onTailscale {
			admin = st.TailscaleIP
		}
	}
	conn := ""
	if c, ok := host.(interface{ KeyExchange() string }); ok {
		conn = c.KeyExchange()
	}
	laddr := admin
	if laddr == "" {
		laddr = "127.0.0.1"
	}
	st.PostQuantum = readPostQuantum(s, askSSHD(ctx, host, laddr, s.SSHPort), ts, conn)
	if !s.TableLoaded && !s.Persisted && !s.Hardened && !s.TunnelUnit {
		st.Problems = append(st.Problems, "nothing of secure-setup is in place on this server")
		return st, nil
	}
	if admin == "" {
		// Tailscale is down: sshd's policy is still checked, for a login
		// that arrives on any address.
		admin = "127.0.0.1"
	}
	// The checks a reboot is followed by, against what the server itself
	// shows as set up.
	st.Problems = append(st.Problems, CheckLockdown(ctx, host, BootExpect{
		Tailscale:    onTailscale,
		TailscaleSSH: st.TailscaleSSH,
		Hardened:     s.Hardened,
		Tunnel:       s.TunnelUnit,
		User:         "root",
		AdminAddress: admin,
		SSHPort:      s.SSHPort,
	})...)
	if s.TunnelUnit {
		st.Tunnel = "connected"
		if !remote.TunnelReady(ctx, host) {
			st.Tunnel = "not connected"
		}
	}
	if s.TableLoaded {
		if s.InputPolicy != "drop" {
			st.Problems = append(st.Problems, "the input chain does not drop by default (policy "+orUnknown(s.InputPolicy)+")")
		}
		switch {
		case s.AdminInterface == "":
			st.Problems = append(st.Problems, "the loaded rules have no rule for the private network")
		case s.AdminPorts != "all" && !slices.Contains(strings.Split(s.AdminPorts, ", "), strconv.Itoa(s.SSHPort)):
			st.Problems = append(st.Problems, fmt.Sprintf("the rule for the private network does not let sshd's port %d in (it has TCP %s)", s.SSHPort, s.AdminPorts))
		}
		if !s.Persisted && !s.RollbackPending {
			st.Problems = append(st.Problems, "/etc/nftables.conf is not the secure-setup ruleset, so the rules would not survive a reboot")
		}
		if s.WebPorts != "" && s.CloudflareV4 == 0 && s.CloudflareV6 == 0 {
			st.Problems = append(st.Problems, "the Cloudflare ranges are empty, so the web ports are closed to everyone; run secure-setup-cloudflare-sync on the server")
		}
	}
	if s.RollbackPending {
		st.Problems = append(st.Problems, "the loaded rules still wait for their confirmation; the rollback timer restores the previous firewall")
	}
	if s.SyncTimer && s.SyncResult != "" && s.SyncResult != "success" {
		st.Problems = append(st.Problems, "the last daily refresh of the Cloudflare ranges failed ("+s.SyncResult+"); see journalctl -u "+remote.SyncUnit)
	}
	st.OK = len(st.Problems) == 0
	return st, nil
}

// Text is the report for a terminal.
func (st *Status) Text() string {
	var b strings.Builder
	line := func(k, v string) { fmt.Fprintf(&b, "  %-16s %s\n", k, Printable(v)) }
	fmt.Fprintf(&b, "%s (%s)\n\n", Printable(orUnknown(st.Hostname)), Printable(orUnknown(st.System)))
	switch {
	case !st.FirewallLoaded:
		line("Firewall", "not loaded")
	case st.RollbackPending:
		line("Firewall", "loaded, not confirmed yet")
	case st.EnabledAtBoot:
		line("Firewall", "loaded, comes back at boot")
	default:
		line("Firewall", "loaded")
	}
	if st.AdminInterface != "" {
		what := "TCP " + st.AdminPorts
		if st.AdminPorts == "all" {
			what = "everything"
		}
		to := ""
		if st.AdminAddress != "" {
			to = " to " + st.AdminAddress
		}
		line("Administration", what+" on "+st.AdminInterface+to+" only")
	}
	switch {
	case st.Tunnel != "":
		line("Web", "through a Cloudflare Tunnel ("+st.Tunnel+"); no web port open")
	case st.WebPorts != "":
		refresh := "no daily refresh"
		if st.CloudflareSync {
			refresh = "refreshed daily"
		}
		line("Web", fmt.Sprintf("TCP %s from Cloudflare only (%d IPv4 and %d IPv6 ranges, %s)", st.WebPorts, st.CloudflareV4, st.CloudflareV6, refresh))
	case st.FirewallLoaded:
		line("Web", "no web port open")
	}
	if st.PublicPorts != "" {
		line("Public", st.PublicPorts+", open to the whole internet")
	}
	if st.Tailscale != "" {
		v := st.Tailscale
		if st.TailscaleIP != "" {
			v += " as " + st.TailscaleIP
		}
		if st.TailscaleName != "" {
			v += " (" + st.TailscaleName + ")"
		}
		line("Tailscale", v+"; Tailscale SSH "+onOff(st.TailscaleSSH))
	}
	line("sshd", fmt.Sprintf("port %d, %s", st.SSHPort, map[bool]string{true: "keys only", false: "password login unchanged"}[st.KeysOnly]))
	line("Updates", map[bool]string{true: "install by themselves", false: "not automatic"}[st.AutoUpdates])
	if st.RolledBack != "" {
		line("Last rollback", st.RolledBack+" UTC")
	}
	if st.RebootRequired {
		line("Reboot", "needed to finish a system update")
	}
	st.PostQuantum.lines(line, st.Tunnel != "")
	b.WriteString("\n")
	if st.OK {
		b.WriteString("No problems found.\n")
	} else {
		b.WriteString("Problems:\n")
		for _, p := range st.Problems {
			fmt.Fprintf(&b, "  - %s\n", Printable(p))
		}
	}
	if len(st.PostQuantum.Notes) > 0 {
		b.WriteString("\nPost-quantum advice:\n")
		for _, n := range st.PostQuantum.Notes {
			fmt.Fprintf(&b, "  - %s\n", Printable(n))
		}
	}
	return b.String()
}

// lines adds the report's post-quantum lines, one per kind of connection.
func (pq PostQuantum) lines(line func(k, v string), tunnel bool) {
	v := "SSH: " + map[string]string{
		"only":    "post-quantum key exchange only",
		"offered": "post-quantum key exchange offered, classical still accepted",
		"none":    "classical key exchange only",
		"unknown": "key exchange unknown",
	}[pq.SSHD]
	if pq.SSHDSource == "configuration" && pq.SSHD != "unknown" {
		v += " (sshd's configuration; the running sshd could not be asked: " + pq.SSHDAskError + ")"
	}
	if pq.Connection != "" {
		v += "; this connection " + pq.Connection
	}
	line("Post-quantum", v)
	if pq.TailscaleVersion != "" {
		v := "Tailscale " + pq.TailscaleVersion + ": "
		switch {
		case !remote.VersionAtLeast(pq.TailscaleVersion, tailscalePQ):
			v += "no post-quantum handshake (" + tailscalePQ + " and later have it)"
		case pq.TailscalePeersUnknown:
			v += "post-quantum handshake with devices on " + tailscalePQ + " or later; which devices used it is unknown (`tailscale status` did not answer)"
		case pq.TailscalePeers == 0:
			v += "post-quantum handshake with devices on " + tailscalePQ + " or later; none connected lately"
		default:
			v += fmt.Sprintf("post-quantum handshake with %d of %d devices that connected lately", pq.TailscalePQPeers, pq.TailscalePeers)
		}
		line("", v)
	}
	if tunnel && pq.Cloudflared != "" {
		v := "Tunnel: cloudflared " + pq.Cloudflared + ", "
		if pq.TunnelStale {
			v = "Tunnel: cloudflared " + pq.Cloudflared + " installed, not yet running; once restarted, "
		}
		switch {
		case pq.TunnelRequired && pq.TunnelRunning == "yes":
			v += "post-quantum key exchange required"
		case pq.TunnelRequired && pq.TunnelRunning == "no":
			v += "post-quantum key exchange required by its unit, not yet by the running cloudflared"
		case pq.TunnelRequired && pq.TunnelRunning == "stopped":
			v += "post-quantum key exchange required by its unit; cloudflared is not running"
		case pq.TunnelRequired:
			v += "post-quantum key exchange required by its unit; the running cloudflared could not be checked"
		case !remote.VersionAtLeast(pq.Cloudflared, cloudflaredPQQUIC):
			v += "classical key exchange"
		case !remote.VersionAtLeast(pq.Cloudflared, cloudflaredPQ):
			v += "post-quantum key exchange over QUIC only"
		default:
			v += "post-quantum key exchange preferred"
		}
		line("", v)
	}
}
