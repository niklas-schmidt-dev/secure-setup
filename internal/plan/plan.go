// Package plan holds everything secure-setup needs to know about one server.
// A plan can be saved as JSON and replayed with `secure-setup apply -f`.
// Secrets (password, passphrase, Tailscale auth key) are never written.
package plan

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Plan is the full answer set of the wizard.
type Plan struct {
	// Local means the plan is applied on the machine secure-setup runs on
	// (`secure-setup here`); Server is then unused.
	Local bool `json:"local,omitempty"`
	// UpdateSystem installs pending package updates before anything else.
	UpdateSystem bool `json:"update_system"`
	// AutoUpdates turns on the distribution's unattended updates
	// (unattended-upgrades, dnf-automatic), so the server keeps getting
	// security fixes after the one update of this run.
	AutoUpdates bool `json:"auto_updates"`
	// Reboot restarts the server at the end and checks that the lockdown
	// comes back on its own.
	Reboot bool `json:"reboot"`
	// PostQuantumOnly refuses key exchange without a post-quantum part
	// wherever secure-setup sets one up: sshd keeps only the hybrid key
	// exchanges it offers (ML-KEM or NTRU Prime paired with a classical
	// one), cloudflared runs with --post-quantum, and a run over SSH stops
	// before it changes anything when its own connection is not
	// post-quantum. Off by default, because SSH clients without such a key
	// exchange cannot log in any more.
	PostQuantumOnly bool      `json:"post_quantum_only,omitempty"`
	Server          Server    `json:"server"`
	Tailscale       Tailscale `json:"tailscale"`
	Firewall        Firewall  `json:"firewall"`
	SSH             SSH       `json:"ssh"`
}

// Confirmation modes for a local run.
const (
	// ConfirmLogin waits for a new SSH login over the private network (or
	// `secure-setup confirm` in such a session) before the rules are kept.
	ConfirmLogin = "login"
	// ConfirmSelf keeps the rules after self-checks: tailscale is running,
	// the interface and listener exist, a tailnet peer answers a ping.
	// For unattended runs (cloud-init) where nobody can log in.
	ConfirmSelf = "self"
)

// Server is how we reach the machine today, over its public address.
type Server struct {
	Host    string `json:"host"`
	Port    int    `json:"port"`
	User    string `json:"user"`
	KeyPath string `json:"key_path,omitempty"`
	// HostKey pins the server's host key: its SHA256 fingerprint as
	// `ssh-keygen -lf` prints it. The first connection then accepts that key
	// only, instead of asking or (with --yes) trusting the first key seen.
	HostKey    string `json:"host_key,omitempty"`
	Password   string `json:"-"`
	Passphrase string `json:"-"`
}

// Tailscale configures the tailnet join. When UseExisting is set, Tailscale is
// not installed and AdminAddress (an address on AdminInterface, e.g. a private
// network or WireGuard peer) is used instead.
type Tailscale struct {
	Hostname       string `json:"hostname,omitempty"`
	AuthKey        string `json:"-"`
	SSH            bool   `json:"tailscale_ssh"`
	AdminInterface string `json:"admin_interface"`
	UDPPort        int    `json:"udp_port"`
	UseExisting    bool   `json:"use_existing_network,omitempty"`
	AdminAddress   string `json:"admin_address,omitempty"`
	// Tags are the ACL tags the server asks for when it joins ("tag:server").
	// The auth key, or whoever approves the login link, must own them.
	Tags []string `json:"tags,omitempty"`
	// LoginServer is the control server to join instead of Tailscale's, for
	// a self-hosted one such as Headscale: "https://headscale.example.com".
	LoginServer string `json:"login_server,omitempty"`
}

// Firewall is the inbound policy.
type Firewall struct {
	WebPorts []int `json:"web_ports"`
	// PublicTCPPorts and PublicUDPPorts are open to the whole internet, for
	// a service that cannot sit behind Cloudflare or the tailnet: mail, a
	// game server, WireGuard. The SSH port is never one of them.
	PublicTCPPorts  []int  `json:"public_tcp_ports,omitempty"`
	PublicUDPPorts  []int  `json:"public_udp_ports,omitempty"`
	AllowPing       bool   `json:"allow_ping"`
	TailnetPorts    []int  `json:"tailnet_ports"`
	TailnetAll      bool   `json:"tailnet_all"`
	RollbackSeconds int    `json:"rollback_seconds"`
	WANInterface    string `json:"wan_interface,omitempty"`
	// WANOverride confirms that WANInterface deliberately differs from the
	// interface of the server's default route.
	WANOverride bool `json:"wan_interface_override,omitempty"`
	// ExtraWANInterfaces names further interfaces that face the internet
	// where detection cannot tell, such as a private-address uplink behind
	// the provider's NAT. Forwarded traffic from them is filtered like the
	// internet.
	ExtraWANInterfaces []string `json:"extra_wan_interfaces,omitempty"`
	CloudflareSync     bool     `json:"cloudflare_sync"`
	// CloudflareTunnel serves the web through a Cloudflare Tunnel instead of
	// an open port: cloudflared connects out, nothing listens in. It
	// replaces WebPorts. The token comes from the wizard or
	// CLOUDFLARE_TUNNEL_TOKEN, either bare or inside the install command the
	// dashboard shows (see TunnelToken).
	CloudflareTunnel bool   `json:"cloudflare_tunnel,omitempty"`
	TunnelToken      string `json:"-"`
	// ConfirmBy applies to local runs only: "login" (default) or "self".
	ConfirmBy string `json:"confirm_by,omitempty"`
}

// SSH covers sshd hardening and key handling.
type SSH struct {
	Harden        bool   `json:"harden"`
	AddLocalKey   bool   `json:"add_local_key"`
	PublicKeyPath string `json:"public_key_path,omitempty"`
}

// Default returns the recommended plan: SSH only over the tailnet, HTTPS only
// from Cloudflare, ping allowed, key-only sshd.
func Default() Plan {
	return Plan{
		UpdateSystem: true,
		AutoUpdates:  true,
		Reboot:       true,
		Server:       Server{Port: 22, User: "root"},
		Tailscale:    Tailscale{AdminInterface: "tailscale0", UDPPort: 41641},
		Firewall: Firewall{
			WebPorts:        []int{443},
			AllowPing:       true,
			TailnetPorts:    []int{22},
			RollbackSeconds: 120,
			CloudflareSync:  true,
		},
		SSH: SSH{Harden: true, AddLocalKey: true},
	}
}

var (
	tagRe         = regexp.MustCompile(`^tag:[A-Za-z][A-Za-z0-9-]*$`)
	loginServerRe = regexp.MustCompile(`^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$`)
	hostKeyRe     = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)
	hostRe        = regexp.MustCompile(`^[A-Za-z0-9.-]+$`)
	ifaceRe       = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)
)

// Validate checks the plan for mistakes that would make the run fail or lock
// the user out.
func (p *Plan) Validate() error {
	var errs []error
	if p.Local {
		switch p.Firewall.ConfirmBy {
		case "", ConfirmLogin, ConfirmSelf:
		default:
			errs = append(errs, fmt.Errorf("confirm_by must be %q or %q, got %q", ConfirmLogin, ConfirmSelf, p.Firewall.ConfirmBy))
		}
	} else {
		if p.Server.Host == "" {
			errs = append(errs, errors.New("server host is required"))
		} else if net.ParseIP(p.Server.Host) == nil && !hostRe.MatchString(p.Server.Host) {
			errs = append(errs, fmt.Errorf("server host %q is not a hostname or IP address", p.Server.Host))
		}
		if p.Server.Port < 1 || p.Server.Port > 65535 {
			errs = append(errs, fmt.Errorf("server port %d is out of range", p.Server.Port))
		}
		if p.Server.User == "" {
			errs = append(errs, errors.New("server user is required"))
		}
		if p.Server.HostKey != "" && !hostKeyRe.MatchString(p.Server.HostKey) {
			errs = append(errs, fmt.Errorf("host key %q is not a SHA256 fingerprint; use what `ssh-keygen -lf` prints, such as SHA256:AbC...", p.Server.HostKey))
		}
	}
	if p.Tailscale.AdminInterface == "" {
		errs = append(errs, errors.New("admin interface is required"))
	}
	if p.Tailscale.UseExisting {
		if p.Tailscale.AdminAddress == "" {
			errs = append(errs, errors.New("admin address is required when using an existing private network"))
		} else if a, err := netip.ParseAddr(p.Tailscale.AdminAddress); err != nil || a.Zone() != "" {
			errs = append(errs, fmt.Errorf("admin address %q is not an IP address", p.Tailscale.AdminAddress))
		}
	}
	for _, tag := range p.Tailscale.Tags {
		if !tagRe.MatchString(tag) {
			errs = append(errs, fmt.Errorf("tailscale tag %q must look like tag:server", tag))
		}
	}
	if s := p.Tailscale.LoginServer; s != "" && !loginServerRe.MatchString(s) {
		errs = append(errs, fmt.Errorf("login_server %q is not an http or https address such as https://headscale.example.com", s))
	}
	for _, n := range p.Firewall.ExtraWANInterfaces {
		switch {
		case !ifaceRe.MatchString(n):
			errs = append(errs, fmt.Errorf("extra_wan_interfaces: %q is not an interface name", n))
		case n == p.Tailscale.AdminInterface && !p.Tailscale.UseExisting:
			errs = append(errs, fmt.Errorf("extra_wan_interfaces names the admin interface %s", n))
		}
	}
	if p.Tailscale.UDPPort < 1 || p.Tailscale.UDPPort > 65535 {
		errs = append(errs, fmt.Errorf("tailscale UDP port %d is out of range", p.Tailscale.UDPPort))
	}
	for _, port := range slices.Concat(p.Firewall.WebPorts, p.Firewall.TailnetPorts, p.Firewall.PublicTCPPorts, p.Firewall.PublicUDPPorts) {
		if port < 1 || port > 65535 {
			errs = append(errs, fmt.Errorf("port %d is out of range", port))
		}
	}
	// UDP too: a web port open to everyone over UDP serves HTTP/3 past Cloudflare.
	for _, port := range slices.Concat(p.Firewall.PublicTCPPorts, p.Firewall.PublicUDPPorts) {
		if slices.Contains(p.Firewall.WebPorts, port) {
			errs = append(errs, fmt.Errorf("port %d is a web port and a public port: it would be open to everyone, not only to Cloudflare", port))
		}
	}
	for _, port := range p.Firewall.PublicTCPPorts {
		if !p.Local && port == p.Server.Port {
			errs = append(errs, fmt.Errorf("public_tcp_ports contains the SSH port %d: that would open SSH to the internet again", port))
		}
	}
	if p.Firewall.RollbackSeconds < 30 || p.Firewall.RollbackSeconds > 900 {
		errs = append(errs, fmt.Errorf("rollback window must be between 30 and 900 seconds, got %d", p.Firewall.RollbackSeconds))
	}
	if p.PostQuantumOnly && !p.SSH.Harden {
		errs = append(errs, errors.New("post_quantum_only needs ssh.harden: the key exchange limit is part of the sshd drop-in that turns password login off"))
	}
	if p.Firewall.CloudflareTunnel && len(p.Firewall.WebPorts) > 0 {
		errs = append(errs, errors.New("cloudflare_tunnel replaces web_ports: with a tunnel no web port is opened, so leave web_ports empty"))
	}
	if p.Firewall.TunnelToken != "" {
		tok, err := TunnelToken(p.Firewall.TunnelToken)
		if err != nil {
			errs = append(errs, err)
		}
		p.Firewall.TunnelToken = tok
	}
	if len(p.Firewall.WebPorts) == 0 && p.Firewall.CloudflareSync {
		p.Firewall.CloudflareSync = false
	}
	return errors.Join(errs...)
}

// tunnelTokenRe matches a Cloudflare Tunnel token: base64 of a JSON object.
var tunnelTokenRe = regexp.MustCompile(`^eyJ[A-Za-z0-9+/_-]{20,}={0,2}$`)

// TunnelToken returns the token from s, which is the token itself or a whole
// command copied from the dashboard's install page, such as
// `sudo cloudflared service install <token>` or
// `cloudflared tunnel run --token <token>`. The dashboard has no copy button
// for the bare token.
func TunnelToken(s string) (string, error) {
	fields := strings.Fields(s)
	if len(fields) == 1 {
		return fields[0], nil
	}
	var found []string
	for _, f := range fields {
		if tunnelTokenRe.MatchString(f) && !slices.Contains(found, f) {
			found = append(found, f)
		}
	}
	switch len(found) {
	case 1:
		return found[0], nil
	case 0:
		return "", errors.New("no Cloudflare Tunnel token in what was pasted: copy the command under \"Install as service\" (cloudflared service install ...) or the token alone")
	}
	return "", errors.New("more than one Cloudflare Tunnel token in what was pasted: paste one command or one token")
}

// AdminAddr is the existing private network's address, which the admin rule
// is bound to; Tailscale has none (the zero Addr).
func (p Plan) AdminAddr() netip.Addr {
	if !p.Tailscale.UseExisting {
		return netip.Addr{}
	}
	a, _ := netip.ParseAddr(p.Tailscale.AdminAddress)
	return a
}

// Address is host:port of the public SSH endpoint.
func (p Plan) Address() string {
	return net.JoinHostPort(p.Server.Host, strconv.Itoa(p.Server.Port))
}

// Load reads a plan file and validates it.
func Load(path string) (Plan, error) {
	p, err := Read(path)
	if err != nil {
		return Plan{}, err
	}
	if err := p.Validate(); err != nil {
		return Plan{}, fmt.Errorf("%s: %w", path, err)
	}
	return p, nil
}

// Read reads a plan file on top of the defaults without validating it, for
// a caller that still fills in values (`apply --host`).
func Read(path string) (Plan, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Plan{}, err
	}
	p := Default()
	// A misspelt field would otherwise leave its default in force without a
	// word: "web_port": [] keeps HTTPS open.
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Plan{}, fmt.Errorf("parse %s: %w", path, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return Plan{}, fmt.Errorf("parse %s: text after the plan's closing brace", path)
	}
	return p, nil
}

// Save writes the plan as JSON without secrets.
func (p Plan) Save(path string) error {
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o600)
}

// LocalSavePath is where `secure-setup here` stores its plan.
const LocalSavePath = "/etc/secure-setup/plan.json"

// DefaultSavePath is where the wizard stores the plan for replay.
func DefaultSavePath(host string) string {
	return filepath.Join(ConfigDir(), SafeName(host)+".json")
}

// SafeName turns a server address into a file name.
func SafeName(host string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' {
			return r
		}
		return '_'
	}, host)
}

// ConfigDir is ~/.config/secure-setup.
func ConfigDir() string {
	if d := os.Getenv("XDG_CONFIG_HOME"); d != "" {
		return filepath.Join(d, "secure-setup")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "secure-setup"
	}
	return filepath.Join(home, ".config", "secure-setup")
}

// ParsePorts turns "22, 8080" into a sorted, deduplicated list.
func ParsePorts(s string) ([]int, error) {
	var out []int
	seen := map[int]bool{}
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
		n, err := strconv.Atoi(f)
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("%q is not a port number", f)
		}
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out, nil
}

// PublicPorts describes the ports a plan opens to everyone, such as
// "TCP 25, 587 and UDP 51820", or "" when there are none.
func PublicPorts(f Firewall) string {
	var parts []string
	if len(f.PublicTCPPorts) > 0 {
		parts = append(parts, "TCP "+FormatPorts(f.PublicTCPPorts))
	}
	if len(f.PublicUDPPorts) > 0 {
		parts = append(parts, "UDP "+FormatPorts(f.PublicUDPPorts))
	}
	return strings.Join(parts, " and ")
}

// FormatPorts is the inverse of ParsePorts.
func FormatPorts(ports []int) string {
	s := make([]string, len(ports))
	for i, p := range ports {
		s[i] = strconv.Itoa(p)
	}
	return strings.Join(s, ", ")
}
