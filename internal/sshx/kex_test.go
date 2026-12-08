package sshx

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// The client offers ML-KEM first, and the key exchange a connection ended up
// with is reported, also when the server only knows a classical one.
func TestKeyExchangeReported(t *testing.T) {
	key := newSigner(t)
	for name, c := range map[string]struct {
		server []string // nil: x/crypto's defaults
		want   string
		pq     bool
	}{
		"post-quantum server": {want: ssh.KeyExchangeMLKEM768X25519, pq: true},
		"classical server":    {server: []string{ssh.KeyExchangeCurve25519}, want: ssh.KeyExchangeCurve25519},
	} {
		srv := startServerWith(t, func(cfg *ssh.ServerConfig) { cfg.KeyExchanges = c.server }, key)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		cl, err := Dial(ctx, srv.addr, Auth{User: "root", Password: "pw"}, HostKeyPolicy{Expect: key.PublicKey()})
		cancel()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got := cl.KeyExchange()
		cl.Close()
		if got != c.want || IsPostQuantumKex(got) != c.pq {
			t.Errorf("%s: key exchange %q (post-quantum %v), want %q (%v)", name, got, IsPostQuantumKex(got), c.want, c.pq)
		}
	}
	var none *Client
	if none.KeyExchange() != "" {
		t.Fatal("a missing connection reported a key exchange")
	}
}

// The probe asks the running server: one that still takes a classical key
// exchange is caught, one limited to hybrids is not, and a server that is
// not there is an error rather than a pass.
func TestAcceptsClassicalKex(t *testing.T) {
	key := newSigner(t)
	for name, c := range map[string]struct {
		server []string
		want   bool
	}{
		"x/crypto's defaults": {want: true},
		"classical only":      {server: []string{ssh.KeyExchangeCurve25519}, want: true},
		"ML-KEM only":         {server: []string{ssh.KeyExchangeMLKEM768X25519}},
	} {
		srv := startServerWith(t, func(cfg *ssh.ServerConfig) { cfg.KeyExchanges = c.server }, key)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		got, err := AcceptsClassicalKex(ctx, srv.addr)
		cancel()
		if err != nil || got != c.want {
			t.Errorf("%s: accepts classical %v, %v; want %v", name, got, err, c.want)
		}
	}
	for _, k := range classicalKex() {
		if IsPostQuantumKex(k) {
			t.Errorf("the probe offers %s", k)
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	if _, err := AcceptsClassicalKex(context.Background(), addr); err == nil {
		t.Fatal("no error without a server")
	}
}

func TestIsPostQuantumKex(t *testing.T) {
	for name, want := range map[string]bool{
		"mlkem768x25519-sha256":              true,
		"sntrup761x25519-sha512@openssh.com": true,
		"sntrup761x25519-sha512":             true,
		"mlkem1024nistp384-sha384":           true,
		"curve25519-sha256":                  false,
		"curve25519-sha256@libssh.org":       false,
		"ecdh-sha2-nistp256":                 false,
		"diffie-hellman-group16-sha512":      false,
		"":                                   false,
	} {
		if IsPostQuantumKex(name) != want {
			t.Errorf("IsPostQuantumKex(%q) = %v", name, !want)
		}
	}
}

func newMLDSASigner(t *testing.T) ssh.Signer {
	t.Helper()
	k, err := ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// A server with OpenSSH 10.6's post-quantum hybrid host key is asked for it
// first, remembered and pinned like any other kind; a known_hosts file that
// holds such a key for another host stays readable.
func TestMLDSAHostKey(t *testing.T) {
	pq, ed := newMLDSASigner(t), newSigner(t)
	srv := startServer(t, ed, pq)
	kh := writeKnownHosts(t, knownhosts.Line([]string{"other.example"}, newMLDSASigner(t).PublicKey()))
	dial := func(p HostKeyPolicy) (ssh.PublicKey, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		p.KnownHostsPath = kh
		c, err := Dial(ctx, srv.addr, Auth{User: "root", Password: "pw"}, p)
		if err != nil {
			return nil, err
		}
		defer c.Close()
		return c.HostKey, nil
	}
	pr := &countingPrompter{}
	got, err := dial(HostKeyPolicy{Prompter: pr})
	if err != nil || got.Type() != ssh.KeyAlgoMLDSA44Ed25519 || pr.calls != 1 {
		t.Fatalf("first contact: %v, key %v, %d questions", err, got, pr.calls)
	}
	if got, err = dial(HostKeyPolicy{Prompter: pr}); err != nil || got.Type() != ssh.KeyAlgoMLDSA44Ed25519 || pr.calls != 1 {
		t.Fatalf("the remembered key: %v, %d questions", err, pr.calls)
	}
	if _, err := dial(HostKeyPolicy{Expect: got}); err != nil {
		t.Fatalf("a later connection that expects it: %v", err)
	}
	for _, want := range []ssh.Signer{pq, ed} {
		if got, err := dial(HostKeyPolicy{Fingerprint: ssh.FingerprintSHA256(want.PublicKey())}); err != nil || got.Type() != want.PublicKey().Type() {
			t.Fatalf("pinned %s key: %v", want.PublicKey().Type(), err)
		}
	}
	// A server without one still presents the kind it did before.
	plain := startServer(t, ed)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := Dial(ctx, plain.addr, Auth{User: "root", Password: "pw"}, HostKeyPolicy{KnownHostsPath: filepath.Join(t.TempDir(), "kh"), Prompter: pr})
	if err != nil || c.HostKey.Type() != ssh.KeyAlgoED25519 {
		t.Fatalf("server without an ML-DSA key: %v", err)
	}
	c.Close()
}

// The key installed on a server is the first candidate; an ML-DSA key only
// comes first when it was named, because servers before OpenSSH 10.6 ignore
// it.
func TestLocalPublicKeysPutMLDSALast(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("SSH_AUTH_SOCK", "")
	dir := filepath.Join(home, ".ssh")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(name string, s ssh.Signer) string {
		line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))
		if err := os.WriteFile(filepath.Join(dir, name), []byte(line+" me@laptop\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return line
	}
	pq := write("id_mldsa44_ed25519.pub", newMLDSASigner(t))
	if got := LocalPublicKeys(Auth{}, ""); len(got) != 1 || !strings.HasPrefix(got[0], pq) {
		t.Fatalf("only an ML-DSA key: %q", got)
	}
	ed := write("id_ed25519.pub", newSigner(t))
	if got := LocalPublicKeys(Auth{}, ""); len(got) != 2 || !strings.HasPrefix(got[0], ed) || !strings.HasPrefix(got[1], pq) {
		t.Fatalf("ML-DSA key not last: %q", got)
	}
	if got := LocalPublicKeys(Auth{}, filepath.Join(dir, "id_mldsa44_ed25519.pub")); !strings.HasPrefix(got[0], pq) {
		t.Fatalf("a named ML-DSA key is not first: %q", got)
	}
}
