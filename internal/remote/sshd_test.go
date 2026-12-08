package remote

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// sshdKexHost answers the policy query with "prohibit-password" and the key
// exchange query with offered.
func sshdKexHost(offered string) *recordHost {
	return &recordHost{output: func(cmd string) string {
		if strings.Contains(cmd, "kexalgorithms") {
			return offered
		}
		return "prohibit-password"
	}}
}

// OpenSSH 10's default list, as sshd -T prints it.
const openSSH10Kex = "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521"

// post_quantum_only keeps the hybrid key exchanges sshd offers and drops
// the classical ones; without it the drop-in has no KexAlgorithms line.
func TestHardenSSHDPostQuantumOnly(t *testing.T) {
	h := sshdKexHost(openSSH10Kex)
	if _, err := HardenSSHD(context.Background(), h, true, func(string) {}); err != nil {
		t.Fatal(err)
	}
	want := "\nKexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com\n"
	if got := h.files[dropInPath]; !strings.Contains(got, want) || !strings.Contains(got, "PasswordAuthentication no") {
		t.Fatalf("drop-in:\n%s", got)
	}
	plain := sshdKexHost(openSSH10Kex)
	if _, err := HardenSSHD(context.Background(), plain, false, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(plain.files[dropInPath], "KexAlgorithms") {
		t.Fatalf("drop-in without post_quantum_only limits key exchange:\n%s", plain.files[dropInPath])
	}
}

// Without ML-KEM (OpenSSH 9.0 to 9.8 has NTRU Prime only) secure-setup's
// own client could not log in any more, so nothing is written.
func TestHardenSSHDPostQuantumOnlyNeedsMLKEM(t *testing.T) {
	for offered, want := range map[string]string{
		"sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp256": "it offers only sntrup761x25519-sha512@openssh.com",
		"curve25519-sha256,ecdh-sha2-nistp256":                                    "it offers no post-quantum key exchange at all",
	} {
		h := sshdKexHost(offered)
		_, err := HardenSSHD(context.Background(), h, true, func(string) {})
		if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "mlkem768x25519-sha256") {
			t.Fatalf("%s: err %v", offered, err)
		}
		if _, ok := h.files[dropInPath]; ok || len(h.scripts) > 0 {
			t.Fatalf("%s: sshd was changed anyway", offered)
		}
		if !SSHDUnchanged(err) {
			t.Fatalf("%s: the error does not say that nothing was written: %v", offered, err)
		}
	}
}

// failingHost fails every command.
type failingHost struct{ recordHost }

func (*failingHost) Output(context.Context, string) (string, error) {
	return "", context.Canceled
}

// A HardenSSHD that could not even read the earlier drop-in changed
// nothing, so its empty prev must not be restored: that would delete an
// earlier run's drop-in. Once it has written, restoring is right again.
func TestHardenSSHDUnchanged(t *testing.T) {
	_, err := HardenSSHD(context.Background(), &failingHost{}, false, func(string) {})
	if err == nil || !SSHDUnchanged(err) {
		t.Fatalf("a failed read: %v", err)
	}
	if SSHDUnchanged(errors.New("apply sshd hardening: exit status 1")) || SSHDUnchanged(nil) {
		t.Fatal("an ordinary error counts as unchanged")
	}
}

// fakeSSHClient puts an ssh on PATH that lists OpenSSH 10.0's key exchanges
// for -Q kex and otherwise prints answer and writes its arguments to args,
// and an ip that routes 100.64.0.1 to this server and the rest elsewhere.
func fakeSSHClient(t *testing.T, answer string) (args string) {
	t.Helper()
	dir := t.TempDir()
	args = filepath.Join(dir, "args")
	if err := os.WriteFile(filepath.Join(dir, "answer"), []byte(answer), 0o644); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\nif [ \"$1\" = -Q ]; then printf '%s\\n' diffie-hellman-group14-sha256 diffie-hellman-group18-sha512 curve25519-sha256 curve25519-sha256@libssh.org sntrup761x25519-sha512 sntrup761x25519-sha512@openssh.com mlkem768x25519-sha256; exit 0; fi\n" +
		"echo \"$@\" > '" + args + "'\ncat '" + filepath.Join(dir, "answer") + "'\nexit 255\n"
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	ip := "#!/bin/sh\ncase \"$*\" in\n'route get 100.64.0.1 ipproto 6 dport 2222') echo 'local 100.64.0.1 dev lo table local src 100.64.0.1 uid 0';;\n" +
		"'route get '*) echo \"${3} via 10.0.0.1 dev eth0 src 10.0.0.2 uid 0\";;\nesac\n"
	if err := os.WriteFile(filepath.Join(dir, "ip"), []byte(ip), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return args
}

// What OpenSSH 10.0's ssh -vv prints around the key exchange; offer is the
// running sshd's list, took what it chose.
func sshVV(offer, took string) string {
	return "debug2: local client KEXINIT proposal\ndebug2: KEX algorithms: curve25519-sha256,ext-info-c,kex-strict-c-v00@openssh.com\n" +
		"debug2: peer server KEXINIT proposal\ndebug2: KEX algorithms: " + offer + "\ndebug1: kex: algorithm: " + took + "\n"
}

// The running sshd is asked from the server itself with every classical
// key exchange its OpenSSH client knows: its own list comes back, and what
// it takes, or offers beyond what the client speaks, is named. No answer,
// or an address that is not this server's, is an error.
func TestRunningSSHDKex(t *testing.T) {
	const refused = "Unable to negotiate with 100.64.0.1 port 2222: no matching key exchange method found.\n"
	for name, c := range map[string]struct {
		laddr, answer   string
		offered         []string
		took, classical string
		wantErr         string
	}{
		"post-quantum only": {answer: sshVV("mlkem768x25519-sha256,sntrup761x25519-sha512,ext-info-s,kex-strict-s-v00@openssh.com", "(no match)") + refused,
			offered: []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512"}},
		"curve25519 taken": {answer: sshVV("mlkem768x25519-sha256,curve25519-sha256,ext-info-s", "curve25519-sha256") + "root@100.64.0.1: Permission denied (publickey,password).\n",
			offered: []string{"mlkem768x25519-sha256", "curve25519-sha256"}, took: "curve25519-sha256", classical: "curve25519-sha256"},
		"offered only": {answer: sshVV("mlkem768x25519-sha256,diffie-hellman-group15-sha512,ext-info-s", "(no match)") + refused,
			offered: []string{"mlkem768x25519-sha256", "diffie-hellman-group15-sha512"}, classical: "diffie-hellman-group15-sha512"},
		"not listening":   {answer: "ssh: connect to host 100.64.0.1 port 2222: Connection refused\n", wantErr: "no key exchange answer from sshd: ssh: connect to host 100.64.0.1 port 2222: Connection refused"},
		"not this server": {laddr: "100.64.0.9", wantErr: "100.64.0.9 is not routed to this server itself"},
	} {
		args := fakeSSHClient(t, c.answer)
		laddr := c.laddr
		if laddr == "" {
			laddr = "100.64.0.1"
		}
		offered, took, err := RunningSSHDKex(context.Background(), &shHost{}, laddr, 2222)
		if !slices.Equal(offered, c.offered) || took != c.took || (err == nil) != (c.wantErr == "") || (err != nil && !strings.Contains(err.Error(), c.wantErr)) {
			t.Errorf("%s: %q, %q, %v", name, offered, took, err)
		}
		classical, err := SSHDClassicalKex(context.Background(), &shHost{}, laddr, 2222)
		if classical != c.classical || (err == nil) != (c.wantErr == "") {
			t.Errorf("%s: classical %q, %v", name, classical, err)
		}
		a, _ := os.ReadFile(args)
		if c.laddr != "" {
			if len(a) != 0 {
				t.Errorf("%s: asked anyway: %s", name, a)
			}
			continue
		}
		if !strings.Contains(string(a), "KexAlgorithms=diffie-hellman-group14-sha256,diffie-hellman-group18-sha512,curve25519-sha256,curve25519-sha256@libssh.org -p 2222 100.64.0.1 true") || !strings.Contains(string(a), "-F none") {
			t.Errorf("%s: ssh %s", name, a)
		}
	}
}

func TestVerifyPostQuantumSSHD(t *testing.T) {
	if err := VerifyPostQuantumSSHD(context.Background(), sshdKexHost("mlkem768x25519-sha256,sntrup761x25519-sha512")); err != nil {
		t.Fatal(err)
	}
	err := VerifyPostQuantumSSHD(context.Background(), sshdKexHost(openSSH10Kex))
	if err == nil || !strings.Contains(err.Error(), "curve25519-sha256, curve25519-sha256@libssh.org, ecdh-sha2-nistp256") {
		t.Fatalf("classical key exchange not reported: %v", err)
	}
	if err := VerifyPostQuantumSSHD(context.Background(), sshdKexHost("")); err == nil {
		t.Fatal("an empty list passed")
	}
}

// sshdT is what sshd -T prints of a few settings: OpenSSH 10.4 and later
// spell the keywords as sshd_config does, earlier versions in lower case.
var sshdT = map[string]string{
	"OpenSSH 10.0": "port 2222\nlistenaddress 0.0.0.0:2222\nlistenaddress [::]:2200\npermitrootlogin without-password\npasswordauthentication no\nkbdinteractiveauthentication no\nkexalgorithms mlkem768x25519-sha256,curve25519-sha256\n",
	"OpenSSH 10.6": "Port 2222\nListenAddress 0.0.0.0:2222\nListenAddress [::]:2200\nPermitRootLogin without-password\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nKexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n",
}

// fakeSSHD puts an sshd on PATH that prints out, whatever it is asked.
func fakeSSHD(t *testing.T, out string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "out"), []byte(out), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sshd"), []byte("#!/bin/sh\ncat '"+filepath.Join(dir, "out")+"'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// shHost runs commands with the system's sh.
type shHost struct{ recordHost }

func (*shHost) Output(_ context.Context, cmd string) (string, error) {
	out, err := exec.Command("sh", "-c", cmd).Output()
	return strings.TrimSpace(string(out)), err
}

// Every reading of sshd -T works with both spellings of the keywords.
func TestSSHDOutputEitherCase(t *testing.T) {
	for version, out := range sshdT {
		fakeSSHD(t, out)
		// The lines of the detection and status scripts that read sshd -T.
		var lines []string
		for _, script := range []string{detectScript, stateScript} {
			for _, l := range strings.Split(script, "\n") {
				if strings.Contains(l, `"$sshd_bin" -T`) {
					lines = append(lines, l)
				}
			}
		}
		got, err := exec.Command("sh", "-c", "sshd_bin=$(command -v sshd)\n"+strings.Join(lines, "\n")).Output()
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"SSHPORT=2222\n", "SSHPORTS=2222 2222 2200 \n", "SSHD_KEX=mlkem768x25519-sha256,curve25519-sha256\n"} {
			if !strings.Contains(string(got), want) {
				t.Errorf("%s: scripts printed\n%s\nwithout %q", version, got, want)
			}
		}
		if kex, err := SSHDKex(context.Background(), &shHost{}); err != nil || strings.Join(kex, ",") != "mlkem768x25519-sha256,curve25519-sha256" {
			t.Errorf("%s: SSHDKex %q, %v", version, kex, err)
		}
		if err := VerifySSHD(context.Background(), &sshdOnlyHost{}, "root", "100.64.0.10", 22, "203.0.113.1"); err != nil {
			t.Errorf("%s: %v", version, err)
		}
	}
	// Output without the two settings proves nothing: that fails.
	fakeSSHD(t, "Port 22\n")
	if err := VerifySSHD(context.Background(), &sshdOnlyHost{}, "root", "100.64.0.10", 22, "203.0.113.1"); err == nil || !strings.Contains(err.Error(), "does not show whether password") {
		t.Fatalf("missing settings passed: %v", err)
	}
	fakeSSHD(t, strings.Replace(sshdT["OpenSSH 10.6"], "PasswordAuthentication no", "PasswordAuthentication yes", 1))
	if err := VerifySSHD(context.Background(), &sshdOnlyHost{}, "root", "100.64.0.10", 22, "203.0.113.1"); err == nil || !strings.Contains(err.Error(), "still allows passwordauthentication") {
		t.Fatalf("PasswordAuthentication yes passed: %v", err)
	}
}

// sshdOnlyHost runs sshd -T through sh and finds no Match block.
type sshdOnlyHost struct{ shHost }

func (h *sshdOnlyHost) Output(ctx context.Context, cmd string) (string, error) {
	if strings.Contains(cmd, "awk -v f=") {
		return "", nil
	}
	return h.shHost.Output(ctx, cmd)
}

// post_quantum_only needs a cloudflared that knows --post-quantum. One that
// does not is refused before the token file or the running tunnel changes.
func TestSetupTunnelNeedsPostQuantumFlag(t *testing.T) {
	for name, c := range map[string]struct {
		help    string
		wantErr bool
	}{
		"2026.12.0": {help: "   --post-quantum, --pq   When given creates an experimental post-quantum secure tunnel (default: false)"},
		"2022.1.0":  {help: "   --protocol value   Protocol implementation to connect with Cloudflare's edge network.", wantErr: true},
	} {
		dir := t.TempDir()
		script := "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'cloudflared version " + name + " (built 2026-01-01)'; exit 0; fi\necho '" + c.help + "'\n"
		if err := os.WriteFile(filepath.Join(dir, "cloudflared"), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
		h := &shHost{}
		err := SetupTunnel(context.Background(), h, "eyJhIjoiYiJ9", true, func(string) {})
		if !c.wantErr {
			if h.files[TunnelTokenPath] == "" || !strings.Contains(h.files[unitDir+TunnelUnit+".service"], "run --post-quantum") {
				t.Errorf("%s: err %v, files %v", name, err, h.files)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), "cloudflared version 2022.1.0 (built 2026-01-01)") || !strings.Contains(err.Error(), "does not know --post-quantum") {
			t.Errorf("%s: err %v", name, err)
		}
		if len(h.files) != 0 || len(h.scripts) != 0 {
			t.Errorf("%s: changed the server anyway: %v %v", name, h.files, h.scripts)
		}
	}
}
