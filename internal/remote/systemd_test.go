package remote

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// While PID 1 re-executes itself after an update, systemctl is refused. The
// wait gets past that, does not end the step when systemd is back, and says
// what is wrong when it stays away, also when systemctl hangs instead of
// failing. Run with systemctl stubbed and the minute cut to a second.
func TestWaitSystemctl(t *testing.T) {
	if _, err := exec.LookPath("timeout"); err != nil {
		t.Skip("needs timeout from coreutils, which every supported server has")
	}
	const refuse = "echo 'Failed to connect to system scope bus via local transport: Connection refused' >&2; exit 1"
	run := func(refused int, how string, systemd bool) (out string, calls int, took time.Duration, err error) {
		t.Helper()
		dir := t.TempDir()
		count, running := filepath.Join(dir, "calls"), filepath.Join(dir, "running")
		stubs := map[string]string{
			"systemctl": fmt.Sprintf("#!/bin/sh\necho x >> %[1]s\nif [ \"$(wc -l < %[1]s)\" -le %[2]d ]; then %[3]s; fi\necho Version=259\n", count, refused, how),
			"sleep":     "#!/bin/sh\nexec /bin/sleep 0.05\n",
		}
		for name, body := range stubs {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if systemd {
			if err := os.Mkdir(running, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		script := strings.NewReplacer("/run/systemd/system", running, "timeout 60 ", "timeout 1 ", "timeout 5 ", "timeout 1 ").Replace(waitSystemctl)
		cmd := exec.Command("sh", "-c", "set -eu\n"+script+"echo next\n")
		cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
		start := time.Now()
		b, err := cmd.CombinedOutput()
		took = time.Since(start)
		c, _ := os.ReadFile(count)
		return string(b), strings.Count(string(c), "x"), took, err
	}
	if out, calls, _, err := run(0, refuse, true); err != nil || out != "next\n" || calls != 1 {
		t.Fatalf("answers at once: %v, %d calls, %q", err, calls, out)
	}
	if out, calls, _, err := run(3, refuse, true); err != nil || out != "next\n" || calls != 4 {
		t.Fatalf("refused three times: %v, %d calls, %q", err, calls, out)
	}
	if out, _, _, err := run(1000, refuse, true); err == nil || !strings.Contains(out, "systemd has not answered systemctl for a minute: Failed to connect") || strings.Contains(out, "next") {
		t.Fatalf("never answers: %v, %q", err, out)
	}
	if out, _, took, err := run(1000, "exec /bin/sleep 20", true); err == nil || took > 10*time.Second || !strings.Contains(out, "systemd has not answered") || strings.Contains(out, "next") {
		t.Fatalf("hangs: %v after %s, %q", err, took, out)
	}
	// Detect runs it before it knows whether this is a systemd machine.
	if out, calls, _, err := run(1000, refuse, false); err != nil || out != "next\n" || calls != 0 {
		t.Fatalf("no systemd: %v, %d calls, %q", err, calls, out)
	}
}

// Every step that installs packages can update systemd, so each one waits
// before anything asks systemctl, and so does the first look at the server.
func TestPackageStepsWaitForSystemctl(t *testing.T) {
	ctx, quiet := context.Background(), func(string) {}
	installs := map[string]func(h Host, f *Facts) error{
		"apt-get upgrade": func(h Host, f *Facts) error { _, err := UpdateSystem(ctx, h, f, quiet); return err },
		"install -y -q --no-install-recommends nftables": func(h Host, f *Facts) error { return InstallPackages(ctx, h, f, quiet, "nftables") },
		`sh "$tmp"`:                           func(h Host, f *Facts) error { return InstallTailscale(ctx, h, f, quiet) },
		"DPkg::Lock::Timeout=300 cloudflared": func(h Host, f *Facts) error { return InstallCloudflared(ctx, h, f, quiet) },
	}
	for install, step := range installs {
		h := &bareHost{}
		if err := step(h, &Facts{PkgMgr: "apt-get"}); err != nil {
			t.Fatalf("%s: %v", install, err)
		}
		s := h.scripts[len(h.scripts)-1]
		_, after, ok := strings.Cut(s, install)
		if !ok {
			t.Fatalf("no script runs %q:\n%s", install, s)
		}
		before, _, ok := strings.Cut(after, waitSystemctl)
		if !ok || strings.Contains(before, "systemctl") {
			t.Fatalf("%s: systemctl is used before the wait, or there is none:\n%s", install, s)
		}
	}
	if !strings.HasPrefix(detectScript, waitSystemctl) {
		t.Fatal("Detect reads systemctl without waiting for it")
	}
}
