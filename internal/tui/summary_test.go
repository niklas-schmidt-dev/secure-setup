package tui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"

	"github.com/niklas-schmidt-dev/secure-setup/internal/plan"
	"github.com/niklas-schmidt-dev/secure-setup/internal/runner"
)

// Highlighted summary lines keep their colour codes, while text from the
// server still loses its own control characters.
func TestSummaryHighlightSurvivesCleaning(t *testing.T) {
	lipgloss.SetColorProfile(termenv.TrueColor)
	defer lipgloss.SetColorProfile(termenv.Ascii)
	p := plan.Default()
	out := Summary(&p, &runner.Result{RebootNeeded: true, TailscaleSSH: "off: refused\x1b]0;evil\a"})
	if strings.Contains(out, "?[") || !strings.Contains(out, "\x1b[") {
		t.Fatalf("highlight mangled or missing: %q", out)
	}
	if strings.Contains(out, "\x1b]0;") || strings.Contains(out, "\a") {
		t.Fatalf("server control characters reached the summary: %q", out)
	}
}

// Public SSH is called blocked only when a fresh connection showed it; an
// untested one says why instead of claiming it.
func TestSummaryPublicSSH(t *testing.T) {
	p := plan.Default()
	if out := Summary(&p, &runner.Result{PublicSSHClosed: true}); !strings.Contains(out, "blocked (verified") {
		t.Fatalf("verified block not shown: %q", out)
	}
	out := Summary(&p, &runner.Result{PublicSSHNote: "not tested: could not be tried from here"})
	if strings.Contains(out, "blocked") || strings.Contains(out, "still reachable") || !strings.Contains(out, "not tested: could not be tried from here") {
		t.Fatalf("untested public SSH: %q", out)
	}
}

// The summary names the run's key exchange, and highlights a classical one.
func TestSummaryKeyExchange(t *testing.T) {
	p := plan.Default()
	for _, c := range []struct {
		r    runner.Result
		want string
	}{
		{runner.Result{KeyExchange: "mlkem768x25519-sha256"}, "Key exchange             post-quantum (mlkem768x25519-sha256)"},
		{runner.Result{KeyExchange: "curve25519-sha256"}, "this run's connection used curve25519-sha256, which is not post-quantum"},
		{runner.Result{KeyExchange: "mlkem768x25519-sha256", PostQuantumOnly: true}, "post-quantum only; sshd refuses classical key exchange"},
		{runner.Result{Local: true, PostQuantumOnly: true}, "post-quantum only; sshd refuses classical key exchange"},
	} {
		if out := Summary(&p, &c.r); !strings.Contains(out, c.want) {
			t.Errorf("%+v: summary lacks %q:\n%s", c.r, c.want, out)
		}
	}
	if out := Summary(&p, &runner.Result{Local: true}); strings.Contains(out, "Key exchange") {
		t.Fatalf("a local run without the setting names a key exchange:\n%s", out)
	}
}
