// Package tui is the guided wizard: a few forms, a pre-flight connection,
// then the run screen that follows the runner step by step.
package tui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/charmbracelet/bubbles/spinner"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/huh"
	"github.com/charmbracelet/lipgloss"

	"github.com/niklas-schmidt-dev/secure-setup/internal/localhost"
	"github.com/niklas-schmidt-dev/secure-setup/internal/plan"
	"github.com/niklas-schmidt-dev/secure-setup/internal/remote"
	"github.com/niklas-schmidt-dev/secure-setup/internal/runner"
	"github.com/niklas-schmidt-dev/secure-setup/internal/sshx"
	"github.com/niklas-schmidt-dev/secure-setup/internal/textui"
)

type phase int

const (
	phaseConnect phase = iota
	phasePreflight
	phaseTailscale
	phaseFirewall
	phaseReview
	phaseRun
	phaseDone
)

type stepState int

const (
	stepPending stepState = iota
	stepRunning
	stepDone
	stepSkipped
	stepFailed
)

// Run starts the wizard and blocks until it ends.
func Run(ctx context.Context, p *plan.Plan, version string) error {
	return run(ctx, p, version, nil, "")
}

// RunHere starts the wizard for this machine (`secure-setup here`): no
// connection questions, the rest is the same. loadedFrom names the saved
// plan p was read from, when the answers of an earlier run are filled in.
func RunHere(ctx context.Context, p *plan.Plan, version string, host *localhost.Host, loadedFrom string) error {
	return run(ctx, p, version, host, loadedFrom)
}

func run(ctx context.Context, p *plan.Plan, version string, local *localhost.Host, loadedFrom string) error {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	m := newModel(runCtx, cancel, p, version)
	if local != nil {
		m.local = local
		m.loadedFrom = loadedFrom
		m.phase = phasePreflight
		m.form = nil
	}
	// The program ends only through the model: a cancelled run still cleans
	// up, and the wizard waits for it. So no WithContext and no signal
	// handler of its own; a signal reaches the model as abortMsg.
	prog := tea.NewProgram(m, tea.WithAltScreen(), tea.WithoutSignalHandler())
	m.send = prog.Send
	stop := context.AfterFunc(ctx, func() { prog.Send(abortMsg{}) })
	defer stop()
	final, err := prog.Run()
	if err != nil {
		return err
	}
	if fm, ok := final.(*model); ok {
		return fm.exitErr()
	}
	return nil
}

// exitErr is what the wizard returns. An aborted run counts as aborted (exit
// 130) whatever error its cancelled step returned, e.g. "signal: killed"; the
// done screen showed that error already.
func (m *model) exitErr() error {
	if m.aborted && m.result == nil {
		return context.Canceled
	}
	return m.runErr
}

type model struct {
	ctx     context.Context
	cancel  context.CancelFunc
	send    func(tea.Msg)
	version string
	plan    *plan.Plan
	local   *localhost.Host // set for `secure-setup here`

	phase  phase
	width  int
	height int
	form   *huh.Form
	err    error // form-level or pre-flight error shown above the form

	// form bindings
	port        string
	authMethod  string
	keyPath     string
	password    string
	tsHostname  string
	tsAuthKey   string
	tsSSH       bool
	webChoice   string
	customWeb   []int // web ports of a loaded plan that the wizard has no choice for
	noSync      bool  // the loaded plan has web ports without the daily Cloudflare refresh
	tunnelToken string
	extraPorts  string
	allowPing   bool
	harden      bool
	rollback    int
	confirmBy   string
	review      string // the choice on the review: apply, change or quit
	loadedFrom  string // the saved plan the answers were filled in from
	preflightOK bool

	spin  spinner.Model
	facts *remote.Facts

	// pending question from the runner / pre-flight
	prompt     *promptMsg
	promptForm *huh.Form
	promptOK   bool
	promptText string

	// run screen
	running    bool // the runner has not returned yet
	aborted    bool // ctrl+c, a signal, or Quit on the review
	signalled  bool // a signal, not a person: leave once the run has returned
	steps      []string
	states     []stepState
	skipReason []string
	logs       []string
	attention  []string
	vp         viewport.Model
	result     *runner.Result
	runErr     error
	savedPath  string
	transcript *textui.Transcript // the log file of the run
}

func newModel(ctx context.Context, cancel context.CancelFunc, p *plan.Plan, version string) *model {
	m := &model{
		ctx:        ctx,
		cancel:     cancel,
		version:    version,
		plan:       p,
		port:       strconv.Itoa(p.Server.Port),
		authMethod: "key",
		keyPath:    p.Server.KeyPath,
		width:      80,
		height:     24,
	}
	m.bind()
	m.spin = spinner.New(spinner.WithSpinner(spinner.Dot), spinner.WithStyle(lipgloss.NewStyle().Foreground(colorAccent)))
	m.vp = viewport.New(78, 10)
	m.form = m.connectForm()
	return m
}

// bind fills the answers of the Tailscale and firewall questions from the
// plan: the defaults, a plan given with -f, or the one saved by an earlier
// run for this server.
func (m *model) bind() {
	p := m.plan
	m.tsHostname = p.Tailscale.Hostname
	m.tsSSH = p.Tailscale.SSH
	m.webChoice = webChoiceFor(p.Firewall)
	m.noSync = len(p.Firewall.WebPorts) > 0 && !p.Firewall.CloudflareSync
	m.customWeb = nil
	if m.webChoice == "custom" {
		m.customWeb = slices.Clone(p.Firewall.WebPorts)
	}
	m.allowPing = p.Firewall.AllowPing
	m.harden = p.SSH.Harden
	m.rollback = p.Firewall.RollbackSeconds
	m.confirmBy = p.Firewall.ConfirmBy
	if m.confirmBy == "" {
		m.confirmBy = plan.ConfirmLogin
	}
	var extra []int
	for _, port := range p.Firewall.TailnetPorts {
		if port != 22 {
			extra = append(extra, port)
		}
	}
	m.extraPorts = plan.FormatPorts(extra)
}

// loadSaved brings back the answers of the last run for this server, so a
// second pass through the wizard starts from them and not from the defaults.
// What was just typed about the connection stays.
func (m *model) loadSaved() {
	path := plan.DefaultSavePath(m.plan.Server.Host)
	saved, err := plan.Load(path)
	if err != nil || saved.Local {
		return
	}
	saved.Server = m.plan.Server
	*m.plan = saved
	m.bind()
	m.loadedFrom = path
}

func webChoiceFor(f plan.Firewall) string {
	if f.CloudflareTunnel {
		return "tunnel"
	}
	switch plan.FormatPorts(f.WebPorts) {
	case "443":
		return "https"
	case "80, 443":
		return "both"
	case "":
		return "none"
	}
	return "custom"
}

// ---- forms ----

func (m *model) connectForm() *huh.Form {
	return m.sized(huh.NewForm(
		huh.NewGroup(
			huh.NewNote().Title("secure-setup "+m.version).
				Description("Locks a fresh server down so only you can reach it: SSH over Tailscale, HTTPS only from Cloudflare, nothing else.\nFirst, how do we reach the server today?"),
			huh.NewInput().Title("Server address").Description("Public IP or hostname from your provider").
				Placeholder("203.0.113.10").Value(&m.plan.Server.Host).Validate(validateHost),
			huh.NewInput().Title("SSH port").Value(&m.port).Validate(validatePort),
			huh.NewInput().Title("SSH user").Description("root, or a user with passwordless sudo").Value(&m.plan.Server.User).Validate(huh.ValidateNotEmpty()),
			huh.NewSelect[string]().Title("Authentication").
				Options(
					huh.NewOption("SSH key or ssh-agent (recommended)", "key"),
					huh.NewOption("Password", "password"),
				).Value(&m.authMethod),
		),
		huh.NewGroup(
			huh.NewInput().Title("Private key file").Description("Leave empty to use ssh-agent and ~/.ssh/id_ed25519, id_ecdsa, id_rsa").
				Placeholder("~/.ssh/id_ed25519").Value(&m.keyPath).Validate(validateKeyPath),
		).WithHideFunc(func() bool { return m.authMethod != "key" }),
		huh.NewGroup(
			huh.NewInput().Title("Password").Description("Used once to log in; your public key is installed and password login is turned off afterwards").
				EchoMode(huh.EchoModePassword).Value(&m.password).Validate(huh.ValidateNotEmpty()),
		).WithHideFunc(func() bool { return m.authMethod != "password" }),
	).WithShowHelp(true))
}

func (m *model) tailscaleForm() *huh.Form {
	f := m.facts
	desc := "Not installed yet; the official installer will be used."
	if f.Tailscale {
		desc = "Installed, state: " + orDash(f.TailscaleState) + "."
	}
	if m.tsHostname == "" {
		m.tsHostname = f.Hostname
	}
	if m.loadedFrom != "" {
		desc += "\nYour answers from the last run are filled in (" + shortenHome(m.loadedFrom) + ")."
	}
	target := "this server"
	if m.local != nil {
		target = "this machine"
	}
	fields := []huh.Field{
		huh.NewNote().Title("Tailscale").Description(desc + "\nThe tailnet becomes the only way to administer " + target + "."),
		huh.NewInput().Title("Name in the tailnet").Value(&m.tsHostname).Validate(validateHost),
		huh.NewInput().Title("Auth key (optional)").
			Description("From https://login.tailscale.com/admin/settings/keys. Leave empty to approve the server with a login link instead.").
			EchoMode(huh.EchoModePassword).Value(&m.tsAuthKey),
		huh.NewConfirm().Title("Enable Tailscale SSH?").
			Description("Lets tailnet identities log in without keys; your normal SSH keys keep working too.").
			Affirmative("Yes").Negative("No").Value(&m.tsSSH),
	}
	return m.sized(huh.NewForm(huh.NewGroup(fields...)).WithShowHelp(true))
}

func (m *model) firewallForm() *huh.Form {
	f := m.facts
	note := fmt.Sprintf("Internet interface: %s. SSH port: %d. Everything inbound is dropped except what you allow here.", f.WANIface, f.SSHPort)
	if f.Docker {
		note += "\nDocker found: published container ports stay reachable from the tailnet, and from the internet only via Cloudflare on the web ports."
	}
	if m.loadedFrom != "" {
		note += "\nYour answers from the last run are filled in (" + shortenHome(m.loadedFrom) + ")."
	}
	web := []huh.Option[string]{
		huh.NewOption("HTTPS (443) from Cloudflare's IP ranges only (recommended)", "https"),
		huh.NewOption("HTTP (80) and HTTPS (443) from Cloudflare's IP ranges only", "both"),
		huh.NewOption("Cloudflare Tunnel: no open port at all (stronger protection)", "tunnel"),
		huh.NewOption("No web traffic at all", "none"),
	}
	if len(m.customWeb) > 0 {
		// A plan can name other ports than the wizard offers; keep them.
		web = append([]huh.Option[string]{huh.NewOption("TCP "+plan.FormatPorts(m.customWeb)+" from Cloudflare's IP ranges only (from the plan)", "custom")}, web...)
	}
	fields := []huh.Field{
		huh.NewNote().Title("Firewall").Description(note),
		huh.NewSelect[string]().Title("Web traffic").Options(web...).Value(&m.webChoice),
		huh.NewInput().Title("Extra ports reachable from the tailnet (optional)").
			Description(fmt.Sprintf("SSH (%d) is always included. Example: 8080, 9090", f.SSHPort)).
			Placeholder("none").Value(&m.extraPorts).Validate(validatePorts),
		huh.NewConfirm().Title("Answer ping from the internet?").Description("Rate limited. Handy for uptime checks; off hides the host a little more.").
			Affirmative("Yes").Negative("No").Value(&m.allowPing),
		huh.NewConfirm().Title("Turn off password login for SSH?").Description("Keys only. Your public key is installed first and verified before passwords are disabled.").
			Affirmative("Yes").Negative("No").Value(&m.harden),
		huh.NewSelect[int]().Title("Rollback window").
			Description("If the new rules cannot be confirmed over the tailnet in time, the server restores its previous firewall by itself.").
			Options(
				huh.NewOption("60 seconds", 60),
				huh.NewOption("2 minutes (recommended)", 120),
				huh.NewOption("5 minutes", 300),
			).Value(&m.rollback),
	}
	if m.local != nil {
		fields = append(fields, huh.NewSelect[string]().Title("How to confirm the new rules").
			Description("A login from another device proves they let you in. Self-checks are for unattended setups where nobody can log in.").
			Options(
				huh.NewOption("I log in over the tailnet from another device (recommended)", plan.ConfirmLogin),
				huh.NewOption("Self-checks only (unattended)", plan.ConfirmSelf),
			).Value(&m.confirmBy))
	}
	// Their own page, so the firewall page still fits a small terminal.
	update := huh.NewConfirm().Title("Update the system first?").
		Description("Installs pending package updates (apt upgrade, dnf upgrade, ...) before anything else. Recommended.").
		Affirmative("Yes").Negative("No").Value(&m.plan.UpdateSystem)
	auto := huh.NewConfirm().Title("Install security updates automatically from now on?").
		Description("Turns on the system's own unattended updates (unattended-upgrades, dnf-automatic), so fixes keep arriving after this run. Recommended.").
		Affirmative("Yes").Negative("No").Value(&m.plan.AutoUpdates)
	reboot := huh.NewConfirm().Title("Reboot at the end and check that everything comes back?").
		Description("The real test that the rules, Tailscale and sshd survive a restart. Recommended.").
		Affirmative("Yes").Negative("No").Value(&m.plan.Reboot)
	// Only for the tunnel: the token from the Cloudflare dashboard.
	tunnel := huh.NewGroup(
		huh.NewNote().Title("Cloudflare Tunnel").Description("cloudflared connects out to Cloudflare, so no web port is opened. In the Cloudflare dashboard, create a tunnel (Networks > Tunnels). On its install page, copy the command under \"Install as service\" with its copy button and paste it here as it is; the token is taken out of it. The page waits for a connection until this run has connected the tunnel. Then click Next there and route your hostname to the local service (for example http://localhost:8080)."),
		huh.NewInput().Title("Tunnel token or install command").Description("The whole \"Install as service\" command (sudo cloudflared service install eyJ...) or just the token. Leave empty on a rerun to keep the stored token.").
			EchoMode(huh.EchoModePassword).Value(&m.tunnelToken),
	).WithHideFunc(func() bool { return m.webChoice != "tunnel" })
	return m.sized(huh.NewForm(huh.NewGroup(fields...), tunnel, huh.NewGroup(update, auto, reboot)).WithShowHelp(true))
}

func (m *model) reviewForm() *huh.Form {
	m.review = "apply"
	return m.sized(huh.NewForm(huh.NewGroup(
		huh.NewNote().Title("Review").Description(m.summary()),
		huh.NewSelect[string]().Title("Apply this setup now?").
			Options(
				huh.NewOption("Apply", "apply"),
				huh.NewOption("Change the answers", "change"),
				huh.NewOption("Quit, the server stays as it is", "quit"),
			).Value(&m.review),
	)).WithShowHelp(true))
}

// questions shows the first page of questions: Tailscale, unless the server
// is on the tailnet already or uses another private network.
func (m *model) questions() tea.Cmd {
	if m.facts.TailscaleState == "Running" || m.plan.Tailscale.UseExisting {
		m.phase = phaseFirewall
		m.form = m.firewallForm()
	} else {
		m.phase = phaseTailscale
		m.form = m.tailscaleForm()
	}
	return m.form.Init()
}

func (m *model) summary() string {
	p := m.plan
	f := m.facts
	var b strings.Builder
	line := func(k, v string) { fmt.Fprintf(&b, "%-17s %s\n", k, v) }
	if m.local != nil {
		line("Server", "this machine, host "+f.Hostname)
	} else {
		line("Server", p.Address())
	}
	line("", f.PrettyName)
	switch {
	case p.Tailscale.UseExisting:
		line("Private network", p.Tailscale.AdminAddress+" on "+p.Tailscale.AdminInterface+" (no Tailscale)")
	case f.TailscaleState == "Running":
		line("Tailscale", "already connected as "+f.TailscaleIPv4)
	case p.Tailscale.AuthKey != "":
		line("Tailscale", "join as "+p.Tailscale.Hostname+" with the auth key")
	default:
		line("Tailscale", "join as "+p.Tailscale.Hostname+" via login link")
	}
	if p.Tailscale.SSH {
		line("", "Tailscale SSH enabled")
	}
	if !p.Tailscale.UseExisting && len(p.Tailscale.Tags) > 0 {
		line("", "tags "+strings.Join(p.Tailscale.Tags, ", ")+" (from the plan)")
	}
	if !p.Tailscale.UseExisting && p.Tailscale.LoginServer != "" {
		line("", "login server "+p.Tailscale.LoginServer+" (from the plan)")
	}
	line("SSH", "TCP "+plan.FormatPorts(p.Firewall.TailnetPorts)+" on "+p.Tailscale.AdminInterface+" only")
	switch {
	case p.Firewall.CloudflareTunnel:
		line("Web", "through a Cloudflare Tunnel; no web port opened")
	case len(p.Firewall.WebPorts) > 0:
		line("Web", "TCP "+plan.FormatPorts(p.Firewall.WebPorts)+" on "+p.Firewall.WANInterface+", Cloudflare only")
		line("", map[bool]string{true: "ranges refreshed daily", false: "ranges not refreshed (from the plan)"}[p.Firewall.CloudflareSync])
	default:
		line("Web", "none")
	}
	if public := plan.PublicPorts(p.Firewall); public != "" {
		line("Public ports", public+", open to the whole internet (from the plan)")
	}
	line("Ping", yesNo(p.Firewall.AllowPing))
	line("Password login", map[bool]string{true: "disabled (keys only)", false: "unchanged"}[p.SSH.Harden])
	if p.PostQuantumOnly {
		line("Key exchange", "post-quantum only: sshd and the tunnel refuse classical key exchange (from the plan)")
	}
	line("System update", map[bool]string{true: "first, before anything is installed", false: "skipped"}[p.UpdateSystem])
	line("Automatic updates", map[bool]string{true: "turned on", false: "unchanged"}[p.AutoUpdates])
	line("Reboot", map[bool]string{true: "at the end, then check that everything comes back", false: "no"}[p.Reboot])
	line("Everything else", "dropped")
	line("Rollback window", fmt.Sprintf("%d seconds", p.Firewall.RollbackSeconds))
	if m.local != nil {
		line("Confirmation", map[string]string{plan.ConfirmSelf: "self-checks (unattended)"}[p.Firewall.ConfirmBy]+map[string]string{plan.ConfirmLogin: "a new login from another device"}[p.Firewall.ConfirmBy])
	}
	if m.savedPath != "" {
		line("Plan saved to", shortenHome(m.savedPath))
	}
	return b.String()
}

func shortenHome(path string) string {
	home, err := os.UserHomeDir()
	if err == nil && home != "" && strings.HasPrefix(path, home+string(os.PathSeparator)) {
		return "~" + path[len(home):]
	}
	return path
}

// ---- validators ----

func validateHost(s string) error {
	s = strings.TrimSpace(s)
	if s == "" {
		return errors.New("required")
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == ':') {
			return errors.New("only letters, digits, dots and dashes")
		}
	}
	return nil
}

func validatePort(s string) error {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 1 || n > 65535 {
		return errors.New("1-65535")
	}
	return nil
}

func validatePorts(s string) error {
	_, err := plan.ParsePorts(s)
	return err
}

func validateKeyPath(s string) error {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	if _, err := os.Stat(sshx.ExpandHome(s)); err != nil {
		return errors.New("file not found")
	}
	return nil
}

// ---- messages ----

type preflightMsg struct {
	facts *remote.Facts
	err   error
}

type runEventMsg runner.Event

type runDoneMsg struct {
	result *runner.Result
	err    error
}

// abortMsg is a SIGINT or SIGTERM; it acts like ctrl+c.
type abortMsg struct{}

// ---- tea.Model ----

func (m *model) Init() tea.Cmd {
	if m.local != nil {
		return tea.Batch(m.spin.Tick, m.preflight())
	}
	return tea.Batch(m.form.Init(), m.spin.Tick)
}

func (m *model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		if msg.Width <= 0 || msg.Height <= 0 {
			return m, nil // unknown size (some ptys); keep the defaults
		}
		m.width, m.height = msg.Width, msg.Height
		m.vp.Width = clamp(m.width-4, 20, 160)
		m.vp.Height = clamp(m.height-len(m.steps)-12, 4, 30)
		m.vp.SetContent(strings.Join(m.logs, "\n"))
		m.vp.GotoBottom()
		for _, f := range []*huh.Form{m.form, m.promptForm} {
			if f != nil {
				m.sized(f)
			}
		}
		return m, nil

	case abortMsg:
		m.signalled = true
		return m.abort()

	case tea.KeyMsg:
		switch msg.String() {
		case "ctrl+c":
			return m.abort()
		case "q", "enter", "esc":
			if m.phase == phaseDone {
				return m, tea.Quit
			}
		}

	case spinner.TickMsg:
		var cmd tea.Cmd
		m.spin, cmd = m.spin.Update(msg)
		return m, cmd

	case promptMsg:
		if m.aborted {
			// Asked before the cancel arrived; nobody waits for the answer.
			msg.reply <- promptReply{abort: true}
			return m, nil
		}
		pm := msg
		m.prompt = &pm
		m.promptOK, m.promptText = false, ""
		switch msg.kind {
		case promptConfirm:
			m.promptForm = m.sized(huh.NewForm(huh.NewGroup(
				huh.NewConfirm().Title(msg.title).Description(msg.detail).Affirmative("Yes").Negative("No").Value(&m.promptOK),
			)))
		case promptSecret:
			m.promptForm = m.sized(huh.NewForm(huh.NewGroup(
				huh.NewInput().Title(msg.title).Description(msg.detail).EchoMode(huh.EchoModePassword).Value(&m.promptText),
			)))
		}
		return m, m.promptForm.Init()

	case preflightMsg:
		if msg.err != nil {
			if m.local != nil {
				m.runErr = msg.err
				m.cancel()
				return m, tea.Quit
			}
			m.err = msg.err
			m.phase = phaseConnect
			m.form = m.connectForm()
			return m, m.form.Init()
		}
		m.facts = msg.facts
		m.err = nil
		return m, m.questions()

	case runEventMsg:
		m.applyEvent(runner.Event(msg))
		return m, nil

	case runDoneMsg:
		m.result, m.runErr = msg.result, msg.err
		m.running = false
		m.prompt, m.promptForm = nil, nil
		m.phase = phaseDone
		if m.signalled {
			return m, tea.Quit
		}
		return m, nil
	}

	// A pending question takes all input until answered.
	if m.promptForm != nil {
		f, cmd := m.promptForm.Update(msg)
		if ff, ok := f.(*huh.Form); ok {
			m.promptForm = ff
		}
		switch m.promptForm.State {
		case huh.StateCompleted:
			m.prompt.reply <- promptReply{ok: m.promptOK, text: m.promptText}
			m.prompt, m.promptForm = nil, nil
		case huh.StateAborted:
			m.prompt.reply <- promptReply{abort: true}
			m.prompt, m.promptForm = nil, nil
		}
		return m, cmd
	}

	if m.form == nil {
		return m, nil
	}
	f, cmd := m.form.Update(msg)
	if ff, ok := f.(*huh.Form); ok {
		m.form = ff
	}
	switch m.form.State {
	case huh.StateAborted:
		return m.abort()
	case huh.StateCompleted:
		return m.advance()
	}
	return m, cmd
}

// abort answers ctrl+c and signals. Outside a run the wizard ends at once.
// A running setup is cancelled, and the wizard stays until the runner has
// undone what it can; a second ctrl+c leaves without waiting.
func (m *model) abort() (tea.Model, tea.Cmd) {
	m.cancel()
	if !m.running || m.aborted {
		m.aborted = true
		return m, tea.Quit
	}
	m.aborted = true
	// The cancel answered the runner's open question, if there was one.
	m.prompt, m.promptForm = nil, nil
	m.addLog("stopping: undoing what this run changed")
	return m, nil
}

// advance moves from a completed form to the next phase.
func (m *model) advance() (tea.Model, tea.Cmd) {
	p := m.plan
	switch m.phase {
	case phaseConnect:
		p.Server.Host = strings.TrimSpace(p.Server.Host)
		p.Server.Port, _ = strconv.Atoi(strings.TrimSpace(m.port))
		p.Server.User = strings.TrimSpace(p.Server.User)
		if m.authMethod == "key" {
			p.Server.KeyPath = strings.TrimSpace(m.keyPath)
			p.Server.Password = ""
		} else {
			p.Server.KeyPath = ""
			p.Server.Password = m.password
		}
		m.loadSaved()
		m.phase = phasePreflight
		m.form = nil
		m.err = nil
		return m, tea.Batch(m.spin.Tick, m.preflight())

	case phaseTailscale:
		p.Tailscale.Hostname = strings.TrimSpace(m.tsHostname)
		p.Tailscale.AuthKey = strings.TrimSpace(m.tsAuthKey)
		p.Tailscale.SSH = m.tsSSH
		m.phase = phaseFirewall
		m.form = m.firewallForm()
		return m, m.form.Init()

	case phaseFirewall:
		switch m.webChoice {
		case "https":
			p.Firewall.WebPorts = []int{443}
		case "both":
			p.Firewall.WebPorts = []int{80, 443}
		case "custom":
			p.Firewall.WebPorts = slices.Clone(m.customWeb)
		default:
			p.Firewall.WebPorts = nil
		}
		p.Firewall.CloudflareTunnel = m.webChoice == "tunnel"
		if p.Firewall.CloudflareTunnel && m.tunnelToken != "" {
			p.Firewall.TunnelToken = m.tunnelToken
		}
		p.Firewall.CloudflareSync = len(p.Firewall.WebPorts) > 0 && !m.noSync
		extra, _ := plan.ParsePorts(m.extraPorts)
		p.Firewall.TailnetPorts = append([]int{m.facts.SSHPort}, extra...)
		p.Firewall.AllowPing = m.allowPing
		p.Firewall.RollbackSeconds = m.rollback
		p.Firewall.WANInterface = m.facts.WANIface
		p.SSH.Harden = m.harden
		p.SSH.AddLocalKey = m.harden
		if m.local != nil {
			p.Firewall.ConfirmBy = m.confirmBy
		}
		if err := p.Validate(); err != nil {
			m.err = err
			m.form = m.firewallForm()
			return m, m.form.Init()
		}
		m.savedPath = plan.DefaultSavePath(p.Server.Host)
		if m.local != nil {
			m.savedPath = plan.LocalSavePath
		}
		saved := *p
		saved.Firewall.WANInterface = "" // a host fact: detected again on every replay
		if err := saved.Save(m.savedPath); err != nil {
			m.savedPath = ""
		}
		m.phase = phaseReview
		m.form = m.reviewForm()
		return m, m.form.Init()

	case phaseReview:
		switch m.review {
		case "change":
			// Back to the questions; every answer is still filled in.
			return m, m.questions()
		case "quit":
			return m.abort()
		}
		m.phase = phaseRun
		m.form = nil
		return m, tea.Batch(m.spin.Tick, m.startRun())
	}
	return m, nil
}

// preflight connects once: host key prompt, root check, facts.
func (m *model) preflight() tea.Cmd {
	p := *m.plan
	pr := prompter{send: m.send}
	ctx := m.ctx
	if m.local != nil {
		local := m.local
		return func() tea.Msg {
			f, err := remote.Detect(ctx, local)
			if err != nil {
				return preflightMsg{err: err}
			}
			if err := checkFacts(f); err != nil {
				return preflightMsg{err: err}
			}
			return preflightMsg{facts: f}
		}
	}
	return func() tea.Msg {
		auth := sshx.Auth{User: p.Server.User, KeyPath: p.Server.KeyPath, Password: p.Server.Password}
		if auth.KeyPath != "" && sshx.KeyNeedsPassphrase(auth.KeyPath) {
			pp, err := pr.Secret(ctx, "Passphrase for "+auth.KeyPath, "The private key is encrypted.")
			if err != nil {
				return preflightMsg{err: err}
			}
			auth.Passphrase = pp
			m.plan.Server.Passphrase = pp
		}
		if auth.Password != "" && p.SSH.Harden && len(sshx.LocalPublicKeys(auth, "")) == 0 {
			return preflightMsg{err: errors.New("no public key on this computer to install on the server; run `ssh-keygen -t ed25519` first (or choose key authentication)")}
		}
		c, err := sshx.Dial(ctx, p.Address(), auth, sshx.HostKeyPolicy{Prompter: pr, Fingerprint: p.Server.HostKey})
		if err != nil {
			return preflightMsg{err: err}
		}
		defer c.Close()
		if err := c.EnsureRoot(ctx); err != nil {
			return preflightMsg{err: err}
		}
		f, err := remote.Detect(ctx, c)
		if err != nil {
			return preflightMsg{err: err}
		}
		if err := checkFacts(f); err != nil {
			return preflightMsg{err: err}
		}
		return preflightMsg{facts: f}
	}
}

func checkFacts(f *remote.Facts) error {
	if !f.Systemd {
		return errors.New("the server does not run systemd, which secure-setup needs for the rollback timer")
	}
	if f.PkgMgr == "" {
		return errors.New("no supported package manager on the server (apt-get, dnf, yum, pacman, zypper)")
	}
	if f.WANIface == "" {
		return errors.New("could not find the server's internet interface (no default route)")
	}
	return nil
}

func (m *model) startRun() tea.Cmd {
	name := m.plan.Server.Host
	if m.local != nil {
		name = "this-machine"
	}
	opts := runner.Options{Plan: m.plan, Prompt: prompter{send: m.send}, Local: m.local}
	// The run screen goes away with the wizard; the log file stays.
	log := textui.OpenTranscript(name, runner.New(opts).Steps())
	m.transcript = log
	opts.Report = func(e runner.Event) {
		log.Event(e)
		m.send(runEventMsg(e))
	}
	r := runner.New(opts)
	m.steps = r.Steps()
	m.states = make([]stepState, len(m.steps))
	m.skipReason = make([]string, len(m.steps))
	m.vp.Height = clamp(m.height-len(m.steps)-12, 4, 30)
	m.running = true
	ctx := m.ctx
	return func() tea.Msg {
		res, err := r.Run(ctx)
		if err == nil {
			log.Note(Summary(m.plan, res))
		}
		log.Close()
		return runDoneMsg{result: res, err: err}
	}
}

func (m *model) applyEvent(e runner.Event) {
	if e.Step >= 0 && e.Step < len(m.states) {
		switch e.Kind {
		case runner.StepStart:
			m.states[e.Step] = stepRunning
		case runner.StepDone:
			m.states[e.Step] = stepDone
		case runner.StepSkipped:
			m.states[e.Step] = stepSkipped
			m.skipReason[e.Step] = e.Text
		case runner.StepFailed:
			m.states[e.Step] = stepFailed
		}
	}
	switch e.Kind {
	case runner.Log:
		m.addLog(e.Text)
	case runner.Attention:
		// Only the latest is shown; keep a few, each at most a screenful.
		m.attention = append(m.attention, cut(e.Text, 4000))
		if len(m.attention) > 10 {
			m.attention = m.attention[len(m.attention)-10:]
		}
		m.addLog("! " + strings.ReplaceAll(e.Text, "\n", " "))
	case runner.StepFailed:
		m.addLog(errStyle.Render("error: ") + e.Text)
	}
}

// maxLogLine is the longest log line the run screen keeps; output lines from
// the server can be up to a megabyte long.
const maxLogLine = 1000

func (m *model) addLog(line string) {
	m.logs = append(m.logs, cut(line, maxLogLine))
	if len(m.logs) > 400 {
		m.logs = m.logs[len(m.logs)-400:]
	}
	m.vp.SetContent(strings.Join(m.logs, "\n"))
	m.vp.GotoBottom()
}

// ---- view ----

func (m *model) View() string {
	var b strings.Builder
	if m.promptForm != nil {
		b.WriteString(headerStyle.Render(titleStyle.Render("secure-setup") + mutedStyle.Render("  needs your answer")))
		b.WriteString("\n")
		b.WriteString(m.promptForm.View())
		return b.String()
	}
	switch m.phase {
	case phasePreflight:
		b.WriteString(headerStyle.Render(titleStyle.Render("secure-setup")))
		b.WriteString("\n")
		if m.local != nil {
			b.WriteString(m.spin.View() + " Looking around on this machine...\n")
		} else {
			b.WriteString(m.spin.View() + " Connecting to " + m.plan.Address() + " and looking around...\n")
		}
		b.WriteString(mutedStyle.Render("\nctrl+c to abort"))
	case phaseRun:
		b.WriteString(m.runView())
	case phaseDone:
		b.WriteString(m.doneView())
	default:
		if m.err != nil {
			b.WriteString(errorBox.Width(clamp(m.width-2, 20, 100)).Render(errStyle.Render("Could not continue: ") + runner.Printable(m.err.Error())))
			b.WriteString("\n\n")
		}
		if m.form != nil {
			b.WriteString(m.form.View())
		}
	}
	return b.String()
}

func (m *model) target() string {
	if m.local != nil {
		if m.facts != nil {
			return "this machine (" + m.facts.Hostname + ")"
		}
		return "this machine"
	}
	return m.plan.Server.Host
}

func (m *model) runView() string {
	var b strings.Builder
	b.WriteString(headerStyle.Render(titleStyle.Render("secure-setup") + mutedStyle.Render("  "+m.target())))
	b.WriteString("\n")
	for i, name := range m.steps {
		var mark, text string
		switch m.states[i] {
		case stepRunning:
			mark, text = m.spin.View(), boldStyle.Render(name)
		case stepDone:
			mark, text = okStyle.Render("✓"), name
		case stepSkipped:
			mark, text = mutedStyle.Render("–"), mutedStyle.Render(name+"  ("+m.skipReason[i]+")")
		case stepFailed:
			mark, text = errStyle.Render("✗"), errStyle.Render(name)
		default:
			mark, text = mutedStyle.Render("○"), mutedStyle.Render(name)
		}
		fmt.Fprintf(&b, " %s %s\n", mark, text)
	}
	if n := len(m.attention); n > 0 && !m.aborted {
		b.WriteString("\n")
		b.WriteString(attentionBox.Width(clamp(m.width-2, 20, 100)).Render(m.attention[n-1]))
		b.WriteString("\n")
	}
	b.WriteString("\n")
	b.WriteString(boxStyle.Width(m.vp.Width).Render(logStyle.Render(m.vp.View())))
	b.WriteString("\n")
	if m.aborted {
		b.WriteString(warnStyle.Render("Stopping: undoing what this run changed. ctrl+c again leaves without waiting."))
	} else {
		b.WriteString(mutedStyle.Render("ctrl+c aborts; a rollback timer protects the server during the firewall steps"))
	}
	return b.String()
}

func (m *model) doneView() string {
	var b strings.Builder
	b.WriteString(headerStyle.Render(titleStyle.Render("secure-setup") + mutedStyle.Render("  "+m.target())))
	b.WriteString("\n")
	if m.runErr != nil {
		title, again := "Setup did not finish", "Fix the cause and run again with:  "
		if m.aborted {
			title, again = "Setup stopped", "Run it again with:  "
		}
		b.WriteString(errorBox.Width(clamp(m.width-2, 20, 100)).Render(errStyle.Render(title+"\n\n") + runner.Printable(m.runErr.Error())))
		b.WriteString("\n\n")
		b.WriteString("Last output:\n")
		tail := m.logs
		if len(tail) > 12 {
			tail = tail[len(tail)-12:]
		}
		b.WriteString(logStyle.Render(strings.Join(tail, "\n")))
		b.WriteString("\n\n")
		if m.aborted {
			b.WriteString("A firewall still waiting for its confirmation goes back to the previous rules when its rollback timer fires.\n")
		}
		if m.savedPath != "" && m.local != nil {
			b.WriteString(again + "secure-setup here -f " + m.savedPath + "\n")
		} else if m.savedPath != "" {
			b.WriteString(again + "secure-setup apply -f " + m.savedPath + "\n")
		}
	} else {
		if m.local != nil {
			b.WriteString(okStyle.Render("✓ This machine is locked down.") + "\n\n")
		} else {
			b.WriteString(okStyle.Render("✓ The server is locked down.") + "\n\n")
		}
		b.WriteString(Summary(m.plan, m.result))
	}
	if m.transcript != nil && m.transcript.Path != "" {
		b.WriteString("\nLog of this run:  " + shortenHome(m.transcript.Path) + "\n")
	}
	b.WriteString("\n" + mutedStyle.Render("press q to exit"))
	return b.String()
}

// Summary describes the final state in plain words (shared with the text UI).
func Summary(p *plan.Plan, r *runner.Result) string {
	if r == nil {
		return ""
	}
	var b strings.Builder
	line := func(k, v string) { fmt.Fprintf(&b, "%-24s %s\n", k, runner.Printable(v)) }
	// warn highlights a line; the text is cleaned before the style's own
	// escape codes are added, so they survive.
	warn := func(k, v string) { fmt.Fprintf(&b, "%-24s %s\n", k, warnStyle.Render(runner.Printable(v))) }
	target := r.AdminAddress
	if r.DNSName != "" {
		target = r.DNSName
	}
	port := ""
	if r.SSHPort != 22 {
		port = fmt.Sprintf(" -p %d", r.SSHPort)
	}
	user := p.Server.User
	if user == "" {
		user = "root"
	}
	line("SSH from now on", fmt.Sprintf("ssh%s %s@%s", port, user, target))
	if r.DNSName != "" {
		line("", "(tailnet IP "+r.AdminAddress+")")
	}
	public := p.Server.Host
	if r.Local {
		public = r.PublicAddress
	}
	if r.Tunnel {
		pq := ""
		if p.PostQuantumOnly {
			pq = " (post-quantum key exchange required)"
		}
		line("Web", "through the Cloudflare Tunnel"+pq+"; no web port is open. Route hostnames in the Cloudflare dashboard")
	} else if len(r.WebPorts) > 0 {
		where := ""
		if public != "" {
			where = "; point a proxied DNS record at " + public
		}
		line("Web", "TCP "+plan.FormatPorts(r.WebPorts)+" from Cloudflare only"+where)
	}
	if public := plan.PublicPorts(p.Firewall); public != "" {
		warn("Public ports", public+", open to the whole internet")
	}
	switch {
	case r.Local && r.ConfirmedBy != "":
		line("Confirmed by", r.ConfirmedBy)
		if r.PublicSSHNote != "" {
			line("Public SSH", "not testable from inside; "+r.PublicSSHNote)
		}
	case r.PublicSSHClosed:
		line("Public SSH", "blocked (verified with a fresh connection from here)")
	default:
		warn("Public SSH", r.PublicSSHNote)
	}
	if r.Hardened {
		line("Password login", "disabled; keys only")
	} else if r.HardenNote != "" {
		warn("Password login", "unchanged: "+r.HardenNote)
	}
	switch {
	case r.PostQuantumOnly:
		line("Key exchange", "post-quantum only; sshd refuses classical key exchange")
	case r.KeyExchange == "":
	case sshx.IsPostQuantumKex(r.KeyExchange):
		line("Key exchange", "post-quantum ("+r.KeyExchange+")")
	default:
		warn("Key exchange", "this run's connection used "+r.KeyExchange+", which is not post-quantum; `secure-setup status` shows what sshd offers and how to add ML-KEM")
	}
	switch {
	case r.TailscaleSSH == "on":
		line("Tailscale SSH", "on: logins over the tailnet follow your tailnet policy")
	case r.TailscaleSSH != "":
		warn("Tailscale SSH", r.TailscaleSSH)
	}
	if r.AutoUpdates {
		line("Updates", "install by themselves from now on")
	} else if r.AutoUpdatesNote != "" {
		warn("Updates", "not automatic: "+r.AutoUpdatesNote)
	}
	switch {
	case r.RebootChecked:
		line("Reboot", "done; rules, Tailscale and sshd came back on their own")
	case r.RebootScheduled:
		line("Reboot", "in 15 seconds; the check after the boot writes /var/log/secure-setup-bootcheck.log and your next login message")
	case r.RebootNeeded:
		warn("Reboot", "recommended: the system update needs it to finish")
	}
	line("Rules", "/etc/nftables.conf (nft list ruleset)")
	if len(r.WebPorts) > 0 {
		line("Cloudflare ranges", "/etc/secure-setup/cloudflare.nft, refreshed daily")
	}
	if r.Local {
		line("Undo everything", "secure-setup undo --here")
	} else {
		line("Undo everything", fmt.Sprintf("secure-setup undo --host %s --user %s", r.AdminAddress, user))
	}
	return b.String()
}

// cut shortens s to at most n bytes, on a character boundary.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "..."
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func orDash(s string) string {
	if s == "" {
		return "not running"
	}
	return s
}

// sized hands a form the terminal size. Bubbletea sends it once at the start
// and on a resize; a form that never gets it neither wraps nor fits, and cuts
// every description to its first line.
func (m *model) sized(f *huh.Form) *huh.Form {
	f.Update(tea.WindowSizeMsg{Width: clamp(m.width-2, 20, 100), Height: max(m.height-4, 8)})
	return f
}

func clamp(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
