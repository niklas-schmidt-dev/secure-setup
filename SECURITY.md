# Security

secure-setup rewrites the firewall and the SSH daemon configuration of a
server you point it at. Read this before trusting it with a machine you care
about.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting on this repository
(Security tab, "Report a vulnerability"). Please do not open a public issue
for anything that could lock people out of their servers or let others in.

## What the tool does, and does not do

It is a single static binary, run either on your machine or on the server
(`secure-setup here`). It makes outbound connections to:

- the server you name, over SSH (when run from your machine)
- `www.cloudflare.com`, to fetch the published IP ranges
- `github.com`, only through `install.sh`, to download a release

It sends no telemetry and writes only the plan (never secrets) to
`~/.config/secure-setup/<host>.json` or `/etc/secure-setup/plan.json`, the
log of each run to `~/.config/secure-setup/logs/` (readable by you only; it
holds what the run printed, including a Tailscale login link), and
`~/.ssh/known_hosts` after you accepted a host key. Only a host with no
entry in known_hosts counts as a first contact (which `--yes` accepts); a
different, revoked or certificate key, or a known_hosts file that cannot be
parsed, is refused before any credential is sent. With `--host-key` or
`server.host_key`, a first contact is accepted only when the server presents
the key you named.

On the server it installs `nftables` and, unless you chose an existing private
network, Tailscale through `https://tailscale.com/install.sh`. The
[server file and service inventory](docs/reference.md#what-ends-up-on-the-server)
lists the configuration it writes. It never removes your SSH keys, never
changes your password, and leaves Tailscale installed on `undo`.

## Lockout protection

Firewall rules are applied under a transient systemd timer that restores the
previous ruleset if secure-setup cannot confirm the new one within your chosen
window. From your machine the confirmation is a brand-new SSH connection over
the tailnet. On the server it is a new login from another device: the admin
rule's packet counter must move, and sshd (journal entries with _UID=0) must
log an accepted login from a machine other than this one, over a connection
that opened after the rules went live. An open TCP connection alone does not
count. `secure-setup confirm` in that session is the explicit form, and it
refuses a connection that was open before or while the rules went live.
With Tailscale SSH the session is not in the server's connection table, so
there the command is the operator's own statement. A run that finds the
rules of an earlier run still unconfirmed waits for their rollback timer
before it changes anything. In
unattended mode (`here --yes`) it is a self-check: admin rule loaded, a
root-owned sshd socket on the tailnet address, Tailscale running and online,
and an optional ping to a tailnet peer. Self-checks cannot see your tailnet
ACL. The confirmation and a rollback fired by the timer claim the outcome
with one atomic step, so a confirmation that arrives too late never cuts a
rollback short or persists the rules over it. The host firewall that was
running before (ufw, firewalld) is stopped only under the same timer, stays
enabled at boot until the confirmation, and comes back with a rollback. The
rules are kept only when `nftables.service` loads a file that includes them.
`test/e2e/run.sh` and `test/e2e/run-here.sh` exercise all of these paths,
including forced lockouts, and check that the server comes back.

## Threat model, in short

- The server is reachable by anyone on the internet before the run, and stays
  so if the run fails, including the unattended first-boot path. The run
  itself happens over SSH with the credentials you provide.
- A login link is completed by whoever opens it. Over SSH, a server that
  joined through one must be reachable from your computer over the tailnet,
  or it logs out again; on the server, you confirm the tailnet's name. Only
  then is Tailscale SSH switched on. Unattended runs refuse the login link.
- Secrets written to the server (the Tailscale auth key) are created mode
  0600 in a 0700 directory before any byte is written. Text the server
  returns is stripped of terminal control characters before it is shown.
- Cloudflare's IP ranges are shared by every Cloudflare customer. Enable
  Authenticated Origin Pulls, or choose the Cloudflare Tunnel option, which
  opens no web port at all. Its token is stored mode 0600 and passed to
  cloudflared as a file, never on a command line.
- UDP 41641 is open to the world for direct Tailscale connections. That port
  only speaks authenticated WireGuard.
- Traffic recorded today could be decrypted by a quantum computer later.
  SSH, Tailscale (1.106 and later) and cloudflared use a hybrid
  post-quantum key exchange where both ends support it. Each run names the
  key exchange of its own connection and warns before the Cloudflare Tunnel
  token, which does not expire, crosses a classical one; `post_quantum_only`
  refuses classical key exchange instead. Which connections are protected on
  which systems is in [post-quantum security](docs/post-quantum.md).
- Releases are built by GitHub Actions from the tagged commit. In releases
  after v0.4.0, every archive carries a signed build provenance attestation
  (Sigstore, keyless), also attached to the release as `provenance.json`.
  `install.sh` checks the SHA-256 from `checksums.txt`, which only catches a
  broken download, and, when the GitHub CLI is installed, the provenance,
  which also catches a replaced release. Without `gh` (usually on a fresh
  server) only the checksum is checked; `gh attestation verify` (see the
  README) can be run anywhere.
- Your existing SSH session survives the firewall change (conntrack). That is
  by design and does not weaken the result; the final step checks that a
  fresh connection to the public port is blocked, and the run fails if it
  still succeeds. When the run reached the server over its private address,
  or your computer cannot try the public address (no name resolution, no
  route), the result says it was not tested instead of calling it blocked.
