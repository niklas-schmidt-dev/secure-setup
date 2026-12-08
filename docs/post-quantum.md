# Post-quantum security

[Back to the README](../README.md) · [Networking](networking.md) · [Reference](reference.md) · [Recovery](recovery.md)

A large enough quantum computer would break the key exchanges almost every
connection uses today (X25519, ECDH, RSA). Nobody has one yet. But traffic
recorded now can be decrypted later, once someone does: "store now, decrypt
later". NIST's transition plan ([IR 8547](https://csrc.nist.gov/pubs/ir/8547/final),
final since October 2026) deprecates these algorithms after 2030 and
disallows them after 2035.

The answer is a *hybrid* key exchange: a post-quantum KEM (ML-KEM from
FIPS 203, or Streamlined NTRU Prime) together with the classical X25519. The
connection is safe if either half holds, so it is never weaker than before.

Signatures (host keys, login keys, release signatures) matter less right
now. Forging one needs the quantum computer at the moment of the login. A
recording does not help with that. Moving the key exchange comes first;
secure-setup already accepts the post-quantum host and login keys of
OpenSSH 10.6 (see [Host and login keys](#host-and-login-keys)).

## What a secure-setup server uses

| Connection | Post-quantum when | What secure-setup does |
| --- | --- | --- |
| SSH to sshd | OpenSSH 9.0 or later on the server (NTRU Prime); 9.9 or later adds ML-KEM, the default since 10.0 | `status` shows it; `post_quantum_only` refuses everything else |
| secure-setup's own SSH connection | the server's sshd offers ML-KEM (`mlkem768x25519-sha256`, OpenSSH 9.9 or later) | every run names its key exchange and warns before the tunnel token crosses a classical one; `post_quantum_only` stops the run instead |
| Tailscale (WireGuard) | both devices run Tailscale 1.106 or later (ML-KEM-768 in the handshake) | automatic updates include Tailscale's repository; `status` counts the devices with the new handshake |
| Tailscale SSH | the client offers ML-KEM; tailscaled's SSH server does | nothing to set |
| Cloudflare Tunnel | cloudflared 2024.1 or later over QUIC, 2026.5 or later over HTTP/2 too; it falls back to classical when that fails | `post_quantum_only` runs it with `--post-quantum`, which refuses the fallback; `status` shows the version |
| Visitors to Cloudflare | Cloudflare offers it to every browser that supports it | outside the server |
| Cloudflare to an open web port | the web server on your machine speaks `X25519MLKEM768` (OpenSSL 3.5 or later, Go 1.24 or later, so Caddy, nginx and Apache on current systems) | outside the firewall's job; the Cloudflare Tunnel avoids the question |

SSH over the tailnet runs inside WireGuard. A post-quantum SSH key exchange
protects the session even where WireGuard is still classical, because both
layers would have to be broken.

## Check a server

```sh
secure-setup status --host YOUR_TAILNET_IP
```

The `Post-quantum` lines show what sshd accepts, the key exchange of the
status connection itself, Tailscale's version and how many devices used the
new handshake, and the tunnel's mode. What sshd accepts comes from the
running sshd, asked from the server itself, so an option on sshd's command
line shows too; when it cannot be asked, the line says that it shows sshd's
configuration instead. For a tunnel that requires a post-quantum key
exchange, status also looks at how the running cloudflared was started. Below the verdict, `Post-quantum
advice` says what an update would bring. Advice is not a lockdown problem
and does not change the exit status. `--json` reports the same under
`post_quantum`.

## Distributions

| System | OpenSSH | sshd offers by default | secure-setup's own connection |
| --- | --- | --- | --- |
| Debian 13, Ubuntu 26.04, RHEL/Alma/Rocky 10, current Fedora and Arch | 10.0, 10.2, 9.9, 10.x | ML-KEM | post-quantum |
| Debian 12, Ubuntu 24.04 | 9.2, 9.6 | NTRU Prime | classical |
| RHEL/Alma/Rocky 9 | 9.9 in current updates | classical: the `DEFAULT` crypto policy leaves ML-KEM out | post-quantum after `update-crypto-policies --set DEFAULT:PQ` and a restart of sshd |
| RHEL/Alma/Rocky 8 | 8.0 | classical | classical |

These are the images as they come; `secure-setup status` shows what a
particular server does.

secure-setup's SSH client is Go's `golang.org/x/crypto/ssh`. It speaks
ML-KEM but not NTRU Prime, so with Debian 12 or Ubuntu 24.04 plain `ssh`
from your computer is post-quantum and secure-setup's connection is not.
Canonical has no plan to bring ML-KEM to Ubuntu 24.04; Debian 12 has
OpenSSH 10 in bookworm-backports.

That matters for one secret: the Cloudflare Tunnel token, which does not
expire. On such a server, either log in with plain `ssh` and run
`secure-setup here` there, so the token never crosses secure-setup's
connection, or replace the token in the Cloudflare dashboard once the server
has a newer OpenSSH. A Tailscale auth key expires within 90 days and is
usually single use, so a recording of it is worthless long before anyone
could decrypt it.

secure-setup does not change the system crypto policy of RHEL 9 by itself:
the `PQ` sub-policy also changes TLS for every program on the server.
`status` suggests the command instead.

## post_quantum_only

```json
{ "post_quantum_only": true }
```

A top-level plan field, off by default. With it:

- sshd keeps only the post-quantum key exchanges it already offers
  (`KexAlgorithms` in `00-secure-setup.conf`); a client without one is
  refused with "no matching key exchange method found";
- cloudflared runs with `--post-quantum`: the tunnel stays down rather than
  connect without a post-quantum key exchange. A cloudflared too old to know
  the flag is refused before the tunnel is touched;
- a run over SSH stops before it changes anything when its own connection
  is not post-quantum; `secure-setup here` checks sshd the same way.

It needs `ssh.harden`, because the limit is part of the same sshd drop-in,
and sshd must offer `mlkem768x25519-sha256`: with NTRU Prime alone,
secure-setup itself and current OpenSSH clients could not log in any more,
so the run refuses. After the reload, a run over SSH logs in again with a
new connection. Every run then checks sshd's effective list, and the
server's own OpenSSH client asks the running sshd for a classical key
exchange, which must be refused, and the running sshd must still offer
ML-KEM: a `KexAlgorithms` option on sshd's command line outranks the
drop-in. That check stays on the server: it only goes to
an address the server routes to itself, so nobody on the network can
answer in sshd's place; it needs the ssh client
(`openssh-client`), which comes with sshd on Debian and Ubuntu. If a
classical key exchange still works, the change is reverted.
The Cloudflare Tunnel token is only sent over a post-quantum session.

Before you turn it on, check every client that logs in: deploy tools, CI
jobs, IDE remotes, phone apps. Each needs ML-KEM or NTRU Prime. OpenSSH 9.0
and later have one. A quick test from a client:

```sh
ssh -o KexAlgorithms=mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com you@server true
```

What it cannot enforce:

- Tailscale SSH. With it on, tailscaled answers port 22 on the tailnet
  address with its own SSH server, which offers ML-KEM but still accepts
  classical clients.
- WireGuard. Tailscale has no switch to refuse the classical handshake; each
  device needs 1.106 or later.
- The path from Cloudflare to an open web port; see the table above.

To go back, remove the field and run the plan again, or run `secure-setup
undo`.

## Host and login keys

OpenSSH 10.6 added `ssh-mldsa44-ed25519`, a hybrid of ML-DSA-44 and Ed25519,
for host and login keys. Its `ssh-keygen -A` creates such a host key, and
its client prefers that key and writes it to `~/.ssh/known_hosts`.

- secure-setup asks a server for its hybrid host key first, as OpenSSH 10.6
  does. A server without one presents the kind it presented before, and a
  host already in `known_hosts` is asked for the kind on record.
- `--host-key` and `server.host_key` can name the hybrid key's fingerprint:
  `ssh-keygen -lf /etc/ssh/ssh_host_mldsa44_ed25519_key.pub`.
- Login works with a hybrid key from ssh-agent, `--key`, or
  `~/.ssh/id_mldsa44_ed25519`. The key secure-setup installs on a server
  stays a classical one when you have both, because OpenSSH before 10.6
  ignores the hybrid kind; name the hybrid one with `ssh.public_key_path` to
  install that instead.

secure-setup 0.7.0 and earlier stop with "unknown key algorithm:
ssh-mldsa44-ed25519" as soon as `~/.ssh/known_hosts` holds such a key.

## Not yet, on purpose

- **Symmetric ciphers and hashes.** AES, ChaCha20 and SHA-256 stay. Grover's
  algorithm at most halves their strength in theory, and NIST keeps them.
  The SHA-256 checksums of the releases stay meaningful.
- **Release signatures.** The build provenance is signed with Sigstore's
  classical keys. Forging it needs a quantum computer at download time, not
  a recording; it moves when Sigstore does.

## Sources

- [OpenSSH: post-quantum cryptography](https://www.openssh.com/pq.html) and [release notes](https://www.openssh.com/releasenotes.html)
- [Tailscale changelog](https://tailscale.com/changelog) (1.106: ML-KEM-768 in WireGuard handshakes)
- [Cloudflare Tunnel run parameters](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/configure-tunnels/cloudflared-parameters/run-parameters/) (`--post-quantum`)
- [NIST IR 8547: Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final)
- [Red Hat: post-quantum SSH in RHEL](https://www.redhat.com/en/blog/advancing-post-quantum-capabilities-ssh-red-hat-enterprise-linux)
- [Ubuntu: post-quantum support in 26.04 LTS](https://discourse.ubuntu.com/t/post-quantum-support-in-the-upcoming-26-04-lts/76840)
