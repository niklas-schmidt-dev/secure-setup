package sshx

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// PostQuantumKex are the SSH key exchanges that pair a post-quantum KEM
// (ML-KEM from NIST FIPS 203, or Streamlined NTRU Prime) with a classical
// one. Traffic protected by one of them stays confidential even for someone
// who records it today and owns a large quantum computer later ("store now,
// decrypt later"); the classical half keeps it as strong as before should
// the new algorithm fail. This client speaks the first one, as golang.org/x/
// crypto offers it by default; the others are what OpenSSH servers and
// other clients may use. A newer hybrid missing here counts as classical
// until it is added.
var PostQuantumKex = []string{
	ssh.KeyExchangeMLKEM768X25519,        // OpenSSH 9.9 and later, its default since 10.0
	"sntrup761x25519-sha512",             // OpenSSH 9.9's name for the next one
	"sntrup761x25519-sha512@openssh.com", // OpenSSH 8.5 and later, its default from 9.0 to 9.9
	"mlkem768nistp256-sha256",            // FIPS-approved halves (RHEL 10.2)
	"mlkem1024nistp384-sha384",           // FIPS-approved halves (RHEL 10.2)
}

// IsPostQuantumKex reports whether name is one of PostQuantumKex.
func IsPostQuantumKex(name string) bool { return slices.Contains(PostQuantumKex, name) }

// KeyExchange names the key exchange this connection negotiated, such as
// "mlkem768x25519-sha256", or "" when it is not known.
func (c *Client) KeyExchange() string {
	if c == nil || c.conn == nil {
		return ""
	}
	if m, ok := c.conn.Conn.(ssh.AlgorithmsConnMetadata); ok {
		return m.Algorithms().KeyExchange
	}
	return ""
}

// classicalKex lists the key exchanges this package speaks that have no
// post-quantum part, the insecure ones included.
func classicalKex() []string {
	var out []string
	for _, k := range append(ssh.SupportedAlgorithms().KeyExchanges, ssh.InsecureAlgorithms().KeyExchanges...) {
		if !IsPostQuantumKex(k) {
			out = append(out, k)
		}
	}
	return out
}

// errKexDone ends a probe once its key exchange has worked.
var errKexDone = errors.New("key exchange completed")

// ClassicalKex names a key exchange without a post-quantum part that the
// SSH server at addr takes, or returns "" when it takes none. It asks the
// running daemon, whatever its configuration files say: a handshake offers
// it every classical key exchange this package speaks, and when none of
// them is taken, the list the server advertised shows any that this
// package does not speak, such as diffie-hellman-group18-sha512. The
// probe stops before the host key is checked; nothing is authenticated.
func ClassicalKex(ctx context.Context, addr string) (string, error) {
	cfg := &ssh.ClientConfig{
		User:            "secure-setup-probe",
		Config:          ssh.Config{KeyExchanges: classicalKex()},
		HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error { return errKexDone },
		Timeout:         dialTimeout,
	}
	d := net.Dialer{Timeout: dialTimeout}
	nc, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", fmt.Errorf("connect to %s: %w", addr, err)
	}
	defer nc.Close()
	_ = nc.SetDeadline(time.Now().Add(dialTimeout))
	stop := context.AfterFunc(ctx, func() { nc.Close() })
	defer stop()
	sc, _, _, err := ssh.NewClientConn(nc, addr, cfg)
	var neg *ssh.AlgorithmNegotiationError
	switch {
	case err == nil: // the callback always fails; just in case
		sc.Close()
		return "a classical key exchange", nil
	case errors.Is(err, errKexDone):
		return "a classical key exchange", nil
	case errors.As(err, &neg) && neg.What == "key exchange":
		// On the client side, RequestedAlgorithms is the server's list.
		for _, k := range neg.RequestedAlgorithms {
			if !IsPostQuantumKex(k) && !kexMarker(k) {
				return k, nil
			}
		}
		return "", nil
	case ctx.Err() != nil:
		return "", ctx.Err()
	}
	return "", fmt.Errorf("ssh handshake with %s: %w", addr, err)
}

// kexMarker reports whether name is one of the protocol extensions that
// ride along in the key exchange list (RFC 8308, OpenSSH's strict KEX)
// rather than a key exchange.
func kexMarker(name string) bool {
	return strings.HasPrefix(name, "ext-info-") || strings.HasPrefix(name, "kex-strict-")
}
