package sshx

import (
	"slices"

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
