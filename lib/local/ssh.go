package local

import (
	"bytes"
	"context"
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"math/big"
	"strings"
	"unicode"
	"unicode/utf8"

	keycrypto "github.com/lidessen/keyref/proto/crypto"
	"golang.org/x/crypto/ssh"
)

// ErrNotSSH reports a request for SSH fields on another credential type.
var ErrNotSSH = errors.New("local item is not an ssh credential")

// SSHCredential contains the metadata and callback-scoped secret bytes of an SSH item.
type SSHCredential struct {
	Auth, Username, Host string
	Port                 int
	Secret, Passphrase   []byte
}

func (c SSHCredential) wipe() {
	keycrypto.WipeKey(c.Secret)
	keycrypto.WipeKey(c.Passphrase)
}

// UseSSH decrypts an SSH credential for fn and wipes its secret buffers on return.
func (s *Store) UseSSH(ctx context.Context, ref string, fn func(SSHCredential) error) error {
	if fn == nil {
		return ErrInvalidStore
	}
	plain, m, err := s.read(ctx, ref)
	if err != nil {
		return err
	}
	defer keycrypto.WipeKey(plain)
	if m == nil || m.Type != "ssh" {
		return ErrNotSSH
	}
	cred, err := decodeSSH(plain, m)
	if err != nil {
		return err
	}
	defer cred.wipe()
	if err := ctx.Err(); err != nil {
		return err
	}
	return fn(cred)
}

func validSSHMeta(m *Meta) bool {
	if m.Type != "ssh" {
		return m.Host == "" && m.Port == 0 && m.SSHAuth == "" && m.Fingerprint == ""
	}
	return m.Port >= 0 && m.Port <= 65535 && m.URL == "" &&
		strings.IndexFunc(m.Host, func(r rune) bool { return r == 0 || unicode.IsSpace(r) }) < 0 &&
		utf8.ValidString(m.Host) && utf8.ValidString(m.Username) && !strings.ContainsAny(m.Username, "\x00\r\n") &&
		((m.SSHAuth == "password" && m.Fingerprint == "") ||
			(m.SSHAuth == "key" && strings.HasPrefix(m.Fingerprint, "SHA256:"))) &&
		m.Masked == "***" && m.Bytes > 0
}

func prepareSSH(m *Meta, opts PutOptions, value []byte) ([]byte, error) {
	m.Type, m.Masked, m.Host, m.Port, m.SSHAuth, m.URL = "ssh", "***", opts.Host, opts.Port, opts.SSHAuth, opts.URL
	if opts.Username != nil {
		m.Username = *opts.Username
	}
	// Bound the encoded size before parsing a potentially encrypted key.
	if len(m.Username) > maxValue || len(opts.Passphrase) > maxValue {
		return nil, ErrInvalidValueSize
	}
	switch m.SSHAuth {
	case "key":
		fp, err := sshFingerprint(value, opts.Passphrase)
		if err != nil {
			return nil, ErrInvalidStore
		}
		m.Fingerprint = fp
	case "password":
		if len(opts.Passphrase) != 0 || !utf8.Valid(value) || bytes.IndexByte(value, 0) >= 0 {
			return nil, ErrInvalidStore
		}
	}
	if !validSSHMeta(m) {
		return nil, ErrInvalidStore
	}
	return encodeSSH(m.SSHAuth, m.Username, value, opts.Passphrase)
}

func sshFingerprint(value, passphrase []byte) (string, error) {
	var key any
	var err error
	if len(passphrase) == 0 {
		key, err = ssh.ParseRawPrivateKey(value)
	} else {
		key, err = ssh.ParseRawPrivateKeyWithPassphrase(value, passphrase)
	}
	if err != nil {
		return "", ErrInvalidStore
	}
	defer wipeSSHKey(key)
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		return "", ErrInvalidStore
	}
	return ssh.FingerprintSHA256(signer.PublicKey()), nil
}

func wipeSSHKey(key any) {
	wipeInt := func(i *big.Int) {
		if i != nil {
			clear(i.Bits())
		}
	}
	switch k := key.(type) {
	case *ed25519.PrivateKey:
		keycrypto.WipeKey(*k)
	case ed25519.PrivateKey:
		keycrypto.WipeKey(k)
	case *rsa.PrivateKey:
		wipeInt(k.D)
		for _, prime := range k.Primes {
			wipeInt(prime)
		}
		wipeInt(k.Precomputed.Dp)
		wipeInt(k.Precomputed.Dq)
		wipeInt(k.Precomputed.Qinv)
		for _, crt := range k.Precomputed.CRTValues {
			wipeInt(crt.Exp)
			wipeInt(crt.Coeff)
			wipeInt(crt.R)
		}
		*k = rsa.PrivateKey{}
	case *ecdsa.PrivateKey:
		wipeInt(k.D)
	case *dsa.PrivateKey:
		wipeInt(k.X)
	}
}

const (
	sshPayloadPrefix = `{"v":1,"auth":"`
	sshUsernameField = `","username":"`
	sshSecretField   = `","secret":"`
	sshPassField     = `","passphrase":"`
	sshPayloadEnd    = `"}`
)

// Legacy records can lack metadata. Never backfill an SSH envelope as
// an ordinary value if its metadata has been removed or damaged.
func looksLikeSSHPayload(plain []byte) bool {
	return (bytes.HasPrefix(plain, []byte(sshPayloadPrefix+`key"`)) ||
		bytes.HasPrefix(plain, []byte(sshPayloadPrefix+`password"`))) &&
		bytes.Contains(plain, []byte(sshUsernameField)) &&
		bytes.Contains(plain, []byte(sshSecretField)) &&
		bytes.Contains(plain, []byte(sshPassField)) &&
		bytes.HasSuffix(plain, []byte(sshPayloadEnd))
}

func encodeSSH(auth, username string, value, passphrase []byte) ([]byte, error) {
	b64 := base64.StdEncoding
	size := len(sshPayloadPrefix) + len(auth) + len(sshUsernameField) + b64.EncodedLen(len(username)) +
		len(sshSecretField) + b64.EncodedLen(len(value)) + len(sshPassField) + b64.EncodedLen(len(passphrase)) + len(sshPayloadEnd)
	if size > maxValue {
		return nil, ErrInvalidValueSize
	}
	data := make([]byte, 0, size)
	data = append(data, sshPayloadPrefix...)
	data = append(data, auth...)
	data = append(data, sshUsernameField...)
	data = b64.AppendEncode(data, []byte(username))
	data = append(data, sshSecretField...)
	data = b64.AppendEncode(data, value)
	data = append(data, sshPassField...)
	data = b64.AppendEncode(data, passphrase)
	data = append(data, sshPayloadEnd...)
	return data, nil
}

// Read the canonical encoding directly from the decrypted buffer so the
// base64 secret fields never become JSON decoder buffers or heap strings.
func decodeSSH(plain []byte, m *Meta) (SSHCredential, error) {
	data, prefixOK := bytes.CutPrefix(plain, []byte(sshPayloadPrefix))
	auth, data, authOK := bytes.Cut(data, []byte(sshUsernameField))
	username, data, userOK := bytes.Cut(data, []byte(sshSecretField))
	value, passphrase, passOK := bytes.Cut(data, []byte(sshPassField))
	passphrase, endOK := bytes.CutSuffix(passphrase, []byte(sshPayloadEnd))
	if !prefixOK || !authOK || !userOK || !passOK || !endOK ||
		!bytes.Equal(auth, []byte(m.SSHAuth)) || !bytes.Equal(username, base64.StdEncoding.AppendEncode(nil, []byte(m.Username))) {
		return SSHCredential{}, ErrCorruptStore
	}
	decode := func(field []byte) ([]byte, bool) {
		if bytes.ContainsAny(field, "\r\n") {
			return nil, false
		}
		b64 := base64.StdEncoding.Strict()
		out := make([]byte, b64.DecodedLen(len(field)))
		n, err := b64.Decode(out, field)
		if err != nil {
			keycrypto.WipeKey(out)
			return nil, false
		}
		return out[:n], true
	}
	cred := SSHCredential{Auth: m.SSHAuth, Username: m.Username, Host: m.Host, Port: m.Port}
	cred.Secret, authOK = decode(value)
	cred.Passphrase, passOK = decode(passphrase)
	if !authOK || !passOK || len(cred.Secret) != m.Bytes {
		cred.wipe()
		return SSHCredential{}, ErrCorruptStore
	}
	if cred.Auth == "key" {
		fp, err := sshFingerprint(cred.Secret, cred.Passphrase)
		if err != nil || fp != m.Fingerprint {
			cred.wipe()
			return SSHCredential{}, ErrCorruptStore
		}
	} else if len(cred.Passphrase) != 0 || !utf8.Valid(cred.Secret) || bytes.IndexByte(cred.Secret, 0) >= 0 {
		cred.wipe()
		return SSHCredential{}, ErrCorruptStore
	}
	return cred, nil
}
