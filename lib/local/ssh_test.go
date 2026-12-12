package local

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestSSHCredentials(t *testing.T) {
	ctx := context.Background()
	s := importStore(t)
	username := "deploy"
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	publicKey, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	passphrase := []byte("synthetic key passphrase")
	plainKey, err := ssh.MarshalPrivateKey(key, "test")
	if err != nil {
		t.Fatal(err)
	}
	encryptedKey, err := ssh.MarshalPrivateKeyWithPassphrase(key, "test", passphrase)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, auth, fp    string
		value, passphrase []byte
	}{
		{"password", "password", "", []byte("synthetic SSH password"), nil},
		{"unencrypted", "key", ssh.FingerprintSHA256(publicKey), pem.EncodeToMemory(plainKey), nil},
		{"encrypted", "key", ssh.FingerprintSHA256(publicKey), pem.EncodeToMemory(encryptedKey), passphrase},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := PutOptions{SSHAuth: tc.auth, Username: &username, Host: "test.example", Port: 2222, Passphrase: tc.passphrase}
			ref := "ssh-" + tc.name
			if created, err := s.Put(ctx, ref, tc.value, opts); err != nil || !created {
				t.Fatalf("Put = %v, %v", created, err)
			}
			for _, currentRef := range []string{ref, ref + "-renamed"} {
				if currentRef != ref {
					if err := s.Rename(ctx, ref, currentRef); err != nil {
						t.Fatal(err)
					}
				}
				m, err := s.Stat(ctx, currentRef)
				if err != nil {
					t.Fatal(err)
				}
				if m.Type != "ssh" || m.Masked != "***" || m.Fingerprint != tc.fp ||
					m.SSHAuth != tc.auth || m.Username != username || m.Host != opts.Host || m.Port != opts.Port || m.Bytes != len(tc.value) {
					t.Fatal("SSH metadata mismatch")
				}
				list, err := s.List(ctx)
				if err != nil {
					t.Fatal(err)
				}
				var found bool
				for _, listed := range list {
					if listed.Ref == currentRef {
						found = listed.Masked == "***" && listed.Fingerprint == tc.fp
					}
				}
				if !found {
					t.Fatal("SSH metadata missing from List")
				}
				if err := s.Use(ctx, currentRef, func(value []byte) error {
					if !bytes.Equal(value, tc.value) {
						t.Error("Use delivered an unexpected value")
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				var captured SSHCredential
				callbackErr := errors.New("test callback error")
				err = s.UseSSH(ctx, currentRef, func(cred SSHCredential) error {
					captured = cred
					if cred.Auth != tc.auth || cred.Username != username || cred.Host != opts.Host ||
						cred.Port != opts.Port || !bytes.Equal(cred.Secret, tc.value) || !bytes.Equal(cred.Passphrase, tc.passphrase) {
						t.Error("UseSSH delivered unexpected fields")
					}
					return callbackErr
				})
				if !errors.Is(err, callbackErr) || !bytes.Equal(captured.Secret, make([]byte, len(tc.value))) ||
					!bytes.Equal(captured.Passphrase, make([]byte, len(tc.passphrase))) {
					t.Fatal("UseSSH did not propagate the callback error and wipe its buffers")
				}
			}
		})
	}
}

func TestSSHValidationAndCompatibility(t *testing.T) {
	ctx := context.Background()
	s := importStore(t)
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	block, err := ssh.MarshalPrivateKeyWithPassphrase(key, "test", []byte("correct"))
	if err != nil {
		t.Fatal(err)
	}
	protected := pem.EncodeToMemory(block)
	badUser := "bad\nuser"
	for _, tc := range []struct {
		name  string
		opts  PutOptions
		value []byte
	}{
		{"unknown-auth", PutOptions{SSHAuth: "unknown"}, []byte("password")},
		{"negative-port", PutOptions{SSHAuth: "password", Port: -1}, []byte("password")},
		{"large-port", PutOptions{SSHAuth: "password", Port: 65536}, []byte("password")},
		{"url", PutOptions{SSHAuth: "password", URL: "https://test.example"}, []byte("password")},
		{"host-space", PutOptions{SSHAuth: "password", Host: "bad host"}, []byte("password")},
		{"host-nul", PutOptions{SSHAuth: "password", Host: "host\x00"}, []byte("password")},
		{"username", PutOptions{SSHAuth: "password", Username: &badUser}, []byte("password")},
		{"password-passphrase", PutOptions{SSHAuth: "password", Passphrase: []byte("extra")}, []byte("password")},
		{"password-nul", PutOptions{SSHAuth: "password"}, []byte("password\x00")},
		{"password-utf8", PutOptions{SSHAuth: "password"}, []byte{0xff}},
		{"invalid-key", PutOptions{SSHAuth: "key"}, []byte("invalid private key")},
		{"missing-passphrase", PutOptions{SSHAuth: "key"}, protected},
		{"wrong-passphrase", PutOptions{SSHAuth: "key", Passphrase: []byte("wrong")}, protected},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := s.Put(ctx, tc.name, tc.value, tc.opts); err != ErrInvalidStore {
				t.Fatal("expected fixed invalid-store error")
			}
		})
	}
	if _, err := s.Put(ctx, "large", []byte(strings.Repeat("a", maxValue)), PutOptions{SSHAuth: "password"}); err != ErrInvalidValueSize {
		t.Fatal("oversized SSH payload was accepted")
	}
	user := "login-user"
	for ref, options := range map[string]PutOptions{"ordinary": {}, "login": {Username: &user}} {
		value := []byte("synthetic legacy value")
		if _, err := s.Put(ctx, ref, value, options); err != nil {
			t.Fatal(err)
		}
		if err := s.UseSSH(ctx, ref, func(SSHCredential) error { t.Error("non-SSH callback ran"); return nil }); err != ErrNotSSH {
			t.Fatal("expected ErrNotSSH")
		}
		if err := s.Use(ctx, ref, func(got []byte) error {
			if !bytes.Equal(value, got) {
				t.Error("existing credential changed")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSSHMetadataIsolation(t *testing.T) {
	ctx := context.Background()
	s, _ := legacyStoreForTest(t)
	if err := ensureMetaColumn(s.db); err != nil {
		t.Fatal(err)
	}
	const ref = "ssh-isolation"
	value := []byte("synthetic password for metadata test")
	if _, err := s.Put(ctx, ref, value, PutOptions{SSHAuth: "password"}); err != nil {
		t.Fatal(err)
	}
	id, err := s.entryID(ref)
	if err != nil {
		t.Fatal(err)
	}
	var blob []byte
	if err := s.db.QueryRowContext(ctx, "SELECT blob FROM entries WHERE id=?", id).Scan(&blob); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(blob, value) {
		t.Fatal("SSH value was stored in plaintext")
	}
	if _, err := s.db.ExecContext(ctx, "UPDATE entries SET blob=zeroblob(length(blob)) WHERE id=?", id); err != nil {
		t.Fatal(err)
	}
	meta, err := s.Stat(ctx, ref)
	if err != nil || meta.Masked != "***" {
		t.Fatal("Stat required a readable SSH secret")
	}
	list, err := s.List(ctx)
	if err != nil || len(list) != 1 || list[0].Masked != "***" {
		t.Fatal("List required a readable SSH secret")
	}
	if err := s.UseSSH(ctx, ref, func(SSHCredential) error {
		t.Error("SSH callback received a corrupt payload")
		return nil
	}); !errors.Is(err, ErrCorruptStore) {
		t.Fatal("corrupt SSH ciphertext was accepted")
	}
	if _, err := s.db.ExecContext(ctx, "UPDATE entries SET blob=?,meta=NULL WHERE id=?", blob, id); err != nil {
		t.Fatal(err)
	}
	if err := s.Use(ctx, ref, func([]byte) error {
		t.Error("ordinary callback received an SSH envelope")
		return nil
	}); !errors.Is(err, ErrCorruptStore) {
		t.Fatal("an SSH item without metadata was readable")
	}
	if err := s.Rename(ctx, ref, ref+"-renamed"); !errors.Is(err, ErrCorruptStore) {
		t.Fatal("an SSH item without metadata was renamed")
	}
}
