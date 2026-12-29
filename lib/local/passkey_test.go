package local

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/lidessen/keyref/lib/passkey"
	keycrypto "github.com/lidessen/keyref/proto/crypto"
)

type localRPUser struct {
	id    []byte
	name  string
	creds []webauthn.Credential
}

func (u *localRPUser) WebAuthnID() []byte                         { return u.id }
func (u *localRPUser) WebAuthnName() string                       { return u.name }
func (u *localRPUser) WebAuthnDisplayName() string                { return u.name }
func (u *localRPUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

func createTestPasskey(t *testing.T, alg int, rpID, origin string) *passkey.CreateResult {
	t.Helper()
	chal := make([]byte, 32)
	if _, err := rand.Read(chal); err != nil {
		t.Fatal(err)
	}
	res, err := passkey.CreateCredential(passkey.CreateRequest{
		RPID:      rpID,
		Origin:    origin,
		Challenge: base64.RawURLEncoding.EncodeToString(chal),
		Algorithm: alg,
	})
	if err != nil {
		t.Fatalf("CreateCredential(%d): %v", alg, err)
	}
	t.Cleanup(func() { keycrypto.WipeKey(res.PrivateKey) })
	return res
}

func putTestPasskey(t *testing.T, s *Store, ref string, res *passkey.CreateResult, confirm string) {
	t.Helper()
	created, err := s.PutPasskey(context.Background(), ref, PutPasskeyOptions{
		Description:  "test passkey",
		CredentialID: res.CredentialID,
		RPID:         res.RPID,
		RPName:       "Example RP",
		UserHandle:   []byte("user-1"),
		UserName:     "alice@example.com",
		Algorithm:    res.Algorithm,
		PublicKey:    res.PublicKeyCOSE,
		PrivateKey:   res.PrivateKey,
		Confirm:      confirm,
	})
	if err != nil || !created {
		t.Fatalf("PutPasskey(%s) = created:%v err:%v", ref, created, err)
	}
}

func metadataWrites(t *testing.T, s *Store) int64 {
	t.Helper()
	var writes int64
	if err := s.db.QueryRow("SELECT writes FROM metadata").Scan(&writes); err != nil {
		t.Fatalf("read metadata.writes: %v", err)
	}
	return writes
}

func TestPasskeyPersistenceAndZeroWriteOpenReadOnlyAssertion(t *testing.T) {
	for _, tc := range []struct {
		name    string
		alg     int
		confirm string
		wantCfg string
	}{
		{"ES256-default-never", passkey.AlgES256, "", PasskeyConfirmNever},
		{"Ed25519-explicit-always", passkey.AlgEdDSA, PasskeyConfirmAlways, PasskeyConfirmAlways},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := pathForTest(t)
			key := keyForTest()
			s, err := Create(path, key)
			if err != nil {
				t.Fatal(err)
			}

			// Set up a real standard RP verifier.
			const (
				rpID   = "example.com"
				origin = "https://example.com"
			)
			w, err := webauthn.New(&webauthn.Config{
				RPID:          rpID,
				RPDisplayName: "Example RP",
				RPOrigins:     []string{origin},
			})
			if err != nil {
				t.Fatal(err)
			}
			user := &localRPUser{id: []byte("user-1"), name: "alice@example.com"}
			regOpts, regSession, err := w.BeginRegistration(user)
			if err != nil {
				t.Fatal(err)
			}
			regRes, err := passkey.CreateCredential(passkey.CreateRequest{
				RPID:      rpID,
				Origin:    origin,
				Challenge: regOpts.Response.Challenge.String(),
				Algorithm: tc.alg,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer keycrypto.WipeKey(regRes.PrivateKey)

			regBody, _ := json.Marshal(map[string]any{
				"id":    base64.RawURLEncoding.EncodeToString(regRes.CredentialID),
				"rawId": base64.RawURLEncoding.EncodeToString(regRes.CredentialID),
				"type":  "public-key",
				"response": map[string]any{
					"clientDataJSON":    base64.RawURLEncoding.EncodeToString(regRes.ClientDataJSON),
					"attestationObject": base64.RawURLEncoding.EncodeToString(regRes.AttestationObject),
				},
			})
			parsedReg, err := protocol.ParseCredentialCreationResponseBody(bytes.NewReader(regBody))
			if err != nil {
				t.Fatal(err)
			}
			cred, err := w.CreateCredential(user, *regSession, parsedReg)
			if err != nil {
				t.Fatalf("RP registration verify: %v", err)
			}
			user.creds = []webauthn.Credential{*cred}

			putTestPasskey(t, s, "example-pk", regRes, tc.confirm)
			writesBefore := metadataWrites(t, s)
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}

			// Pin mtime in the past and snapshot bytes before OpenReadOnly.
			past := time.Date(2025, 4, 5, 6, 7, 8, 0, time.UTC)
			if err := os.Chtimes(path, past, past); err != nil {
				t.Fatal(err)
			}
			bytesBefore, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			infoBefore, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}

			// Open strictly read-only and perform List, Stat, and WebAuthn assertion.
			ro, err := OpenReadOnly(path, key)
			if err != nil {
				t.Fatalf("OpenReadOnly: %v", err)
			}
			listed, err := ro.List(context.Background())
			if err != nil || len(listed) != 1 {
				t.Fatalf("List = %+v, %v", listed, err)
			}
			m, err := ro.Stat(context.Background(), "example-pk")
			if err != nil {
				t.Fatalf("Stat: %v", err)
			}
			if m.Type != "passkey" || m.Masked != "***" || m.Passkey == nil {
				t.Fatalf("unexpected Stat meta: %+v", m)
			}
			if m.Passkey.SignCount != 0 || m.Passkey.Confirm != tc.wantCfg || m.Passkey.RPID != rpID || m.Passkey.Algorithm != tc.alg {
				t.Fatalf("unexpected PasskeyMeta: %+v", m.Passkey)
			}

			loginOpts, loginSession, err := w.BeginLogin(user)
			if err != nil {
				t.Fatal(err)
			}
			var retainedSigner crypto.Signer
			var assertRes *passkey.AssertResult
			if err := ro.SignPasskey(context.Background(), "example-pk", func(pm PasskeyMeta, signer crypto.Signer) error {
				retainedSigner = signer
				var signErr error
				assertRes, signErr = passkey.SignAssertion(passkey.AssertRequest{
					CredentialID:  regRes.CredentialID,
					RPID:          pm.RPID,
					RequestedRPID: rpID,
					Origin:        origin,
					Challenge:     loginOpts.Response.Challenge.String(),
					Algorithm:     pm.Algorithm,
					UserHandle:    user.id,
				}, signer)
				return signErr
			}); err != nil {
				t.Fatalf("SignPasskey: %v", err)
			}

			// Retained signer must be dead outside SignPasskey's callback frame.
			digest := sha256.Sum256([]byte("after-return"))
			if _, err := retainedSigner.Sign(rand.Reader, digest[:], crypto.SHA256); err == nil {
				t.Fatal("retained signer succeeded after SignPasskey returned")
			}
			if retainedSigner.Public() != nil {
				t.Fatal("retained signer exposed Public() after SignPasskey returned")
			}

			// Verify assertion against standard RP library.
			loginBody, _ := json.Marshal(map[string]any{
				"id":    base64.RawURLEncoding.EncodeToString(assertRes.CredentialID),
				"rawId": base64.RawURLEncoding.EncodeToString(assertRes.CredentialID),
				"type":  "public-key",
				"response": map[string]any{
					"clientDataJSON":    base64.RawURLEncoding.EncodeToString(assertRes.ClientDataJSON),
					"authenticatorData": base64.RawURLEncoding.EncodeToString(assertRes.AuthenticatorData),
					"signature":         base64.RawURLEncoding.EncodeToString(assertRes.Signature),
					"userHandle":        base64.RawURLEncoding.EncodeToString(assertRes.UserHandle),
				},
			})
			parsedLogin, err := protocol.ParseCredentialRequestResponseBody(bytes.NewReader(loginBody))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.ValidateLogin(user, *loginSession, parsedLogin); err != nil {
				t.Fatalf("RP ValidateLogin failed: %v", err)
			}

			writesAfter := metadataWrites(t, ro)
			if err := ro.Close(); err != nil {
				t.Fatal(err)
			}

			// Verify ZERO writes: exact bytes, mtime, mode, metadata.writes, no sidecars.
			bytesAfter, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			infoAfter, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if writesAfter != writesBefore {
				t.Fatalf("metadata.writes changed during OpenReadOnly assertion: before=%d after=%d", writesBefore, writesAfter)
			}
			if !bytes.Equal(bytesBefore, bytesAfter) {
				t.Fatal("local.db bytes changed during OpenReadOnly assertion")
			}
			if !infoAfter.ModTime().Equal(infoBefore.ModTime()) {
				t.Fatalf("local.db mtime changed during OpenReadOnly assertion: before=%v after=%v", infoBefore.ModTime(), infoAfter.ModTime())
			}
			if infoAfter.Mode().Perm() != infoBefore.Mode().Perm() {
				t.Fatal("local.db permissions changed during OpenReadOnly assertion")
			}
			for _, suffix := range []string{"-wal", "-shm"} {
				if _, err := os.Stat(path + suffix); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("OpenReadOnly assertion created sidecar %s", suffix)
				}
			}
		})
	}
}

func TestPasskeyGuard1_UseRefusesAndCorruptMetaFailsClosed(t *testing.T) {
	path := pathForTest(t)
	s, err := Create(path, keyForTest())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	pk := createTestPasskey(t, passkey.AlgES256, "example.com", "https://example.com")
	putTestPasskey(t, s, "pk-one", pk, "")

	called := false
	err = s.Use(context.Background(), "pk-one", func([]byte) error {
		called = true
		return nil
	})
	if !errors.Is(err, ErrPasskeyRefused) || called {
		t.Fatalf("Store.Use(passkey) = %v (called=%v), want ErrPasskeyRefused and no callback", err, called)
	}
	if err := s.UseLogin(context.Background(), "pk-one", func(_, _ []byte) error { return nil }); !errors.Is(err, ErrNotLogin) {
		t.Fatalf("Store.UseLogin(passkey) = %v, want ErrNotLogin", err)
	}
	if err := s.UseSSH(context.Background(), "pk-one", func(SSHCredential) error { return nil }); !errors.Is(err, ErrNotSSH) {
		t.Fatalf("Store.UseSSH(passkey) = %v, want ErrNotSSH", err)
	}

	// Corrupt meta blob (empty/unreadable) on a passkey row must fail closed in Use and SignPasskey.
	id, err := s.entryID("pk-one")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("UPDATE entries SET meta = X'' WHERE id = ?", id); err != nil {
		t.Fatal(err)
	}
	if err := s.Use(context.Background(), "pk-one", func([]byte) error {
		t.Fatal("Use invoked callback on corrupt-meta passkey")
		return nil
	}); !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("Use(corrupt-meta passkey) = %v, want ErrCorruptStore", err)
	}
	if err := s.SignPasskey(context.Background(), "pk-one", func(PasskeyMeta, crypto.Signer) error {
		t.Fatal("SignPasskey invoked callback on corrupt-meta passkey")
		return nil
	}); !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("SignPasskey(corrupt-meta passkey) = %v, want ErrCorruptStore", err)
	}

	// Legacy nullable-meta table with NULL meta on a passkey blob must fail closed too.
	var savedBlob []byte
	if err := s.db.QueryRow("SELECT blob FROM entries WHERE id = ?", id).Scan(&savedBlob); err != nil {
		t.Fatal(err)
	}
	legacyPath := pathForTest(t)
	ls, lerr := Create(legacyPath, keyForTest())
	if lerr != nil {
		t.Fatal(lerr)
	}
	defer ls.Close()
	if _, err := ls.db.Exec("DROP TABLE entries; CREATE TABLE entries (id TEXT PRIMARY KEY, meta BLOB, blob BLOB NOT NULL)"); err != nil {
		t.Fatal(err)
	}
	legacyID, _ := ls.entryID("pk-one")
	aadSrc, _ := keycrypto.SecretAAD(s.id, id)
	plainSrc, err := keycrypto.OpenBlob(s.key, aadSrc, savedBlob)
	if err != nil {
		t.Fatal(err)
	}
	aadDst, _ := keycrypto.SecretAAD(ls.id, legacyID)
	blobDst, err := keycrypto.SealBlob(ls.key, aadDst, plainSrc)
	keycrypto.WipeKey(plainSrc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ls.db.Exec("INSERT INTO entries(id, meta, blob) VALUES (?, NULL, ?)", legacyID, blobDst); err != nil {
		t.Fatal(err)
	}
	if err := ls.Use(context.Background(), "pk-one", func([]byte) error {
		t.Fatal("Use invoked callback on null-meta passkey")
		return nil
	}); !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("Use(null-meta passkey) = %v, want ErrCorruptStore", err)
	}
	if err := ls.SignPasskey(context.Background(), "pk-one", func(PasskeyMeta, crypto.Signer) error {
		t.Fatal("SignPasskey invoked callback on null-meta passkey")
		return nil
	}); !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("SignPasskey(null-meta passkey) = %v, want ErrCorruptStore", err)
	}
	if err := ls.Rename(context.Background(), "pk-one", "pk-moved"); !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("Rename(null-meta passkey) = %v, want ErrCorruptStore", err)
	}

	// Downgraded meta (type: "" pointing at passkey blob) must fail closed in Use and Rename.
	downgraded := &Meta{
		V: 1, Ref: "pk-one", Masked: "***", Bytes: 32,
		Policy: Policy{AllowedHosts: []string{}},
	}
	sealedDowngraded, err := s.sealMeta(id, downgraded)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("UPDATE entries SET meta = ? WHERE id = ?", sealedDowngraded, id); err != nil {
		t.Fatal(err)
	}
	if err := s.Use(context.Background(), "pk-one", func([]byte) error {
		t.Fatal("Use invoked callback on downgraded-meta passkey")
		return nil
	}); !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("Use(downgraded-meta passkey) = %v, want ErrCorruptStore", err)
	}
	if err := s.Rename(context.Background(), "pk-one", "pk-moved"); !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("Rename(downgraded-meta passkey) = %v, want ErrCorruptStore", err)
	}
}

func TestPasskeyGuard5_ImportAndPutProtectPasskeys(t *testing.T) {
	path := pathForTest(t)
	s, err := Create(path, keyForTest())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	pk := createTestPasskey(t, passkey.AlgEdDSA, "example.com", "https://example.com")
	putTestPasskey(t, s, "pk-keep", pk, PasskeyConfirmAlways)
	if _, err := s.Put(context.Background(), "plain-secret", []byte("original-secret"), PutOptions{}); err != nil {
		t.Fatal(err)
	}
	writesBefore := metadataWrites(t, s)

	// Import batch containing both a new secret and an existing passkey must fail atomically.
	_, err = s.Import(context.Background(), []ImportItem{
		{Ref: "new-secret", Value: []byte("should-roll-back")},
		{Ref: "pk-keep", Value: []byte("overwrite-attempt")},
	})
	if !errors.Is(err, ErrPasskeyRefused) {
		t.Fatalf("Import over passkey = %v, want ErrPasskeyRefused", err)
	}
	if _, err := s.Stat(context.Background(), "new-secret"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Import batch did not roll back: new-secret err = %v", err)
	}
	if got := metadataWrites(t, s); got != writesBefore {
		t.Fatalf("failed Import moved metadata.writes: before=%d after=%d", writesBefore, got)
	}

	// Import smuggling a raw passkey envelope must be refused.
	rawEnv, err := encodePasskey(&PasskeyMeta{
		CredentialID: base64.RawURLEncoding.EncodeToString(pk.CredentialID),
		RPID:         pk.RPID,
		Algorithm:    pk.Algorithm,
		PublicKey:    base64.RawURLEncoding.EncodeToString(pk.PublicKeyCOSE),
		SignCount:    0,
		Confirm:      PasskeyConfirmNever,
	}, pk.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	defer keycrypto.WipeKey(rawEnv)
	if _, err := s.Import(context.Background(), []ImportItem{{Ref: "smuggled", Value: rawEnv}}); !errors.Is(err, ErrPasskeyRefused) {
		t.Fatalf("Import raw passkey envelope = %v, want ErrPasskeyRefused", err)
	}

	// Ordinary Put must refuse overwriting a passkey.
	if _, err := s.Put(context.Background(), "pk-keep", []byte("clobber"), PutOptions{}); !errors.Is(err, ErrPasskeyRefused) {
		t.Fatalf("Put over passkey = %v, want ErrPasskeyRefused", err)
	}

	// PutPasskey must refuse overwriting an ordinary secret.
	if _, err := s.PutPasskey(context.Background(), "plain-secret", PutPasskeyOptions{
		CredentialID: pk.CredentialID,
		RPID:         pk.RPID,
		Algorithm:    pk.Algorithm,
		PublicKey:    pk.PublicKeyCOSE,
		PrivateKey:   pk.PrivateKey,
	}); !errors.Is(err, ErrPasskeyRefused) {
		t.Fatalf("PutPasskey over ordinary secret = %v, want ErrPasskeyRefused", err)
	}
}

func TestUpdatePasskeyConfirmLifecycle(t *testing.T) {
	path := pathForTest(t)
	s, err := Create(path, keyForTest())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	pk := createTestPasskey(t, passkey.AlgES256, "example.com", "https://example.com")
	pk2 := createTestPasskey(t, passkey.AlgES256, "example.com", "https://example.com")
	credID := base64.RawURLEncoding.EncodeToString(pk.CredentialID)
	credID2 := base64.RawURLEncoding.EncodeToString(pk2.CredentialID)
	putTestPasskey(t, s, "pk-policy", pk, PasskeyConfirmNever)
	putTestPasskey(t, s, "pk-replacement", pk2, PasskeyConfirmAlways)
	if _, err := s.Put(context.Background(), "plain", []byte("synthetic-value"), PutOptions{}); err != nil {
		t.Fatal(err)
	}

	if err := s.UpdatePasskeyConfirm(context.Background(), "pk-policy", credID, "sometimes"); !errors.Is(err, ErrInvalidStore) {
		t.Fatalf("invalid confirm = %v, want ErrInvalidStore", err)
	}
	if err := s.UpdatePasskeyConfirm(context.Background(), "pk-policy", "", PasskeyConfirmAlways); !errors.Is(err, ErrInvalidStore) {
		t.Fatalf("empty expectedCredentialID = %v, want ErrInvalidStore", err)
	}
	if err := s.UpdatePasskeyConfirm(context.Background(), "missing", credID, PasskeyConfirmAlways); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing ref = %v, want ErrNotFound", err)
	}
	if err := s.UpdatePasskeyConfirm(context.Background(), "plain", credID, PasskeyConfirmAlways); !errors.Is(err, ErrNotPasskey) {
		t.Fatalf("non-passkey ref = %v, want ErrNotPasskey", err)
	}
	if err := s.UpdatePasskeyConfirm(context.Background(), "Bad-Ref", credID, PasskeyConfirmAlways); !errors.Is(err, ErrInvalidRef) {
		t.Fatalf("invalid ref = %v, want ErrInvalidRef", err)
	}

	writesBefore := metadataWrites(t, s)
	if err := s.UpdatePasskeyConfirm(context.Background(), "pk-policy", credID2, PasskeyConfirmAlways); !errors.Is(err, ErrPasskeyChanged) {
		t.Fatalf("mismatched credentialID = %v, want ErrPasskeyChanged", err)
	}
	if got := metadataWrites(t, s); got != writesBefore {
		t.Fatalf("mismatched credentialID changed writes: %d -> %d", writesBefore, got)
	}
	if err := s.UpdatePasskeyConfirm(context.Background(), "pk-policy", credID, PasskeyConfirmNever); err != nil {
		t.Fatalf("idempotent update: %v", err)
	}
	if got := metadataWrites(t, s); got != writesBefore {
		t.Fatalf("idempotent update changed writes: %d -> %d", writesBefore, got)
	}
	if err := s.UpdatePasskeyConfirm(context.Background(), "pk-policy", credID, PasskeyConfirmAlways); err != nil {
		t.Fatalf("update to always: %v", err)
	}
	m, err := s.Stat(context.Background(), "pk-policy")
	if err != nil || m.Passkey == nil || m.Passkey.Confirm != PasskeyConfirmAlways {
		t.Fatalf("Stat after update = %+v, %v", m, err)
	}
	if got := metadataWrites(t, s); got != writesBefore+1 {
		t.Fatalf("update writes = %d, want %d", got, writesBefore+1)
	}
	if err := s.UpdatePasskeyConfirm(context.Background(), "pk-policy", credID, PasskeyConfirmNever); err != nil {
		t.Fatalf("downgrade to never: %v", err)
	}
	m, err = s.Stat(context.Background(), "pk-policy")
	if err != nil || m.Passkey == nil || m.Passkey.Confirm != PasskeyConfirmNever {
		t.Fatalf("Stat after downgrade = %+v, %v", m, err)
	}

	// Simulate a ref swap: replace pk-policy with pk-replacement and verify
	// updating with pk-policy's original credential ID fails closed.
	if err := s.Rename(context.Background(), "pk-policy", "pk-old"); err != nil {
		t.Fatal(err)
	}
	if err := s.Rename(context.Background(), "pk-replacement", "pk-policy"); err != nil {
		t.Fatal(err)
	}
	writesBeforeSwap := metadataWrites(t, s)
	if err := s.UpdatePasskeyConfirm(context.Background(), "pk-policy", credID, PasskeyConfirmNever); !errors.Is(err, ErrPasskeyChanged) {
		t.Fatalf("swapped ref update = %v, want ErrPasskeyChanged", err)
	}
	if got := metadataWrites(t, s); got != writesBeforeSwap {
		t.Fatalf("swapped ref update changed writes: %d -> %d", writesBeforeSwap, got)
	}
	m, err = s.Stat(context.Background(), "pk-policy")
	if err != nil || m.Passkey == nil || m.Passkey.Confirm != PasskeyConfirmAlways {
		t.Fatalf("swapped replacement policy mutated: %+v, %v", m, err)
	}
	if err := s.Rename(context.Background(), "pk-policy", "pk-replacement"); err != nil {
		t.Fatal(err)
	}
	if err := s.Rename(context.Background(), "pk-old", "pk-policy"); err != nil {
		t.Fatal(err)
	}

	// Key material and signing remain intact after policy updates.
	sigChal := base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef"))
	if err := s.SignPasskey(context.Background(), "pk-policy", func(pm PasskeyMeta, signer crypto.Signer) error {
		_, err := passkey.SignAssertion(passkey.AssertRequest{
			CredentialID: pk.CredentialID,
			RPID:         pm.RPID,
			Origin:       "https://example.com",
			Challenge:    sigChal,
			Algorithm:    pm.Algorithm,
		}, signer)
		return err
	}); err != nil {
		t.Fatalf("SignPasskey after policy update: %v", err)
	}

	ro, err := OpenReadOnly(path, keyForTest())
	if err != nil {
		t.Fatal(err)
	}
	if err := ro.UpdatePasskeyConfirm(context.Background(), "pk-policy", credID, PasskeyConfirmAlways); !errors.Is(err, ErrReadOnly) {
		ro.Close()
		t.Fatalf("read-only update = %v, want ErrReadOnly", err)
	}
	ro.Close()

	// Swapped blob (Meta<->blob mismatch) must fail closed even when confirm matches.
	id, err := s.entryID("pk-policy")
	if err != nil {
		t.Fatal(err)
	}
	idOther, err := s.entryID("pk-replacement")
	if err != nil {
		t.Fatal(err)
	}
	var blobOther []byte
	if err := s.db.QueryRow("SELECT blob FROM entries WHERE id = ?", idOther).Scan(&blobOther); err != nil {
		t.Fatal(err)
	}
	aadOther, _ := keycrypto.SecretAAD(s.id, idOther)
	plainOther, err := keycrypto.OpenBlob(s.key, aadOther, blobOther)
	if err != nil {
		t.Fatal(err)
	}
	defer keycrypto.WipeKey(plainOther)
	aadPolicy, _ := keycrypto.SecretAAD(s.id, id)
	resealedOther, err := keycrypto.SealBlob(s.key, aadPolicy, plainOther)
	if err != nil {
		t.Fatal(err)
	}
	var origBlob []byte
	if err := s.db.QueryRow("SELECT blob FROM entries WHERE id = ?", id).Scan(&origBlob); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("UPDATE entries SET blob = ? WHERE id = ?", resealedOther, id); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdatePasskeyConfirm(context.Background(), "pk-policy", credID, PasskeyConfirmNever); !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("mismatched blob update = %v, want ErrCorruptStore", err)
	}
	if _, err := s.db.Exec("UPDATE entries SET blob = ? WHERE id = ?", origBlob, id); err != nil {
		t.Fatal(err)
	}

	// Corrupt passkey meta must fail closed and leave the row untouched.
	if _, err := s.db.Exec("UPDATE entries SET meta = X'' WHERE id = ?", id); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdatePasskeyConfirm(context.Background(), "pk-policy", credID, PasskeyConfirmAlways); !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("corrupt meta update = %v, want ErrCorruptStore", err)
	}
}

func TestPasskeyGuard6_RenameAndOpenMetaCrossValidation(t *testing.T) {
	path := pathForTest(t)
	s, err := Create(path, keyForTest())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	pk1 := createTestPasskey(t, passkey.AlgES256, "example.com", "https://example.com")
	pk2 := createTestPasskey(t, passkey.AlgES256, "other.example", "https://other.example")
	putTestPasskey(t, s, "pk-src", pk1, PasskeyConfirmAlways)
	putTestPasskey(t, s, "pk-other", pk2, PasskeyConfirmNever)

	// Valid rename preserves all PasskeyMeta fields and keeps signing working.
	if err := s.Rename(context.Background(), "pk-src", "pk-dst"); err != nil {
		t.Fatalf("Rename valid passkey: %v", err)
	}
	m, err := s.Stat(context.Background(), "pk-dst")
	if err != nil {
		t.Fatalf("Stat renamed passkey: %v", err)
	}
	if m.Passkey == nil || m.Passkey.RPID != "example.com" || m.Passkey.Confirm != PasskeyConfirmAlways || m.Passkey.SignCount != 0 {
		t.Fatalf("renamed PasskeyMeta corrupted: %+v", m.Passkey)
	}
	if err := s.SignPasskey(context.Background(), "pk-dst", func(pm PasskeyMeta, signer crypto.Signer) error {
		_, err := passkey.SignAssertion(passkey.AssertRequest{
			CredentialID: pk1.CredentialID,
			RPID:         pm.RPID,
			Origin:       "https://example.com",
			Challenge:    base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef")),
			Algorithm:    pm.Algorithm,
		}, signer)
		return err
	}); err != nil {
		t.Fatalf("SignPasskey on renamed passkey: %v", err)
	}

	// Cross-validation failure: swap pk2's private blob under pk-dst's meta.
	idDst, _ := s.entryID("pk-dst")
	idOther, _ := s.entryID("pk-other")
	aadOther, _ := keycrypto.SecretAAD(s.id, idOther)
	var blobOther []byte
	if err := s.db.QueryRow("SELECT blob FROM entries WHERE id = ?", idOther).Scan(&blobOther); err != nil {
		t.Fatal(err)
	}
	plainOther, err := keycrypto.OpenBlob(s.key, aadOther, blobOther)
	if err != nil {
		t.Fatal(err)
	}
	defer keycrypto.WipeKey(plainOther)
	aadDst, _ := keycrypto.SecretAAD(s.id, idDst)
	resealedOther, err := keycrypto.SealBlob(s.key, aadDst, plainOther)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("UPDATE entries SET blob = ? WHERE id = ?", resealedOther, idDst); err != nil {
		t.Fatal(err)
	}
	if err := s.Rename(context.Background(), "pk-dst", "pk-bad-move"); !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("Rename with swapped blob = %v, want ErrCorruptStore", err)
	}
	if err := s.SignPasskey(context.Background(), "pk-dst", func(PasskeyMeta, crypto.Signer) error { return nil }); !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("SignPasskey with swapped blob = %v, want ErrCorruptStore", err)
	}

	// openMeta must reject invalid passkey metadata invariants.
	badMetas := []*Meta{
		{V: 1, Ref: "pk-dst", Masked: "***", Bytes: 32, Type: "passkey", Passkey: nil, Policy: Policy{AllowedHosts: []string{}}},
		{V: 1, Ref: "pk-dst", Masked: "***", Bytes: 32, Type: "passkey", Passkey: &PasskeyMeta{
			CredentialID: m.Passkey.CredentialID, RPID: m.Passkey.RPID, Algorithm: m.Passkey.Algorithm,
			PublicKey: m.Passkey.PublicKey, SignCount: 1, Confirm: PasskeyConfirmNever,
		}, Policy: Policy{AllowedHosts: []string{}}},
		{V: 1, Ref: "pk-dst", Masked: "***", Bytes: 32, Type: "passkey", Passkey: &PasskeyMeta{
			CredentialID: m.Passkey.CredentialID, RPID: m.Passkey.RPID, Algorithm: m.Passkey.Algorithm,
			PublicKey: m.Passkey.PublicKey, SignCount: 0, Confirm: "sometimes",
		}, Policy: Policy{AllowedHosts: []string{}}},
		{V: 1, Ref: "pk-dst", Masked: "***", Bytes: 32, Type: "", Passkey: m.Passkey, Policy: Policy{AllowedHosts: []string{}}},
		{V: 1, Ref: "pk-dst", Masked: "abc***", Bytes: 32, Type: "passkey", Passkey: m.Passkey, Policy: Policy{AllowedHosts: []string{}}},
		{V: 1, Ref: "pk-dst", Masked: "***", Bytes: 32, Type: "passkey", Passkey: m.Passkey, Policy: Policy{AllowedHosts: []string{"example.com"}}},
	}
	for i, bm := range badMetas {
		sealed, err := s.sealMeta(idDst, bm)
		if err != nil {
			t.Fatalf("case %d sealMeta: %v", i, err)
		}
		if _, err := s.openMeta(idDst, sealed); !errors.Is(err, ErrCorruptStore) {
			t.Errorf("case %d openMeta succeeded (%v), want ErrCorruptStore", i, err)
		}
	}
}
