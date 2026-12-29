package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lidessen/keyref/cli/internal/atomicfile"
	"github.com/lidessen/keyref/cli/internal/config"
	"github.com/lidessen/keyref/cli/internal/source"
	"github.com/lidessen/keyref/lib/exitcode"
	"github.com/lidessen/keyref/lib/local"
	"github.com/lidessen/keyref/lib/localvault"
	"github.com/lidessen/keyref/lib/passkey"
)

func encodeFrame(t *testing.T, v any) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := writeNativeMessage(&buf, v); err != nil {
		t.Fatalf("writeNativeMessage: %v", err)
	}
	return buf.Bytes()
}

func decodeFrame(t *testing.T, data []byte) nativePasskeyResponse {
	t.Helper()
	raw, err := readNativeMessage(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("readNativeMessage: %v", err)
	}
	var resp nativePasskeyResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatalf("unmarshal response: %v\n%s", err, raw)
	}
	return resp
}

func armNeverForTest(t *testing.T, extra ...string) {
	t.Helper()
	args := append([]string{"--confirm", local.PasskeyConfirmNever}, extra...)
	code, out := remoteCommandOutput(t, func() int {
		return cmdPasskeyArmWithConfirm(args, func(string, time.Duration) error {
			return nil
		})
	})
	if code != 0 {
		t.Fatalf("armNeverForTest(%v) exit = %d, out = %s", args, code, out)
	}
}

func randomChallengeB64URL(t *testing.T) string {
	t.Helper()
	chal := make([]byte, 32)
	if _, err := rand.Read(chal); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(chal)
}

func readFileSHA256(t *testing.T, path string) [32]byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return sha256.Sum256(raw)
}

func readLocalWritesCount(t *testing.T, dbPath string) int64 {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+dbPath+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var writes int64
	if err := db.QueryRow("SELECT writes FROM metadata").Scan(&writes); err != nil {
		t.Fatal(err)
	}
	return writes
}

func TestPasskeyExtensionManifestKeyMatchesPinnedID(t *testing.T) {
	manifestPath := filepath.Join("..", "..", "..", "extensions", "passkey", "manifest.json")
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	var manifest struct {
		ManifestVersion int      `json:"manifest_version"`
		Key             string   `json:"key"`
		Permissions     []string `json:"permissions"`
		ContentScripts  []struct {
			World     string `json:"world"`
			AllFrames *bool  `json:"all_frames"`
		} `json:"content_scripts"`
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatalf("parse manifest: %v", err)
	}
	if manifest.ManifestVersion != 3 {
		t.Fatalf("manifest_version = %d, want 3", manifest.ManifestVersion)
	}
	der, err := base64.StdEncoding.DecodeString(manifest.Key)
	if err != nil {
		t.Fatalf("decode manifest key: %v", err)
	}
	if _, err := x509.ParsePKIXPublicKey(der); err != nil {
		t.Fatalf("manifest key is not valid SPKI DER: %v", err)
	}
	sum := sha256.Sum256(der)
	var id strings.Builder
	for _, b := range sum[:16] {
		id.WriteByte('a' + (b >> 4))
		id.WriteByte('a' + (b & 0x0f))
	}
	if id.String() != passkeyExtensionID {
		t.Fatalf("manifest key derives %s, want pinned %s", id.String(), passkeyExtensionID)
	}
	if len(manifest.Permissions) != 1 || manifest.Permissions[0] != "nativeMessaging" {
		t.Fatalf("unexpected permissions: %v", manifest.Permissions)
	}
	for i, cs := range manifest.ContentScripts {
		if cs.AllFrames == nil || *cs.AllFrames {
			t.Fatalf("content_scripts[%d].all_frames must be false", i)
		}
	}
}

func TestPasskeyHostArgValidationAndFraming(t *testing.T) {
	if err := validatePasskeyHostArgs(nil, passkeyExtensionID); err != nil {
		t.Fatalf("zero args should be allowed: %v", err)
	}
	if err := validatePasskeyHostArgs([]string{"chrome-extension://" + passkeyExtensionID + "/"}, passkeyExtensionID); err != nil {
		t.Fatalf("pinned extension origin should be allowed: %v", err)
	}
	if err := validatePasskeyHostArgs([]string{"chrome-extension://" + strings.Repeat("a", 32) + "/"}, passkeyExtensionID); err == nil {
		t.Fatal("mismatched extension origin must be rejected")
	}
	if err := validatePasskeyHostArgs([]string{"chrome-extension://" + passkeyExtensionID + "/", "extra"}, passkeyExtensionID); err == nil {
		t.Fatal("extra arg must be rejected")
	}

	// Reject zero-length, oversized, and truncated frames.
	if _, err := readNativeMessage(bytes.NewReader([]byte{0, 0, 0, 0})); err == nil {
		t.Fatal("zero-length frame must fail")
	}
	var huge [4]byte
	binary.LittleEndian.PutUint32(huge[:], maxNativeRequestSize+1)
	if _, err := readNativeMessage(bytes.NewReader(huge[:])); err == nil {
		t.Fatal("oversized frame must fail")
	}
	var trunc [8]byte
	binary.LittleEndian.PutUint32(trunc[:], 100)
	if _, err := readNativeMessage(bytes.NewReader(trunc[:])); err == nil {
		t.Fatal("truncated frame must fail")
	}

	// Unknown fields (e.g. clientDataJSON) must be rejected strictly.
	sshTestVault(t)
	p, err := config.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	badJSON := []byte(`{"op":"get","origin":"https://example.com","rpId":"example.com","challenge":"AAAA","clientDataJSON":"AAAA"}`)
	resp := handlePasskeyNativePayloadForHome(context.Background(), badJSON, p.Dir, os.LookupEnv)
	if resp.OK || !resp.Fallback || resp.Reason != "invalid_request" {
		t.Fatalf("expected invalid_request fallback for smuggled clientDataJSON, got %+v", resp)
	}
}

func TestPasskeyHostArmCreateGetZeroWriteAndSingleUse(t *testing.T) {
	sshTestVault(t)
	p, err := config.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(p.Dir, localvault.LocalDBFileName)
	writesBefore := readLocalWritesCount(t, dbPath)

	// Unarmed create must immediately return fallback without writing to local.db.
	createChal := randomChallengeB64URL(t)
	createReq, _ := json.Marshal(nativePasskeyRequest{
		Op:        "create",
		Origin:    "http://localhost:8443",
		RPID:      "localhost",
		RPName:    "Local RP",
		Challenge: createChal,
		Algs:      []int{passkey.AlgES256},
		User: &nativePasskeyUser{
			ID:          base64.RawURLEncoding.EncodeToString([]byte("user-1")),
			Name:        "alice@localhost",
			DisplayName: "Alice",
		},
	})
	resp := handlePasskeyNativePayloadForHome(context.Background(), createReq, p.Dir, os.LookupEnv)
	if resp.OK || !resp.Fallback || resp.Reason != "not_armed" {
		t.Fatalf("unarmed create got %+v, want not_armed fallback", resp)
	}
	if got := readLocalWritesCount(t, dbPath); got != writesBefore {
		t.Fatalf("unarmed create modified local.db writes: %d -> %d", writesBefore, got)
	}

	// Arm scoped to wrong RP ID must NOT be consumed and must return not_armed.
	sshTestInvoke(t, nil, 0, "passkey", "arm", "--rp-id", "other.example", "--ttl", "60s")
	resp = handlePasskeyNativePayloadForHome(context.Background(), createReq, p.Dir, os.LookupEnv)
	if resp.OK || !resp.Fallback || resp.Reason != "not_armed" {
		t.Fatalf("wrong-rp arm got %+v, want not_armed", resp)
	}
	if _, err := os.Stat(passkeyArmPath(p.Dir)); err != nil {
		t.Fatalf("arm file should remain intact for intended RP ID: %v", err)
	}

	// Expired arm must fail closed and be removed.
	expiredRec, _ := json.Marshal(passkeyArmRecord{
		V:         1,
		Token:     "expiredtoken",
		RPID:      "localhost",
		CreatedAt: time.Now().Add(-2 * time.Minute).UnixMilli(),
		ExpiresAt: time.Now().Add(-1 * time.Second).UnixMilli(),
	})
	if err := atomicfile.Write(passkeyArmPath(p.Dir), expiredRec); err != nil {
		t.Fatal(err)
	}
	resp = handlePasskeyNativePayloadForHome(context.Background(), createReq, p.Dir, os.LookupEnv)
	if resp.OK || !resp.Fallback || resp.Reason != "not_armed" {
		t.Fatalf("expired arm got %+v, want not_armed", resp)
	}

	// Arm for localhost with explicit confirm=never -> create succeeds and consumes the single-use arm token.
	armNeverForTest(t, "--rp-id", "localhost", "--ttl", "60s")
	resp = handlePasskeyNativePayloadForHome(context.Background(), createReq, p.Dir, os.LookupEnv)
	if !resp.OK || resp.Op != "create" || resp.Credential == nil || resp.Ref == "" {
		t.Fatalf("armed create failed: %+v", resp)
	}
	if _, err := os.Stat(passkeyArmPath(p.Dir)); !os.IsNotExist(err) {
		t.Fatalf("arm file was not consumed after create: err=%v", err)
	}

	// Second create immediately after must fall back (single-use).
	resp2 := handlePasskeyNativePayloadForHome(context.Background(), createReq, p.Dir, os.LookupEnv)
	if resp2.OK || !resp2.Fallback || resp2.Reason != "not_armed" {
		t.Fatalf("replayed create got %+v, want not_armed", resp2)
	}

	// Verify host-constructed clientDataJSON and SPKI public key.
	cdRaw, err := base64.RawURLEncoding.Strict().DecodeString(resp.Credential.Response.ClientDataJSON)
	if err != nil {
		t.Fatal(err)
	}
	var cd passkey.ClientData
	if err := json.Unmarshal(cdRaw, &cd); err != nil {
		t.Fatal(err)
	}
	if cd.Type != "webauthn.create" || cd.Challenge != createChal || cd.Origin != "http://localhost:8443" || cd.CrossOrigin {
		t.Fatalf("unexpected clientDataJSON: %+v", cd)
	}
	spkiRaw, err := base64.RawURLEncoding.Strict().DecodeString(resp.Credential.Response.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	parsedPub, err := x509.ParsePKIXPublicKey(spkiRaw)
	if err != nil {
		t.Fatalf("invalid SPKI public key: %v", err)
	}
	ecPub, ok := parsedPub.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("expected *ecdsa.PublicKey, got %T", parsedPub)
	}

	// Snapshot local.db BEFORE get.
	hashBefore := readFileSHA256(t, dbPath)
	writesBeforeGet := readLocalWritesCount(t, dbPath)

	// Perform get assertion and verify cryptographic signature + zero writes.
	getChal := randomChallengeB64URL(t)
	getReq, _ := json.Marshal(nativePasskeyRequest{
		Op:               "get",
		Origin:           "http://localhost:8443",
		RPID:             "localhost",
		Challenge:        getChal,
		AllowCredentials: []string{resp.Credential.ID},
	})
	getResp := handlePasskeyNativePayloadForHome(context.Background(), getReq, p.Dir, os.LookupEnv)
	if !getResp.OK || getResp.Op != "get" || getResp.Credential == nil {
		t.Fatalf("get failed: %+v", getResp)
	}
	if getResp.Credential.ID != resp.Credential.ID {
		t.Fatalf("get credId = %s, want %s", getResp.Credential.ID, resp.Credential.ID)
	}
	if getResp.Credential.Response.UserHandle == nil || *getResp.Credential.Response.UserHandle != base64.RawURLEncoding.EncodeToString([]byte("user-1")) {
		t.Fatalf("unexpected userHandle: %v", getResp.Credential.Response.UserHandle)
	}
	getCDRaw, _ := base64.RawURLEncoding.Strict().DecodeString(getResp.Credential.Response.ClientDataJSON)
	var getCD passkey.ClientData
	if err := json.Unmarshal(getCDRaw, &getCD); err != nil {
		t.Fatal(err)
	}
	if getCD.Type != "webauthn.get" || getCD.Challenge != getChal || getCD.Origin != "http://localhost:8443" || getCD.CrossOrigin {
		t.Fatalf("unexpected get clientDataJSON: %+v", getCD)
	}
	authData, _ := base64.RawURLEncoding.Strict().DecodeString(getResp.Credential.Response.AuthenticatorData)
	sig, _ := base64.RawURLEncoding.Strict().DecodeString(getResp.Credential.Response.Signature)
	if len(authData) != 37 || binary.BigEndian.Uint32(authData[33:37]) != 0 {
		t.Fatalf("unexpected authData length=%d signCount=%d", len(authData), binary.BigEndian.Uint32(authData[33:37]))
	}
	cdHash := sha256.Sum256(getCDRaw)
	signed := append(append([]byte(nil), authData...), cdHash[:]...)
	digest := sha256.Sum256(signed)
	if !ecdsa.VerifyASN1(ecPub, digest[:], sig) {
		t.Fatal("assertion signature did not verify against registered public key")
	}

	// Strictly zero writes during get.
	hashAfter := readFileSHA256(t, dbPath)
	writesAfterGet := readLocalWritesCount(t, dbPath)
	if hashAfter != hashBefore || writesAfterGet != writesBeforeGet {
		t.Fatalf("get mutated local.db! hashEqual=%v writes %d->%d", hashAfter == hashBefore, writesBeforeGet, writesAfterGet)
	}
}

func TestPasskeyHostIgnoresSourcesDefaultAndHonorsLockAndEdDSA(t *testing.T) {
	sshTestVault(t)
	p, err := config.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	// Force sources.json default to "remote" AND KEYREF_VAULT=remote.
	if err := atomicfile.Write(filepath.Join(p.Dir, localvault.SourcesFileName), []byte(`{"default":"remote","sources":{}}`)); err != nil {
		t.Fatal(err)
	}
	t.Setenv(localvault.EnvVault, "remote")

	// Also test EdDSA create + get under remote default.
	armNeverForTest(t, "--ttl", "30s")
	createReq, _ := json.Marshal(nativePasskeyRequest{
		Op:        "create",
		Origin:    "https://example.com",
		RPID:      "example.com",
		Challenge: randomChallengeB64URL(t),
		Algs:      []int{passkey.AlgEdDSA},
	})
	resp := handlePasskeyNativePayloadForHome(context.Background(), createReq, p.Dir, os.LookupEnv)
	if !resp.OK || resp.Credential == nil {
		t.Fatalf("create failed when sources.json default=remote: %+v", resp)
	}
	spkiRaw, _ := base64.RawURLEncoding.Strict().DecodeString(resp.Credential.Response.PublicKey)
	pub, err := x509.ParsePKIXPublicKey(spkiRaw)
	if err != nil {
		t.Fatal(err)
	}
	edPub := pub.(ed25519.PublicKey)

	// Confirm same works with default="sync".
	if err := atomicfile.Write(filepath.Join(p.Dir, localvault.SourcesFileName), []byte(`{"default":"sync","sources":{}}`)); err != nil {
		t.Fatal(err)
	}
	t.Setenv(localvault.EnvVault, "sync")
	getReq, _ := json.Marshal(nativePasskeyRequest{
		Op:        "get",
		Origin:    "https://app.example.com",
		RPID:      "example.com",
		Challenge: randomChallengeB64URL(t),
	})
	getResp := handlePasskeyNativePayloadForHome(context.Background(), getReq, p.Dir, os.LookupEnv)
	if !getResp.OK || getResp.Credential == nil {
		t.Fatalf("get failed when sources.json default=sync: %+v", getResp)
	}
	authData, _ := base64.RawURLEncoding.Strict().DecodeString(getResp.Credential.Response.AuthenticatorData)
	cdRaw, _ := base64.RawURLEncoding.Strict().DecodeString(getResp.Credential.Response.ClientDataJSON)
	sig, _ := base64.RawURLEncoding.Strict().DecodeString(getResp.Credential.Response.Signature)
	cdHash := sha256.Sum256(cdRaw)
	signed := append(append([]byte(nil), authData...), cdHash[:]...)
	if !ed25519.Verify(edPub, signed, sig) {
		t.Fatal("EdDSA assertion signature verification failed")
	}

	// Lock must immediately return fallback for both get and create, without consuming arm token.
	sshTestInvoke(t, nil, 0, "passkey", "arm", "--ttl", "60s")
	sshTestInvoke(t, nil, 0, "lock")
	sshTestInvoke(t, nil, exitcode.SessionLocked, "passkey", "arm")

	lockedGet := handlePasskeyNativePayloadForHome(context.Background(), getReq, p.Dir, os.LookupEnv)
	if lockedGet.OK || !lockedGet.Fallback || lockedGet.Reason != "locked" {
		t.Fatalf("locked get got %+v, want locked fallback", lockedGet)
	}
	lockedCreate := handlePasskeyNativePayloadForHome(context.Background(), createReq, p.Dir, os.LookupEnv)
	if lockedCreate.OK || !lockedCreate.Fallback || lockedCreate.Reason != "locked" {
		t.Fatalf("locked create got %+v, want locked fallback", lockedCreate)
	}
	if _, err := os.Stat(passkeyArmPath(p.Dir)); err != nil {
		t.Fatalf("lock check should not have consumed pending arm token: %v", err)
	}

	// Unlock restores access and pending arm token is still intact.
	sshTestInvoke(t, nil, 0, "unlock")
	unlockedGet := handlePasskeyNativePayloadForHome(context.Background(), getReq, p.Dir, os.LookupEnv)
	if !unlockedGet.OK {
		t.Fatalf("unlocked get failed: %+v", unlockedGet)
	}

	// Confirm-always passkey fails closed with NotAllowedError when no OS
	// confirmation backend is available, and does not fall back.
	spec, err := source.Resolve(p, "local")
	if err != nil {
		t.Fatal(err)
	}
	addTestPasskey(t, p, "always-pk", "confirm.example", local.PasskeyConfirmAlways)
	confirmReq, _ := json.Marshal(nativePasskeyRequest{
		Op:        "get",
		Origin:    "https://confirm.example",
		RPID:      "confirm.example",
		Challenge: randomChallengeB64URL(t),
	})
	confirmResp := handlePasskeyNativePayloadForHomeWithOptions(context.Background(), confirmReq, p.Dir, os.LookupEnv, passkeyHostOptions{
		confirmer:      stubPasskeyConfirmer{err: errPasskeyConfirmUnavailable},
		confirmTimeout: time.Second,
	})
	if confirmResp.OK || confirmResp.Fallback || confirmResp.Error != "NotAllowedError" || confirmResp.Reason != "confirm_unavailable" {
		t.Fatalf("confirm=always got %+v, want NotAllowedError reject", confirmResp)
	}
	_ = spec

	// Cross-origin and origin/rpId mismatch return fallback immediately.
	crossReq, _ := json.Marshal(nativePasskeyRequest{
		Op:          "get",
		Origin:      "https://example.com",
		RPID:        "example.com",
		Challenge:   randomChallengeB64URL(t),
		CrossOrigin: true,
	})
	if r := handlePasskeyNativePayloadForHome(context.Background(), crossReq, p.Dir, os.LookupEnv); r.OK || !r.Fallback || r.Reason != "cross_origin" {
		t.Fatalf("crossOrigin got %+v, want cross_origin fallback", r)
	}
	mismatchReq, _ := json.Marshal(nativePasskeyRequest{
		Op:        "get",
		Origin:    "https://evil.example",
		RPID:      "example.com",
		Challenge: randomChallengeB64URL(t),
	})
	if r := handlePasskeyNativePayloadForHome(context.Background(), mismatchReq, p.Dir, os.LookupEnv); r.OK || !r.Fallback || r.Reason != "invalid_request" {
		t.Fatalf("origin/rpId mismatch got %+v, want invalid_request fallback", r)
	}
}

func TestPasskeyInstallHostAndSymlinkBinaryExecution(t *testing.T) {
	sshTestVault(t)
	tmp := t.TempDir()
	binDir := filepath.Join(tmp, "bin")
	nmhDir := filepath.Join(tmp, "nmh")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Build real keyref binary and run install-host + invoke symlink.
	keyrefBin := filepath.Join(binDir, "keyref")
	build := exec.Command("go", "build", "-o", keyrefBin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build keyref: %v\n%s", err, out)
	}

	install := exec.Command(keyrefBin, "passkey", "install-host", "--dir", nmhDir, "--bin-dir", binDir, "--json")
	installOut, err := install.CombinedOutput()
	if err != nil {
		t.Fatalf("install-host failed: %v\n%s", err, installOut)
	}
	var receipt struct {
		Action      string   `json:"action"`
		Name        string   `json:"name"`
		HostPath    string   `json:"host_path"`
		ExtensionID string   `json:"extension_id"`
		Manifests   []string `json:"manifests"`
	}
	if err := json.Unmarshal(installOut, &receipt); err != nil {
		t.Fatalf("invalid install-host JSON: %v\n%s", err, installOut)
	}
	if receipt.Action != "install-host" || receipt.Name != passkeyHostName || receipt.ExtensionID != passkeyExtensionID || len(receipt.Manifests) != 1 {
		t.Fatalf("unexpected install-host receipt: %+v", receipt)
	}
	info, err := os.Lstat(receipt.HostPath)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("expected symlink at %s, err=%v", receipt.HostPath, err)
	}
	manifestRaw, err := os.ReadFile(receipt.Manifests[0])
	if err != nil {
		t.Fatal(err)
	}
	var m nativeMessagingManifest
	if err := json.Unmarshal(manifestRaw, &m); err != nil {
		t.Fatal(err)
	}
	if m.Name != passkeyHostName || m.Path != receipt.HostPath || m.Type != "stdio" || len(m.AllowedOrigins) != 1 || m.AllowedOrigins[0] != "chrome-extension://"+passkeyExtensionID+"/" {
		t.Fatalf("unexpected manifest: %+v", m)
	}

	// Chrome and Chromium defaults honor XDG_CONFIG_HOME on Linux.
	xdg := filepath.Join(tmp, "xdg")
	t.Setenv("XDG_CONFIG_HOME", xdg)
	both := exec.Command(keyrefBin, "passkey", "install-host", "--browser", "both", "--bin-dir", binDir, "--json")
	bothOut, err := both.CombinedOutput()
	if err != nil {
		t.Fatalf("install-host --browser both: %v\n%s", err, bothOut)
	}
	if !strings.Contains(string(bothOut), "google-chrome") || !strings.Contains(string(bothOut), "chromium") {
		t.Fatalf("expected both browser paths in receipt: %s", bothOut)
	}

	// Execute the symlink directly with zero args and with pinned chrome-extension:// arg.
	frame := encodeFrame(t, nativePasskeyRequest{
		Op:        "create",
		Origin:    "https://example.com",
		RPID:      "example.com",
		Challenge: randomChallengeB64URL(t),
	})
	for _, hostArgs := range [][]string{nil, {"chrome-extension://" + passkeyExtensionID + "/"}} {
		cmd := exec.Command(receipt.HostPath, hostArgs...)
		cmd.Stdin = bytes.NewReader(frame)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("keyref-passkey-host %v failed: %v stderr=%q", hostArgs, err, stderr.String())
		}
		if stderr.Len() != 0 {
			t.Fatalf("unexpected stderr: %q", stderr.String())
		}
		resp := decodeFrame(t, stdout.Bytes())
		if resp.OK || !resp.Fallback || resp.Reason != "not_armed" {
			t.Fatalf("host %v got %+v, want not_armed fallback", hostArgs, resp)
		}
	}

	// Unauthorized extension arg must fail closed with exit 10 and empty stdout.
	bad := exec.Command(receipt.HostPath, "chrome-extension://"+strings.Repeat("b", 32)+"/")
	bad.Stdin = bytes.NewReader(frame)
	var badOut bytes.Buffer
	bad.Stdout = &badOut
	err = bad.Run()
	if err == nil || bad.ProcessState.ExitCode() != exitcode.PolicyRejection || badOut.Len() != 0 {
		t.Fatalf("unauthorized host call err=%v exit=%d stdout=%d", err, bad.ProcessState.ExitCode(), badOut.Len())
	}
}

func TestPasskeyHostCreateExcludeCredentialsRejectsExisting(t *testing.T) {
	sshTestVault(t)
	p, err := config.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	sshTestInvoke(t, nil, 0, "passkey", "arm", "--rp-id", "localhost", "--ttl", "60s")
	createReq, _ := json.Marshal(nativePasskeyRequest{
		Op:        "create",
		Origin:    "http://localhost:8443",
		RPID:      "localhost",
		Challenge: randomChallengeB64URL(t),
	})
	resp := handlePasskeyNativePayloadForHome(context.Background(), createReq, p.Dir, os.LookupEnv)
	if !resp.OK || resp.Credential == nil {
		t.Fatalf("initial armed create failed: %+v", resp)
	}

	sshTestInvoke(t, nil, 0, "passkey", "arm", "--rp-id", "localhost", "--ttl", "60s")
	excludeReq, _ := json.Marshal(nativePasskeyRequest{
		Op:                 "create",
		Origin:             "http://localhost:8443",
		RPID:               "localhost",
		Challenge:          randomChallengeB64URL(t),
		ExcludeCredentials: []string{resp.Credential.ID},
	})
	excludeResp := handlePasskeyNativePayloadForHome(context.Background(), excludeReq, p.Dir, os.LookupEnv)
	if excludeResp.OK || excludeResp.Fallback || excludeResp.Error != "InvalidStateError" || excludeResp.Reason != "excluded_credential" {
		t.Fatalf("exclude create got %+v, want fallback=false InvalidStateError", excludeResp)
	}
	if _, err := os.Stat(passkeyArmPath(p.Dir)); !os.IsNotExist(err) {
		t.Fatalf("exclude create must consume single-use arm token: err=%v", err)
	}
	listOut, _ := sshTestInvoke(t, nil, 0, "passkey", "list", "--json")
	var entries []map[string]any
	if err := json.Unmarshal([]byte(listOut), &entries); err != nil {
		t.Fatalf("passkey list JSON: %v\n%s", err, listOut)
	}
	if len(entries) != 1 {
		t.Fatalf("passkey count = %d, want 1", len(entries))
	}
}

func TestPasskeyHostDisconnectAbortsCreateAndAssertion(t *testing.T) {
	sshTestVault(t)
	p, err := config.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	home := p.Dir

	createReq, _ := json.Marshal(nativePasskeyRequest{
		Op:        "create",
		Origin:    "https://eof.example",
		RPID:      "eof.example",
		Challenge: randomChallengeB64URL(t),
	})

	// 1. Disconnect before arm consumption must abort without consuming the arm token.
	sshTestInvoke(t, nil, 0, "passkey", "arm", "--rp-id", "eof.example", "--ttl", "60s")
	preCancelled, cancelPre := context.WithCancel(context.Background())
	cancelPre()
	resp := handlePasskeyNativePayloadForHomeWithOptions(context.Background(), createReq, home, os.LookupEnv, passkeyHostOptions{
		disconnectCtx: preCancelled,
	})
	if resp.OK || resp.Fallback || resp.Error != "NotAllowedError" || resp.Reason != "ceremony_cancelled" {
		t.Fatalf("pre-disconnected create got %+v, want ceremony_cancelled", resp)
	}
	if _, err := os.Stat(passkeyArmPath(home)); err != nil {
		t.Fatalf("pre-disconnected create consumed arm token: %v", err)
	}

	// 2. Disconnect after CreateCredential / before PutPasskey must abort without committing.
	disconnectCreate, cancelCreate := context.WithCancel(context.Background())
	resp = handlePasskeyNativePayloadForHomeWithOptions(context.Background(), createReq, home, os.LookupEnv, passkeyHostOptions{
		disconnectCtx: disconnectCreate,
		beforeCreateCommit: func() {
			cancelCreate()
		},
	})
	if resp.OK || resp.Fallback || resp.Error != "NotAllowedError" || resp.Reason != "ceremony_cancelled" {
		t.Fatalf("disconnected-before-commit create got %+v, want ceremony_cancelled", resp)
	}
	listOut, _ := sshTestInvoke(t, nil, 0, "passkey", "list", "--json")
	if strings.Contains(listOut, "eof.example") {
		t.Fatalf("disconnected-before-commit create committed credential: %s", listOut)
	}

	// 3. Disconnect after approval / before vault reopen & assertion signing must abort without signing.
	addTestPasskey(t, p, "eof-pk", "eof.example", local.PasskeyConfirmAlways)
	getReq, _ := json.Marshal(nativePasskeyRequest{
		Op:        "get",
		Origin:    "https://eof.example",
		RPID:      "eof.example",
		Challenge: randomChallengeB64URL(t),
	})
	disconnectGet, cancelGet := context.WithCancel(context.Background())
	getResp := handlePasskeyNativePayloadForHomeWithOptions(context.Background(), getReq, home, os.LookupEnv, passkeyHostOptions{
		disconnectCtx: disconnectGet,
		confirmer: stubPasskeyConfirmer{fn: func(_ context.Context, _ passkeyConfirmPrompt) (bool, error) {
			cancelGet()
			return true, nil
		}},
		confirmTimeout: time.Second,
	})
	if getResp.OK || getResp.Fallback || getResp.Error != "NotAllowedError" || getResp.Reason != "confirm_cancelled" {
		t.Fatalf("disconnected-after-approval get got %+v, want confirm_cancelled", getResp)
	}
}

func TestPasskeyHostAssertionTOCTOURefSwapRejected(t *testing.T) {
	sshTestVault(t)
	p, err := config.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	spec, err := source.Resolve(p, "local")
	if err != nil {
		t.Fatal(err)
	}

	// Test both with allowCredentials (replacement absent from allowlist) and without.
	for _, tc := range []struct {
		name  string
		allow bool
	}{
		{"with-allowCredentials", true},
		{"without-allowCredentials", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Reset refs per subtest so swap-b is always the chosen entry.
			s, err := openLocal(p, spec)
			if err != nil {
				t.Fatal(err)
			}
			_ = s.Delete(context.Background(), "swap-a")
			_ = s.Delete(context.Background(), "swap-b")
			_ = s.Delete(context.Background(), "swap-old")
			s.Close()

			// Create swap-a (older, confirm=never) then swap-b (newer, confirm=always) so swap-b is chosen.
			addTestPasskey(t, p, "swap-a", "swap.example", local.PasskeyConfirmNever)
			time.Sleep(5 * time.Millisecond)
			addTestPasskey(t, p, "swap-b", "swap.example", local.PasskeyConfirmAlways)

			s, err = openLocal(p, spec)
			if err != nil {
				t.Fatal(err)
			}
			bMeta, err := s.Stat(context.Background(), "swap-b")
			if err != nil {
				s.Close()
				t.Fatal(err)
			}
			s.Close()

			var allow []string
			if tc.allow {
				allow = []string{bMeta.Passkey.CredentialID}
			}
			reqRaw, _ := json.Marshal(nativePasskeyRequest{
				Op:               "get",
				Origin:           "https://swap.example",
				RPID:             "swap.example",
				Challenge:        randomChallengeB64URL(t),
				AllowCredentials: allow,
			})

			resp := handlePasskeyNativePayloadForHomeWithOptions(context.Background(), reqRaw, p.Dir, os.LookupEnv, passkeyHostOptions{
				confirmer: stubPasskeyConfirmer{fn: func(_ context.Context, _ passkeyConfirmPrompt) (bool, error) {
					swapVault, err := openLocal(p, spec)
					if err != nil {
						return false, err
					}
					defer swapVault.Close()
					if err := swapVault.Rename(context.Background(), "swap-b", "swap-old"); err != nil {
						return false, err
					}
					if err := swapVault.Rename(context.Background(), "swap-a", "swap-b"); err != nil {
						return false, err
					}
					return true, nil
				}},
				confirmTimeout: time.Second,
			})
			if resp.OK || resp.Fallback || resp.Error != "NotAllowedError" || resp.Reason != "credential_changed" {
				t.Fatalf("swapped ref assertion got %+v, want NotAllowedError credential_changed", resp)
			}
		})
	}
}
