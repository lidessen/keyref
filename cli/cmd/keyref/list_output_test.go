package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/lidessen/keyref/cli/internal/meta"
)

func captureListOutput(t *testing.T, entries []meta.Entry, jsonOut bool) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	defer func() { os.Stdout = old }()
	code := printEntries(entries, jsonOut)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if code != 0 {
		t.Fatalf("printEntries returned %d", code)
	}
	return string(out)
}

func TestListNonTTYIsUnpaddedTSVSortedAndUnmerged(t *testing.T) {
	entries := []meta.Entry{
		{Ref: "beta", Name: "Beta Display", Type: "login", Vault: "remote", Masked: "****"},
		{Ref: "alpha", Name: "alpha", Type: "secret", Vault: "work", Masked: "sk-****1234"},
		{Ref: "alpha", Name: "alpha", Type: "secret", Vault: "local", Masked: "sk-****1234"},
	}
	want := "VAULT\tREF\tTYPE\tMASKED\n" +
		"local\talpha\tsecret\tsk-****1234\n" +
		"work\talpha\tsecret\tsk-****1234\n" +
		"remote\tbeta\tlogin\t****\n"
	if got := captureListOutput(t, entries, false); got != want {
		t.Fatalf("text output:\n%q\nwant:\n%q", got, want)
	}
}

func TestListTextEmptyState(t *testing.T) {
	if got := captureListOutput(t, nil, false); got != "No entries.\n" {
		t.Fatalf("empty text list = %q", got)
	}
}

func TestListTTYWidthCJKAndNarrowFallback(t *testing.T) {
	entries := []meta.Entry{
		{Vault: "本地", Ref: "api-key", Type: "secret", Masked: "sk-****1234"},
		{Vault: "work", Ref: "long-ref", Type: "login", Masked: "****"},
	}
	var wide bytes.Buffer
	if err := renderEntriesText(&wide, entries, true, 80); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(wide.String(), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 lines, got %d: %q", len(lines), wide.String())
	}
	if displayWidth(lines[0][:strings.Index(lines[0], "REF")]) != displayWidth(lines[1][:strings.Index(lines[1], "api-key")]) {
		t.Fatalf("CJK column did not align:\n%q\n%q", lines[0], lines[1])
	}
	if strings.Contains(wide.String(), "\t") {
		t.Fatalf("TTY table must not use tabs: %q", wide.String())
	}

	var narrow bytes.Buffer
	if err := renderEntriesText(&narrow, entries, true, 20); err != nil {
		t.Fatal(err)
	}
	wantNarrow := "Vault:  本地\nRef:    api-key\nType:   secret\nMasked: sk-****1234\n\n" +
		"Vault:  work\nRef:    long-ref\nType:   login\nMasked: ****\n"
	if narrow.String() != wantNarrow {
		t.Fatalf("narrow layout:\n%q\nwant:\n%q", narrow.String(), wantNarrow)
	}
}

func TestListAndGetSanitizeControlSequences(t *testing.T) {
	dirty := meta.Entry{
		Vault:            "local\tbad",
		Ref:              "ref\n\x1b[31mred\x1b[0m",
		Type:             "secret\r\nx",
		Masked:           "\x1b]0;title\x07***\x7f",
		Description:      "line1\nline2\t\x1b[1mbold\x1b[0m\x9b32m",
		Name:             "Custom Name",
		Injectable:       false,
		ExpectedCommands: []string{"curl\n", "gh\t\x1b[33m"},
	}
	var listBuf bytes.Buffer
	if err := renderEntriesText(&listBuf, []meta.Entry{dirty}, false, 0); err != nil {
		t.Fatal(err)
	}
	wantList := "VAULT\tREF\tTYPE\tMASKED\nlocal bad\tref red\tsecret x\t***\n"
	if listBuf.String() != wantList {
		t.Fatalf("sanitized list = %q, want %q", listBuf.String(), wantList)
	}

	var getBuf bytes.Buffer
	if err := renderEntryText(&getBuf, &dirty); err != nil {
		t.Fatal(err)
	}
	out := getBuf.String()
	for _, banned := range []string{"\x1b", "\x07", "\x7f", "\t", "\x9b", `["curl`} {
		if strings.Contains(out, banned) {
			t.Fatalf("get output contains unsanitized %q: %q", banned, out)
		}
	}
	for _, want := range []string{
		"Vault:              local bad\n",
		"Ref:                ref red\n",
		"Name:               Custom Name\n",
		"Description:        line1 line2 bold\n",
		"Injectable:         no\n",
		"Expected commands:  curl, gh\n",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("get output missing %q:\n%s", want, out)
		}
	}
}

func TestGetTextOmitsRedundantAndEmptyFields(t *testing.T) {
	entry := meta.Entry{
		Vault:       "sync",
		Ref:         "same",
		Name:        "same",
		Type:        "secret",
		Masked:      "***",
		Sensitivity: "standard",
		Injectable:  true,
	}
	var buf bytes.Buffer
	if err := renderEntryText(&buf, &entry); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "Vault:") || !strings.Contains(out, "sync") {
		t.Fatalf("missing Vault field: %q", out)
	}
	if !strings.Contains(out, "Injectable:") || !strings.Contains(out, "yes") {
		t.Fatalf("missing Injectable field: %q", out)
	}
	for _, omitted := range []string{"Name:", "Description:", "Username:", "URL:", "SSH auth:", "Host:", "Port:", "Fingerprint:", "Expected commands:"} {
		if strings.Contains(out, omitted) {
			t.Fatalf("expected %q to be omitted: %q", omitted, out)
		}
	}
}

func TestListJSONCompactSingleLine(t *testing.T) {
	entries := []meta.Entry{{Ref: "local-ref", Name: "local-ref", Type: "secret", Vault: "local", Masked: "****", Injectable: true}}
	want := `[{"vault":"local","ref":"local-ref","name":"local-ref","description":"","type":"secret","masked":"****","sensitivity":"","injectable":true}]` + "\n"
	if got := captureListOutput(t, entries, true); got != want {
		t.Fatalf("JSON output:\n%q\nwant:\n%q", got, want)
	}
	var decoded []meta.Entry
	if err := json.Unmarshal([]byte(want), &decoded); err != nil {
		t.Fatal(err)
	}
}

func TestListJSONEmpty(t *testing.T) {
	if got := captureListOutput(t, nil, true); got != "[]\n" {
		t.Fatalf("empty list = %q", got)
	}
}
