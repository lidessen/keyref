package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"testing"

	"github.com/lidessen/keyref/cli/internal/meta"
)

func captureListOutput(t *testing.T, entries []meta.Entry, format string) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	defer func() { os.Stdout = old }()
	code := printEntries(entries, format)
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

func TestListTextOmitsRedundantNames(t *testing.T) {
	entries := []meta.Entry{
		{Ref: "first", Name: "first", Type: "secret", Source: "local", Masked: "****"},
		{Ref: "second", Name: "", Type: "secret", Source: "local", Masked: "****"},
	}
	want := fmt.Sprintf("%-24s %-10s %-16s %s\n", "REF", "TYPE", "SOURCE", "MASKED") +
		fmt.Sprintf("%-24s %-10s %-16s %s\n", "first", "secret", "local", "****") +
		fmt.Sprintf("%-24s %-10s %-16s %s\n", "second", "secret", "local", "****")
	if got := captureListOutput(t, entries, "text"); got != want {
		t.Fatalf("text output:\n%q\nwant:\n%q", got, want)
	}
}

func TestListTextShowsDistinctNames(t *testing.T) {
	entries := []meta.Entry{
		{Ref: "sync-ref", Name: "Sync name", Type: "secret", Source: "sync", Masked: "****"},
		{Ref: "local-ref", Name: "local-ref", Type: "secret", Source: "local", Masked: "****"},
		{Ref: "empty-ref", Type: "secret", Source: "local", Masked: "****"},
	}
	want := fmt.Sprintf("%-24s %-28s %-10s %-16s %s\n", "REF", "NAME", "TYPE", "SOURCE", "MASKED") +
		fmt.Sprintf("%-24s %-28s %-10s %-16s %s\n", "sync-ref", "Sync name", "secret", "sync", "****") +
		fmt.Sprintf("%-24s %-28s %-10s %-16s %s\n", "local-ref", "—", "secret", "local", "****") +
		fmt.Sprintf("%-24s %-28s %-10s %-16s %s\n", "empty-ref", "—", "secret", "local", "****")
	if got := captureListOutput(t, entries, "text"); got != want {
		t.Fatalf("text output:\n%q\nwant:\n%q", got, want)
	}
}

func TestListJSONPreservesNames(t *testing.T) {
	entries := []meta.Entry{{Ref: "local-ref", Name: "local-ref", Type: "secret", Source: "local", Masked: "****", Injectable: true}}
	want := `[
  {
    "source": "local",
    "ref": "local-ref",
    "name": "local-ref",
    "description": "",
    "type": "secret",
    "masked": "****",
    "sensitivity": "",
    "injectable": true
  }
]
`
	if got := captureListOutput(t, entries, "json"); got != want {
		t.Fatalf("JSON output:\n%s\nwant:\n%s", got, want)
	}
}

func TestListTextMergesEquivalentSecrets(t *testing.T) {
	local := meta.Entry{Ref: "token", Name: "token", Type: "local", Source: "local", Masked: "****", Sensitivity: "standard", Injectable: true}
	remote := local
	remote.Type, remote.Source = "remote", "remote"
	third := local
	third.Source = "backup"
	entries := []meta.Entry{remote, local, third}
	want := fmt.Sprintf("%-24s %-10s %-21s %s\n", "REF", "TYPE", "SOURCES", "MASKED") +
		fmt.Sprintf("%-24s %-10s %-21s %s\n", "token", "secret", "backup, local, remote", "****")
	if got := captureListOutput(t, entries, "text"); got != want {
		t.Fatalf("text output:\n%q\nwant:\n%q", got, want)
	}
	wantJSON, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if got := captureListOutput(t, entries, "json"); got != string(wantJSON)+"\n" {
		t.Fatalf("JSON output:\n%s\nwant:\n%s", got, wantJSON)
	}
}

func TestListTextKeepsDifferentSecretsSeparate(t *testing.T) {
	local := meta.Entry{Ref: "token", Name: "token", Type: "local", Source: "local", Masked: "****", Sensitivity: "standard", Injectable: true}
	for _, tc := range []struct {
		name   string
		change func(*meta.Entry)
	}{
		{"mask", func(e *meta.Entry) { e.Masked = "***different" }},
		{"type", func(e *meta.Entry) { e.Type = "login" }},
		{"description", func(e *meta.Entry) { e.Description = "different" }},
		{"sensitivity", func(e *meta.Entry) { e.Sensitivity = "approval" }},
		{"injectable", func(e *meta.Entry) { e.Injectable = false }},
		{"expected commands", func(e *meta.Entry) { e.ExpectedCommands = []string{"curl"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			remote := local
			remote.Type, remote.Source = "remote", "remote"
			tc.change(&remote)
			wantRemoteType := "secret"
			if remote.Type != "remote" {
				wantRemoteType = remote.Type
			}
			want := fmt.Sprintf("%-24s %-10s %-16s %s\n", "REF", "TYPE", "SOURCE", "MASKED") +
				fmt.Sprintf("%-24s %-10s %-16s %s\n", local.Ref, "secret", local.Source, local.Masked) +
				fmt.Sprintf("%-24s %-10s %-16s %s\n", remote.Ref, wantRemoteType, remote.Source, remote.Masked)
			if got := captureListOutput(t, []meta.Entry{local, remote}, "text"); got != want {
				t.Fatalf("text output:\n%q\nwant:\n%q", got, want)
			}
		})
	}
}

func TestListTextMergesOnlyMatchingGroup(t *testing.T) {
	entries := []meta.Entry{
		{Ref: "token", Type: "local", Source: "backup", Masked: "***old"},
		{Ref: "token", Type: "local", Source: "local", Masked: "***new"},
		{Ref: "token", Type: "remote", Source: "remote", Masked: "***new"},
	}
	want := fmt.Sprintf("%-24s %-10s %-16s %s\n", "REF", "TYPE", "SOURCES", "MASKED") +
		fmt.Sprintf("%-24s %-10s %-16s %s\n", "token", "secret", "backup", "***old") +
		fmt.Sprintf("%-24s %-10s %-16s %s\n", "token", "secret", "local, remote", "***new")
	if got := captureListOutput(t, entries, "text"); got != want {
		t.Fatalf("text output:\n%q\nwant:\n%q", got, want)
	}
	wantJSON, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if got := captureListOutput(t, entries, "json"); got != string(wantJSON)+"\n" {
		t.Fatalf("JSON output:\n%s\nwant:\n%s", got, wantJSON)
	}
}

func TestListTextNormalizesOrdinarySecretTypes(t *testing.T) {
	for _, tc := range []struct {
		name     string
		entries  []meta.Entry
		wantRows []struct{ ref, typ, source, masked string }
	}{
		{
			name:    "single local",
			entries: []meta.Entry{{Ref: "api-key", Name: "api-key", Type: "local", Source: "local", Masked: "****", Sensitivity: "standard", Injectable: true}},
			wantRows: []struct{ ref, typ, source, masked string }{
				{"api-key", "secret", "local", "****"},
			},
		},
		{
			name:    "single remote",
			entries: []meta.Entry{{Ref: "api-key", Name: "api-key", Type: "remote", Source: "remote", Masked: "****", Sensitivity: "standard", Injectable: true}},
			wantRows: []struct{ ref, typ, source, masked string }{
				{"api-key", "secret", "remote", "****"},
			},
		},
		{
			name: "preserves non-ordinary types",
			entries: []meta.Entry{
				{Ref: "local-secret", Type: "local", Source: "local", Masked: "****"},
				{Ref: "remote-secret", Type: "remote", Source: "remote", Masked: "****"},
				{Ref: "gh-login", Type: "login", Source: "local", Masked: "***"},
				{Ref: "prod-ssh", Type: "ssh", Source: "local", Masked: "***"},
			},
			wantRows: []struct{ ref, typ, source, masked string }{
				{"local-secret", "secret", "local", "****"},
				{"remote-secret", "secret", "remote", "****"},
				{"gh-login", "login", "local", "***"},
				{"prod-ssh", "ssh", "local", "***"},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := fmt.Sprintf("%-24s %-10s %-16s %s\n", "REF", "TYPE", "SOURCE", "MASKED")
			for _, row := range tc.wantRows {
				want += fmt.Sprintf("%-24s %-10s %-16s %s\n", row.ref, row.typ, row.source, row.masked)
			}
			if got := captureListOutput(t, tc.entries, "text"); got != want {
				t.Fatalf("text output:\n%q\nwant:\n%q", got, want)
			}
			wantJSON, err := json.MarshalIndent(tc.entries, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			if got := captureListOutput(t, tc.entries, "json"); got != string(wantJSON)+"\n" {
				t.Fatalf("JSON output:\n%s\nwant:\n%s", got, wantJSON)
			}
		})
	}
}
