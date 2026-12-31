package main

import (
	"strings"
	"testing"
)

func TestStructuredHelp(t *testing.T) {
	for _, tc := range []struct {
		command string
		want    string
	}{
		{"--help", "credential types:"},
		{"help", "credential types:"},
		{"set --help", "--type secret|login|ssh"},
		{"set -h", "Entry type & fields:"},
		{"generate --help", "--charset"},
		{"help generate", "--length"},
		{"exec --help", "REF.username"},
		{"ssh --help", "keyref ssh prod -- ls --help"},
		{"list --help", "--type"},
		{"get --help", "--json"},
		{"import-env --help", "--map"},
		{"doctor --help", "--json"},
		{"mcp --help", "--vault"},
		{"push --help", "--from"},
		{"pull --help", "--to"},
		{"vault --help", "keyref vault list"},
		{"vault add --help", "--path"},
		{"vault list --help", "usage: keyref vault list"},
		{"vault default --help", "keyref vault default"},
		{"vault remove --help", "keyref vault remove"},
		{"status --help", "--all"},
		{"init --help", "--vault"},
		{"delete --help", "--vault"},
		{"rename --help", "--vault"},
		{"lock --help", "keyref lock"},
		{"unlock --help", "keyref unlock"},
		{"update --help", "--check"},
		{"version --help", "--version"},
		{"remote --help", "keyref remote login"},
		{"remote login --help", "--open"},
		{"remote logout --help", "keyref remote logout"},
		{"list --help", "--all"},
		{"pair --help", "--name"},
		{"session --help", "keyref session"},
		{"sync --help", "keyref sync"},
		{"server --help", "keyref server set"},
		{"decider --help", "--review-api"},
		{"decider run --help", "--interval"},
	} {
		t.Run(tc.command, func(t *testing.T) {
			out, stderr := sshTestInvoke(t, nil, 0, strings.Fields(tc.command)...)
			if stderr != "" {
				t.Errorf("help wrote to stderr: %q", stderr)
			}
			for _, want := range []string{"usage: keyref ", "examples:", tc.want} {
				if !strings.Contains(out, want) {
					t.Errorf("help missing %q", want)
				}
			}
		})
	}
}

func TestPlainSecretSetTip(t *testing.T) {
	const loginPrefix = "tip: store username+password pairs as one login item instead of splitting them: keyref set "
	const sshPrefix = "tip: store SSH credentials as one ssh item: keyref set "
	for _, suffix := range []string{"username", "user", "login", "email", "account", "password", "pass", "passwd", "pwd"} {
		ref := "acme-" + suffix
		if got, want := plainSecretSetTip(ref), loginPrefix+"acme --type login --username USER [--url URL]"; got != want {
			t.Errorf("tip for %q = %q, want %q", ref, got, want)
		}
	}
	for _, ref := range []string{"prod-ssh-key", "prod-ssh-pass", "prod-ssh-password", "prod-private-key", "prod-id-rsa", "prod-id-ed25519", "private-key", "ssh-key"} {
		if got, want := plainSecretSetTip(ref), sshPrefix+ref+" --type ssh --auth key|password --host HOST --username USER"; got != want {
			t.Errorf("tip for %q = %q, want %q", ref, got, want)
		}
	}
	for _, ref := range []string{"", "-username", "-ssh-key", "openai-api-key"} {
		if got := plainSecretSetTip(ref); got != "" {
			t.Errorf("unexpected tip for %q: %q", ref, got)
		}
	}
}

func TestSetCredentialTips(t *testing.T) {
	sshTestVault(t)
	const value = "synthetic-value-used-only-as-test-input"
	for _, tc := range []struct {
		ref  string
		args []string
		tip  string
	}{
		{"acme-username", nil, "keyref: " + plainSecretSetTip("acme-username") + "\n"},
		{"acme-password", nil, "keyref: " + plainSecretSetTip("acme-password") + "\n"},
		{"prod-ssh-key", nil, "keyref: " + plainSecretSetTip("prod-ssh-key") + "\n"},
		{"token-password", []string{"--type", "secret"}, ""},
		{"openai-api-key", nil, ""},
		{"team-login", []string{"--type", "login", "--username", "user"}, ""},
		{"legacy-login", []string{"--username", "user"}, ""},
		{"team-ssh-password", []string{"--type", "ssh", "--auth", "password", "--host", "example.com", "--username", "user"}, ""},
	} {
		t.Run(tc.ref, func(t *testing.T) {
			out, stderr := sshTestInvoke(t, []byte(value), 0, append([]string{"set", tc.ref}, tc.args...)...)
			if strings.Contains(out, value) || strings.Contains(stderr, value) {
				t.Fatal("set output contains plaintext")
			}
			if out != "Set local/"+tc.ref+"\n" || stderr != tc.tip {
				t.Errorf("set output = (%q, %q), want Set receipt and stderr %q", out, stderr, tc.tip)
			}
		})
	}
}

func TestSetLoginFieldErrors(t *testing.T) {
	for _, tc := range []struct {
		flags []string
		want  string
	}{
		{[]string{"--url", "https://example.com"}, "--url requires --username (example: keyref set <ref> --type login --username USER --url URL)"},
		{[]string{"--type", "login"}, "--type login requires --username when stdin is not a terminal (example: keyref set <ref> --type login --username USER < password-file)"},
	} {
		out, stderr := sshTestInvoke(t, nil, 2, append([]string{"set", "acme"}, tc.flags...)...)
		want := "keyref set: " + tc.want + "\nRun \"keyref set --help\" for usage.\n"
		if out != "" || stderr != want {
			t.Errorf("set output = (%q, %q), want empty stdout and error %q", out, stderr, want)
		}
	}
}

func TestMCPCredentialGuidance(t *testing.T) {
	srv := &mcpServer{}
	_, init := mcpRoundTrip(t, srv, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	_, listed := mcpRoundTrip(t, srv, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	for _, out := range []string{init, listed} {
		for _, want := range []string{"secret (a single", "login (username and password stored as one item)", "ssh (an SSH private key or password", "Discover entries with list", "{{keyref:REF.username}}", "{{keyref:REF.password}}", "stdin_ref", "ssh_ref"} {
			if !strings.Contains(out, want) {
				t.Errorf("MCP response missing %q", want)
			}
		}
	}
}
