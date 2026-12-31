package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/lidessen/keyref/cli/internal/config"
	"github.com/lidessen/keyref/cli/internal/source"
	"github.com/lidessen/keyref/lib/local"
	"github.com/lidessen/keyref/lib/secret"
)

// generateRequest is the shared input contract for `keyref generate` and the
// MCP `generate` tool. It never carries plaintext or overwrite controls.
type generateRequest struct {
	Ref              string
	Type             string
	Username         *string
	URL              string
	Description      string
	ExpectedCommands []string
	AllowedHosts     []string
	AllowArgv        bool
	Length           int
	Charset          string
}

func (r *generateRequest) validate() error {
	if !local.ValidRef(r.Ref) {
		return fmt.Errorf("invalid ref %q: a ref is one lowercase letter, or 2-64 lowercase letters, digits and hyphens starting with a letter and ending with a letter or digit", r.Ref)
	}
	entryType := r.Type
	if entryType == "" {
		entryType = "secret"
	}
	switch entryType {
	case "secret":
		if r.Username != nil || r.URL != "" {
			return errors.New("type secret cannot be combined with login flags (username, url)")
		}
	case "login":
		if r.Username == nil || *r.Username == "" {
			return errors.New("username is required when type is login")
		}
		if !utf8.ValidString(*r.Username) {
			return errors.New("username must be valid UTF-8")
		}
		if strings.ContainsAny(*r.Username, "\r\n\x00") {
			return errors.New("username must not contain CR, LF, or NUL")
		}
	case "ssh", "passkey":
		return fmt.Errorf("type %s is not supported by generate; use secret or login", entryType)
	default:
		return errors.New("type must be secret or login")
	}
	if r.Length < secret.MinPasswordLength || r.Length > secret.MaxPasswordLength {
		return fmt.Errorf("length must be between %d and %d", secret.MinPasswordLength, secret.MaxPasswordLength)
	}
	if r.Charset != secret.CharsetFull && r.Charset != secret.CharsetAlnum {
		return fmt.Errorf("charset must be %q or %q", secret.CharsetFull, secret.CharsetAlnum)
	}
	return nil
}

// generateLocalEntry validates the request, creates a random strong password
// in guarded memory, and stores it atomically (create-only, opaque mask "***")
// in the resolved local vault. It returns an exit code and a safe error that
// never contains generated plaintext, mask, or length.
func generateLocalEntry(p config.Paths, spec source.Spec, req generateRequest) (int, error) {
	if err := req.validate(); err != nil {
		return 2, err
	}
	if err := spec.CheckOperation("generate"); err != nil {
		return 2, err
	}
	vault, err := openLocal(p, spec)
	if err != nil {
		return localOpenCode(err), err
	}
	defer vault.Close()

	pw, err := secret.GeneratePassword(secret.GenerateOptions{
		Length:  req.Length,
		Charset: req.Charset,
	})
	if err != nil {
		return 1, err
	}
	defer pw.Destroy()

	opts := local.PutOptions{
		Description:      req.Description,
		ExpectedCommands: req.ExpectedCommands,
		AllowedHosts:     req.AllowedHosts,
		AllowArgv:        req.AllowArgv,
		URL:              req.URL,
		RequireNew:       true,
		OpaqueMask:       true,
	}
	if req.Type == "login" {
		opts.Username = req.Username
	}
	if _, err := vault.Put(context.Background(), req.Ref, pw.Bytes(), opts); err != nil {
		if errors.Is(err, local.ErrEntryExists) {
			return 1, fmt.Errorf("ref %q already exists in source %q", req.Ref, spec.Name)
		}
		return 1, fmt.Errorf("could not store %q: %v", req.Ref, err)
	}
	return 0, nil
}

func cmdGenerate(args []string) int {
	fs := flag.NewFlagSet("generate", flag.ContinueOnError)
	sourceName := fs.String("vault", "", "local vault to operate on")
	jsonOut := fs.Bool("json", false, "output compact JSON")
	entryType := fs.String("type", "secret", "entry type: secret or login")
	username := fs.String("username", "", "username for a login credential (required when --type login)")
	loginURL := fs.String("url", "", "optional URL for a login credential")
	description := fs.String("description", "", "description stored in the entry meta")
	var allowHosts, expectedCommands stringList
	allowArgv := fs.Bool("allow-argv", false, "allow secret injection into arguments")
	length := fs.Int("length", secret.DefaultPasswordLength, "password length (8..128)")
	charset := fs.String("charset", secret.CharsetFull, "character set: full or alnum")
	fs.Var(&expectedCommands, "expect-command", "name an expected local consumer command for warnings (repeatable)")
	fs.Var(&allowHosts, "allow-host", "allow hosts of HTTP(S) URLs passed in argv (repeatable)")
	doc := commandHelp{
		args:    "<ref> [flags]",
		summary: "Generate a random strong password and store it directly in a local vault without printing plaintext, mask, or length. Fails if the ref already exists.",
		groups: []flagGroup{
			{"Entry type & fields", []string{"type secret|login", "username USER", "url URL"}},
			{"Generation", []string{"length N", "charset full|alnum"}},
			{"Execution policy", []string{"description TEXT", "expect-command CMD", "allow-host HOST", "allow-argv"}},
			{"Vault", []string{"vault NAME"}},
			{"Output", []string{"json"}},
		},
		examples: []string{
			"keyref generate db-admin-password",
			"keyref generate app-login --type login --username admin --url https://example.com --length 24 --charset alnum",
			"keyref generate api-secret --vault local --json",
		},
	}
	if handleHelp(fs, doc, args) {
		return 0
	}
	rest, err := parseArgs(fs, args)
	if err != nil {
		return parseError("generate", err)
	}
	if len(rest) == 0 {
		return usageError("generate", "missing required argument <ref>")
	}
	if len(rest) > 1 {
		return usageError("generate", "unexpected argument %q", rest[1])
	}
	visited := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })

	req := generateRequest{
		Ref:              rest[0],
		Type:             *entryType,
		URL:              *loginURL,
		Description:      *description,
		ExpectedCommands: expectedCommands,
		AllowedHosts:     allowHosts,
		AllowArgv:        *allowArgv,
		Length:           *length,
		Charset:          *charset,
	}
	if visited["username"] {
		req.Username = username
	}
	if err := req.validate(); err != nil {
		return usageError("generate", "%v", err)
	}

	p, err := config.Locate()
	if err != nil {
		return fatalf(1, "%v", err)
	}
	spec, err := source.Resolve(p, *sourceName)
	if err != nil {
		return fatalf(1, "%v", err)
	}
	if err := spec.CheckOperation("generate"); err != nil {
		return usageError("generate", "%v", err)
	}
	if code, err := generateLocalEntry(p, spec, req); err != nil {
		if code == 2 {
			return usageError("generate", "%v", err)
		}
		return fatalf(code, "%v", err)
	}
	return printReceipt(*jsonOut, writeReceipt{Action: "generate", Vault: spec.Name, Ref: req.Ref}, fmt.Sprintf("Generated %s/%s", spec.Name, req.Ref))
}
