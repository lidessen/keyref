package exec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	osexec "os/exec"

	"github.com/awnumar/memguard"

	"github.com/lidessen/keyref/lib/exitcode"
	"github.com/lidessen/keyref/lib/secret"
)

// ResolvedRef is one referenced secret: the per-item policy plus, once
// values are resolved, the guarded plaintext. The command layer may
// supply policies only and let Run resolve values lazily AFTER the
// policy checks pass — a rejected exec then never decrypts the secret
// at all (design.md §7.3: all checks happen before spawn).
//
// The engine does not know about sources or vault types: adapters
// translate their own metadata into Policy before calling Run.
type ResolvedRef struct {
	Ref           string
	Policy        Policy
	Value         *secret.Plaintext // guarded; destroyed by Run
	Username      *secret.Plaintext // guarded; the other login field for redaction
	SSHAuth       string
	SSHPassphrase *secret.Plaintext // guarded; destroyed by Run
	// Injectable marks a ref whose value may be injected at all.
	Injectable bool
	// Message marks an sms:<message_id> ref (design v0.8 §14.5). Such a
	// ref has no item policy: its only gate is the per-consumption
	// approval round, so every item-level check below skips it.
	Message bool
}

// SplitRefField recognizes a login field suffix and returns the base ref.
func SplitRefField(ref string) (baseRef, field string, ok bool) {
	for _, field := range []string{"username", "password"} {
		if base, found := strings.CutSuffix(ref, "."+field); found && base != "" && !strings.Contains(base, ".") {
			return base, field, true
		}
	}
	return ref, "", false
}

// MessageRefPrefix introduces an SMS consumption reference. Message
// refs exist only in exec injection values (--env / --stdin / --fd):
// `list` and `get` do not know them, and there is no argv placeholder
// form (design v0.8 §14.5).
const MessageRefPrefix = "sms:"

// ParseMessageRef reports whether ref is a well-formed
// sms:<message_id> (protocol §1.1: 16 random bytes as 32 lowercase
// hex).
func ParseMessageRef(ref string) (string, bool) {
	id, ok := strings.CutPrefix(ref, MessageRefPrefix)
	if !ok || len(id) != 32 {
		return "", false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return "", false
		}
	}
	return id, true
}

// Outcome reports what happened during one exec; the command layer
// turns it into the encrypted audit event. PolicyState is "allow" or
// "deny:<reason>" — every attempted exec, including rejections,
// produces exactly one outcome (design.md §7.7). ApprovalResult carries
// the §7.7 approval outcome ("approved" or the deny reason) when the
// run went through the approval flow, and DecisionDeviceID names the
// device that signed that decision (design v0.8 §14.5/§14.8) — empty
// when no approval decided the run.
type Outcome struct {
	ChildExit        int
	Redactions       int
	Injection        []string
	Refs             []string
	Argv             []string
	AllowArgv        bool
	PolicyState      string
	ApprovalResult   string
	DecisionDeviceID string
}

// childNotStarted marks outcomes whose child never ran.
const childNotStarted = -1

// ValueResolver lazily decrypts one ref's secret. It returns the exit
// code (non-zero) and deny-state on failure.
type ValueResolver func(ref string) (*secret.Plaintext, int, string)

// Request is one `keyref exec` invocation.
type Request struct {
	// DryRun stops after metadata-based policy checks, before resolving values.
	DryRun            bool
	EnvRefs           []string // NAME=REF
	PassNames         []string // NAME from the caller environment
	StdinRef          string
	LoginRef          string // username then value from one synced item on stdin
	SSHRef            string
	SSHAskpassCommand []string // executable and fixed arguments for RunSSHAskpassClient
	FdRefs            []string // N=REF
	FdTemplate        string
	FdRaw             bool
	AllowArgv         bool
	Argv              []string

	// Pty runs the child on a pseudo-terminal owned by keyref (design.md
	// §7.1); Stdin, when set, is forwarded into the pty input. Replies
	// are the --reply REGEX=REF specs: their patterns match the child's
	// raw output and type the referenced secret into the pty input.
	// Reply items must require approval (design §7.1).
	Pty     bool
	Stdin   io.Reader
	Replies []Reply

	// Refs carries the metas (and optionally the values). ResolveValue,
	// when set, is called after the policy checks pass to decrypt only
	// the refs actually in use.
	Refs         map[string]*ResolvedRef
	ResolveValue ValueResolver
	ParentEnv    []string

	// OnPolicyPassed, when set, receives the command resolution once the
	// policy checks have passed and before any value is resolved. The
	// approval round uses it to tell the approver which file will run
	// (review 2026-11: the approval screen showed only the un-resolved
	// argv).
	OnPolicyPassed func(*ResolvedCommand)

	Stdout, Stderr io.Writer

	// OnOutcome receives the audit summary of every attempt (allowed
	// or rejected) before the exit code is returned.
	OnOutcome func(o *Outcome)
}

// Run executes the policy checks, resolves and injects secrets, spawns
// the child directly (never a shell), redacts its output and returns
// the exit code per design.md §7.6. Guarded values are destroyed on
// every path (design.md §12.2).
func Run(req *Request) int {
	// Destroy every guarded value on every return path — including the
	// rejection paths below (design.md §12.2: explicit zeroing).
	defer func() {
		for _, rr := range req.Refs {
			if rr == nil {
				continue
			}
			rr.Value.Destroy()
			rr.Username.Destroy()
			rr.SSHPassphrase.Destroy()
		}
	}()

	code, outcome := run(req)
	if req.OnOutcome != nil {
		req.OnOutcome(outcome)
	}
	return code
}

func baseOutcome(req *Request) *Outcome {
	usedRefs := map[string]bool{}
	injection := map[string]bool{}
	for _, spec := range req.EnvRefs {
		if _, ref, err := splitEnvSpec(spec); err == nil {
			usedRefs[ref] = true
			injection["env"] = true
		}
	}
	for _, spec := range req.FdRefs {
		if _, ref, err := splitFdSpec(spec); err == nil {
			usedRefs[ref] = true
			injection["fd"] = true
		}
	}
	if req.StdinRef != "" {
		usedRefs[req.StdinRef] = true
		injection["stdin"] = true
	}
	if req.LoginRef != "" {
		usedRefs[req.LoginRef] = true
		injection["stdin-login"] = true
	}
	if req.SSHRef != "" {
		usedRefs[req.SSHRef] = true
		injection["ssh"] = true
	}
	if req.Pty {
		injection["pty"] = true
	}
	if len(req.Replies) > 0 {
		injection["reply"] = true
		for _, rp := range req.Replies {
			usedRefs[rp.Ref] = true
		}
	}
	if HasArgvPlaceholder(req.Argv) {
		injection["argv"] = true
		for _, ref := range ArgvPlaceholderRefs(req.Argv) {
			usedRefs[ref] = true
		}
	}
	refs := make([]string, 0, len(usedRefs))
	for r := range usedRefs {
		refs = append(refs, r)
	}
	sort.Strings(refs)
	modes := make([]string, 0, len(injection))
	for m := range injection {
		modes = append(modes, m)
	}
	sort.Strings(modes)
	return &Outcome{
		ChildExit:   childNotStarted,
		Injection:   modes,
		Refs:        refs,
		Argv:        req.Argv,
		AllowArgv:   req.AllowArgv,
		PolicyState: "deny:unknown",
	}
}

// deny completes an outcome as a rejection.
func (o *Outcome) deny(state string) *Outcome {
	o.PolicyState = "deny:" + state
	return o
}

func run(req *Request) (int, *Outcome) {
	outcome := baseOutcome(req)
	deny := func(code int, state string) (int, *Outcome) {
		return code, outcome.deny(state)
	}

	if req.SSHRef != "" && !validSSHRequest(req) {
		fmt.Fprintln(req.Stderr, "keyref: invalid SSH injection fields")
		return deny(exitcode.InjectionInvalid, "ssh-fields")
	}
	if req.LoginRef != "" {
		if reason := loginPreflight(req); reason != "" {
			fmt.Fprintln(req.Stderr, "keyref:", reason)
			return deny(exitcode.PolicyRejection, "login-policy")
		}
	}

	// design §14.5: there is no argv placeholder form for a message —
	// {{keyref:sms:…}} does not exist, and silently handing the literal
	// text to the child would look like an injection that never
	// happened. Reject it before anything else can accept it.
	if HasMessagePlaceholder(req.Argv) {
		fmt.Fprintln(req.Stderr, "keyref: sms: refs cannot be argv placeholders; use --env, --stdin or --fd")
		return deny(10, "sms-argv")
	}

	// argv0 selects the program that is policy-checked and spawned; a
	// placeholder there would substitute a secret into the executable
	// path, so it is rejected in every mode before any secret is
	// resolved.
	if len(req.Argv) > 0 && HasArgvPlaceholder(req.Argv[:1]) {
		fmt.Fprintln(req.Stderr, "keyref: argv placeholders are not allowed in the command (argv[0])")
		return deny(exitcode.PolicyRejection, "argv0-placeholder")
	}

	for r, rr := range req.Refs {
		if rr.Message {
			// No item meta, no item policy: an sms: ref is gated by its
			// own approval round and nothing else (design v0.8 §14.5).
			continue
		}
		if !rr.Injectable {
			fmt.Fprintf(req.Stderr, "keyref: item %s is not injectable (enable injection on iOS)\n", r)
			return deny(15, "not-injectable")
		}
	}

	// --allow-argv needs BOTH the flag and every referenced item's
	// policy.allowArgv (design.md §6.1, §7.1).
	argvHasPlaceholder := HasArgvPlaceholder(req.Argv)
	if argvHasPlaceholder || req.AllowArgv {
		if !req.AllowArgv {
			fmt.Fprintln(req.Stderr, "keyref: argv placeholders require --allow-argv")
			return deny(10, "allow-argv-flag")
		}
		for _, ref := range outcome.Refs {
			rr, ok := req.Refs[ref]
			if !ok {
				fmt.Fprintf(req.Stderr, "keyref: unknown ref %q\n", ref)
				return deny(11, "unknown-ref")
			}
			if rr.Message {
				// Message refs reach the child through injection values
				// only; they never take the argv path (design §14.5).
				continue
			}
			if !rr.Policy.AllowArgv {
				fmt.Fprintf(req.Stderr, "keyref: item %s does not allow argv injection (policy.allowArgv)\n", ref)
				return deny(10, "allow-argv-policy")
			}
		}
	}

	// --reply requires a PTY and an item with sensitivity=approval
	// (design §7.1). Reject before spawning or resolving a value.
	if len(req.Replies) > 0 && !req.Pty {
		fmt.Fprintln(req.Stderr, "keyref: --reply requires --pty")
		return deny(10, "reply-needs-pty")
	}
	for _, rp := range req.Replies {
		if err := ValidateReplyPattern(rp.Pattern); err != nil {
			fmt.Fprintln(req.Stderr, "keyref:", err)
			return deny(10, "reply-pattern")
		}
		rr, ok := req.Refs[rp.Ref]
		if !ok {
			fmt.Fprintf(req.Stderr, "keyref: unknown ref %q\n", rp.Ref)
			return deny(11, "unknown-ref")
		}
		if rr.Message {
			fmt.Fprintln(req.Stderr, "keyref: --reply requires an item ref, not an sms: ref")
			return deny(10, "reply-message-ref")
		}
		if rr.Policy.Sensitivity != "approval" {
			fmt.Fprintf(req.Stderr, "keyref: --reply requires item %s to have sensitivity=approval\n", rp.Ref)
			return deny(10, "reply-sensitivity")
		}
	}

	// Environment checks (design.md §7.2).
	envPairs := map[string]string{}
	for _, spec := range req.EnvRefs {
		name, ref, err := splitEnvSpec(spec)
		if err != nil {
			fmt.Fprintln(req.Stderr, "keyref:", err)
			return deny(10, "env-spec")
		}
		if err := ValidateEnvName(name); err != nil {
			fmt.Fprintln(req.Stderr, "keyref:", err)
			return deny(10, "env-name")
		}
		if _, dup := envPairs[name]; dup {
			fmt.Fprintf(req.Stderr, "keyref: duplicate --env variable %q\n", name)
			return deny(10, "env-duplicate")
		}
		envPairs[name] = ref
		outcome.addRef(ref)
	}
	for _, name := range req.PassNames {
		if err := ValidateEnvName(name); err != nil {
			fmt.Fprintln(req.Stderr, "keyref:", err)
			return deny(10, "pass-name")
		}
	}
	baseEnv, err := SanitizeParentEnv(req.ParentEnv, req.PassNames)
	if err != nil {
		fmt.Fprintln(req.Stderr, "keyref:", err)
		return deny(10, "env-missing")
	}

	for _, ref := range outcome.Refs {
		if _, ok := req.Refs[ref]; !ok {
			fmt.Fprintf(req.Stderr, "keyref: unknown ref %q\n", ref)
			return deny(11, "unknown-ref")
		}
	}

	// Resolve the child executable and its shebang chain before applying
	// source-specific command warnings or checks (design §7.3).
	childPath := "PATH=/usr/bin:/bin"
	for _, kv := range baseEnv {
		if strings.HasPrefix(kv, "PATH=") {
			childPath = kv
			break
		}
	}
	searchPath := strings.TrimPrefix(childPath, "PATH=")
	resolved, err := ResolveCommand(req.Argv, searchPath)
	if err != nil {
		fmt.Fprintln(req.Stderr, "keyref:", err)
		if isPolicyErr(err) {
			return deny(10, "policy-command")
		}
		return deny(18, "cannot-start")
	}
	warnOnSensitiveCommands := false
	warnOnUnexpectedCommands := false
	for _, ref := range outcome.Refs {
		rr := req.Refs[ref]
		if rr.Message || rr.Policy.CommandChecks == SkipCommandNameChecks {
			continue
		}
		for _, layer := range resolved.Layers {
			if rr.Policy.CommandChecks == WarnOnCommandNames {
				warnOnSensitiveCommands = warnOnSensitiveCommands || isSensitiveCommand(layer)
				expected := rr.Policy.ExpectedCommands
				warnOnUnexpectedCommands = warnOnUnexpectedCommands || (len(expected) > 0 && !commandInList(layer, expected))
				continue
			}
			if ItemAllowsCommand(layer, rr.Policy) {
				continue
			}
			fmt.Fprintln(req.Stderr, "keyref:", commandDenial(layer))
			return deny(10, "policy-command")
		}
	}
	for _, ref := range outcome.Refs {
		if req.Refs[ref].Message {
			continue
		}
		if err := allowedHostsFromArgv(req.Argv, req.Refs[ref].Policy.AllowedHosts); err != nil {
			fmt.Fprintln(req.Stderr, "keyref:", err)
			return deny(10, "policy-hosts")
		}
	}

	const credentialWarning = "This command can write injected credentials to files or send them elsewhere. Keep credential files out of agent context."
	if warnOnUnexpectedCommands {
		fmt.Fprintln(req.Stderr, "keyref: warning: a command differs from the local credential's expected commands.", credentialWarning)
	} else if warnOnSensitiveCommands {
		fmt.Fprintln(req.Stderr, "keyref: warning:", credentialWarning)
	}

	if argvHasPlaceholder {
		// §7.1: the local-visibility warning must accompany the argv
		// injection decision; it never names the secret.
		fmt.Fprintln(req.Stderr, "keyref: warning: secrets injected into process arguments are visible to other local users (ps, Activity Monitor)")
	}

	if req.DryRun {
		for _, spec := range req.FdRefs {
			if _, _, err := splitFdSpec(spec); err != nil {
				fmt.Fprintln(req.Stderr, "keyref:", err)
				return deny(10, "fd-spec")
			}
		}
		if len(req.FdRefs) > 0 && (req.FdRaw == (req.FdTemplate != "")) {
			fmt.Fprintln(req.Stderr, "keyref: --fd requires exactly one of --fd-raw or --fd-template")
			return deny(10, "fd-mode")
		}
		forwarded := make([]string, 0, len(baseEnv))
		for _, pair := range baseEnv {
			name, _, _ := strings.Cut(pair, "=")
			forwarded = append(forwarded, name)
		}
		sort.Strings(forwarded)
		injected := make([]string, 0, len(envPairs))
		for name := range envPairs {
			injected = append(injected, name)
		}
		sort.Strings(injected)
		kept := make(map[string]bool, len(forwarded))
		for _, name := range forwarded {
			kept[name] = true
		}
		scrubbedSet := map[string]bool{}
		for _, pair := range req.ParentEnv {
			name, _, ok := strings.Cut(pair, "=")
			if ok && name != "" && !kept[name] {
				scrubbedSet[name] = true
			}
		}
		scrubbed := make([]string, 0, len(scrubbedSet))
		for name := range scrubbedSet {
			scrubbed = append(scrubbed, name)
		}
		sort.Strings(scrubbed)
		fmt.Fprintf(req.Stdout, "command policy: allowed\nexecutable: %s\nrefs / redaction targets: %s\nenvironment forwarded: %s\nenvironment injected: %s\nenvironment scrubbed: %s\nvalidation: secret-dependent checks and approvals are not performed\n", resolved.First, strings.Join(outcome.Refs, ", "), strings.Join(forwarded, ", "), strings.Join(injected, ", "), strings.Join(scrubbed, ", "))
		return 0, outcome
	}

	// ---- policy passed: from here on, secret bytes are touched ----

	if req.OnPolicyPassed != nil {
		req.OnPolicyPassed(resolved)
	}

	// Resolve values lazily (rejected attempts above never decrypt).
	for _, ref := range outcome.Refs {
		rr := req.Refs[ref]
		if rr != nil && rr.Value != nil {
			continue
		}
		if req.ResolveValue == nil {
			if ref == req.SSHRef {
				return deny(exitcode.InjectionInvalid, "ssh-fields")
			}
			return deny(1, "internal")
		}
		pt, code, state := req.ResolveValue(ref)
		if pt == nil {
			if ref == req.SSHRef && (code == 0 || !validSSHRef(req.Refs[ref])) {
				return deny(exitcode.InjectionInvalid, "ssh-fields")
			}
			return deny(code, state)
		}
		if ref == req.SSHRef {
			rr = req.Refs[ref]
			if !validSSHRef(rr) {
				pt.Destroy()
				return deny(exitcode.InjectionInvalid, "ssh-fields")
			}
		}
		rr.Value = pt
	}

	if req.LoginRef != "" {
		login := req.Refs[req.LoginRef]
		if !validLoginLine(login.Username.Bytes()) || !validLoginLine(login.Value.Bytes()) {
			fmt.Fprintln(req.Stderr, "keyref: --stdin-login requires two nonempty UTF-8 fields of at most 1024 bytes without CR, LF or NUL")
			return deny(exitcode.InjectionInvalid, "login-fields")
		}
	}

	// fd payloads (render + validate before spawn, design.md §15). The
	// rendered template is a guarded buffer (design.md §12.2).
	var fdPayloads map[int][]byte
	var guardedPayloads []*memguard.LockedBuffer
	defer func() {
		for _, b := range guardedPayloads {
			b.Destroy()
		}
	}()
	fdPayloads = map[int][]byte{}
	for _, spec := range req.FdRefs {
		n, ref, err := splitFdSpec(spec)
		if err != nil {
			fmt.Fprintln(req.Stderr, "keyref:", err)
			return deny(10, "fd-spec")
		}
		rr, ok := req.Refs[ref]
		if !ok {
			fmt.Fprintf(req.Stderr, "keyref: unknown ref %q\n", ref)
			return deny(11, "unknown-ref")
		}
		if req.FdRaw {
			if req.FdTemplate != "" {
				fmt.Fprintln(req.Stderr, "keyref: --fd-raw and --fd-template are mutually exclusive")
				return deny(10, "fd-mode")
			}
			fdPayloads[n] = rr.Value.Bytes() // guarded, no copy
		} else {
			if req.FdTemplate == "" {
				fmt.Fprintln(req.Stderr, "keyref: --fd requires --fd-template or --fd-raw")
				return deny(10, "fd-mode")
			}
			rendered, rerr := RenderTemplate(req.FdTemplate, rr.Value.Bytes())
			if rerr != nil {
				fmt.Fprintln(req.Stderr, "keyref:", rerr)
				return deny(15, "fd-template")
			}
			if verr := ValidateHeaderValue(rendered.Bytes()); verr != nil {
				rendered.Destroy()
				fmt.Fprintln(req.Stderr, "keyref:", verr)
				return deny(15, "fd-template")
			}
			guardedPayloads = append(guardedPayloads, rendered)
			fdPayloads[n] = rendered.Bytes()
		}
	}

	// argv placeholder substitution (the double gate passed above).
	// argv strings are an execve boundary: one conversion per argument,
	// documented residual per design.md §12.2.
	argv := req.Argv
	if argvHasPlaceholder {
		argv, err = ReplaceArgvPlaceholders(req.Argv, func(ref string) ([]byte, error) {
			if rr, ok := req.Refs[ref]; ok && rr.Value != nil {
				return rr.Value.Bytes(), nil
			}
			return nil, fmt.Errorf("unknown ref %q", ref)
		})
		if err != nil {
			fmt.Fprintln(req.Stderr, "keyref:", err)
			return deny(11, "unknown-ref")
		}
	}

	// Child environment with injected secrets. Each entry is assembled
	// in guarded memory and converted exactly once at the os/exec
	// boundary (cmd.Env is []string; design.md §12.2 residual).
	childEnv := append([]string(nil), baseEnv...)
	injectedNames := make([]string, 0, len(envPairs))
	for name := range envPairs {
		injectedNames = append(injectedNames, name)
	}
	sort.Strings(injectedNames)
	for _, name := range injectedNames {
		entry := guardedEnvEntry(name, req.Refs[envPairs[name]].Value.Bytes())
		childEnv = append(childEnv, entry)
		entry = ""
	}

	// Redaction matchers over every secret in use (design.md §7.4). The
	// pty path redacts the single merged pty stream (stdoutRed); the
	// plain path redacts stdout and stderr separately.
	secrets := map[string][]byte{}
	for _, ref := range outcome.Refs {
		if rr, ok := req.Refs[ref]; ok && rr.Value != nil {
			secrets[ref] = rr.Value.Bytes()
			if rr.Username != nil {
				secrets[ref+".other"] = rr.Username.Bytes()
			}
		}
	}
	if req.SSHRef != "" {
		rr := req.Refs[req.SSHRef]
		if !validSSHRef(rr) || len(rr.Value.Bytes()) == 0 || len(rr.Value.Bytes()) > maxSSHSecret {
			return deny(exitcode.InjectionInvalid, "ssh-fields")
		}
		addSSHRedactionSecrets(secrets, req.SSHRef+"#value", rr.Value.Bytes())
		if rr.SSHPassphrase != nil {
			passphrase := rr.SSHPassphrase.Bytes()
			secrets[req.SSHRef+"#passphrase"] = passphrase
			addSSHRedactionSecrets(secrets, req.SSHRef+"#passphrase", passphrase)
		}
		env, cleanup, err := stageSSH(rr, req.SSHAskpassCommand)
		if err != nil {
			fmt.Fprintln(req.Stderr, "keyref:", err)
			if errors.Is(err, errSSHFields) {
				return deny(exitcode.InjectionInvalid, "ssh-fields")
			}
			return deny(exitcode.CannotStart, "ssh-staging")
		}
		defer cleanup()
		childEnv = append(childEnv, env...)
		for _, entry := range env {
			if token, ok := strings.CutPrefix(entry, "KEYREF_ASKPASS_TOKEN="); ok {
				secrets[req.SSHRef+"#token"] = []byte(token)
				defer clear(secrets[req.SSHRef+"#token"])
			}
		}
	}
	var replacement []byte
	if req.LoginRef != "" || req.SSHRef != "" {
		replacement = []byte("***")
	}
	stdoutRed := newRedactor(secrets, replacement)
	defer stdoutRed.Destroy()
	stdoutRed.Attach(req.Stdout)

	// fd staging: guarded bytes written to an unlinked file or a
	// Linux memfd (design.md §7.1: unlink immediately after write,
	// pass the still-open fd).
	var fdFiles []*os.File
	fdTempDir := ""
	defer func() {
		for _, f := range fdFiles {
			f.Close()
		}
		if fdTempDir != "" {
			os.RemoveAll(fdTempDir)
		}
	}()
	maxFd := 0
	for n := range fdPayloads {
		if n > maxFd {
			maxFd = n
		}
	}
	if len(fdPayloads) > 0 {
		fdTempDir, err = os.MkdirTemp("", "keyref-fd-")
		if err != nil {
			fmt.Fprintf(req.Stderr, "keyref: fd staging failed\n")
			return deny(18, "fd-staging")
		}
		if err = os.Chmod(fdTempDir, 0o700); err != nil {
			fmt.Fprintf(req.Stderr, "keyref: fd staging failed\n")
			return deny(18, "fd-staging")
		}
	}
	var extra []*os.File
	for i := 3; i <= maxFd; i++ {
		if payload, ok := fdPayloads[i]; ok {
			f, staged := stageFdFile(fdTempDir, i, payload)
			if !staged {
				fmt.Fprintf(req.Stderr, "keyref: fd staging failed\n")
				return deny(18, "fd-staging")
			}
			fdFiles = append(fdFiles, f)
			extra = append(extra, f)
			continue
		}
		fill, ferr := os.Open(os.DevNull)
		if ferr != nil {
			fmt.Fprintf(req.Stderr, "keyref: fd staging failed\n")
			return deny(18, "fd-staging")
		}
		fdFiles = append(fdFiles, fill)
		extra = append(extra, fill)
	}

	var cmd *osexec.Cmd
	stopLoginWatch := func() {}
	if req.LoginRef != "" {
		// Stay in the caller's group so a fixed launcher can cancel Keyref
		// and its child together, even when using SIGKILL.
		ctx, cancel := context.WithCancel(context.Background())
		cmd = osexec.CommandContext(ctx, resolved.First, argv[1:]...)
		cmd.WaitDelay = time.Second
		// Forward the signal keyref received to the child instead of the
		// default Cancel (= SIGKILL); WaitDelay escalates if the child
		// ignores it (issue #8).
		var loginSig atomic.Int32
		loginSigCh := make(chan os.Signal, 1)
		signal.Notify(loginSigCh, os.Interrupt, syscall.SIGTERM)
		loginDone := make(chan struct{})
		go func() {
			select {
			case s := <-loginSigCh:
				if sig, ok := s.(syscall.Signal); ok {
					loginSig.Store(int32(sig))
				} else {
					loginSig.Store(int32(syscall.SIGINT))
				}
				cancel()
			case <-loginDone:
			}
		}()
		cmd.Cancel = func() error {
			if cmd.Process == nil {
				return os.ErrProcessDone
			}
			sig := syscall.Signal(loginSig.Load())
			if sig == 0 {
				sig = syscall.SIGINT
			}
			return cmd.Process.Signal(sig)
		}
		stopLoginWatch = func() {
			signal.Stop(loginSigCh)
			close(loginDone)
		}
		login := req.Refs[req.LoginRef]
		cmd.Stdin = io.MultiReader(
			bytes.NewReader(login.Username.Bytes()), strings.NewReader("\n"),
			bytes.NewReader(login.Value.Bytes()), strings.NewReader("\n"),
		)
	} else {
		cmd = osexec.Command(resolved.First, argv[1:]...)
		// This group lets a redaction failure kill the whole tree.
		cmd.SysProcAttr = childSysProcAttr()
	}
	// Spawn exactly the file that was policy-checked (never a second
	// PATH lookup); the child still sees the caller's argv0.
	cmd.Args[0] = argv[0]
	if !stillResolvesTo(resolved) {
		fmt.Fprintln(req.Stderr, "keyref: command changed after policy check; refusing to start")
		return deny(exitcode.PolicyRejection, "command-changed")
	}
	cmd.Env = childEnv
	// Core dumps are disabled process-wide before the spawn and
	// inherited by the child (design.md §7.2, §7.5).
	DisableCoreDumps()

	if req.Pty {
		// The pty path owns its whole tail: the child gets the slave as
		// stdio inside a fresh session, raw output is matched by the
		// --reply patterns and redacted, and both directions are
		// brokered until the session ends (design.md §7.1).
		return runPtyChild(req, cmd, stdoutRed, secrets, extra, outcome, deny)
	}

	stderrRed := newRedactor(secrets, replacement)
	defer stderrRed.Destroy()
	// Record replacements even when the output sink or final flush fails.
	defer func() { outcome.Redactions = stdoutRed.Count() + stderrRed.Count() }()
	stderrRed.Attach(req.Stderr)
	cmd.ExtraFiles = extra
	cmd.Stdout = stdoutRed
	cmd.Stderr = stderrRed
	if req.StdinRef != "" {
		stdinPipe, perr := cmd.StdinPipe()
		if perr != nil {
			fmt.Fprintf(req.Stderr, "keyref: cannot set up stdin\n")
			return deny(18, "stdin-setup")
		}
		defer stdinPipe.Close()
		stdinDone := make(chan struct{})
		go func(ref string) {
			defer close(stdinDone)
			v := req.Refs[ref].Value.Bytes()
			_, _ = stdinPipe.Write(v)
			if len(v) == 0 || v[len(v)-1] != '\n' {
				_, _ = stdinPipe.Write([]byte("\n"))
			}
			_ = stdinPipe.Close()
		}(req.StdinRef)
		// The guarded value this goroutine reads is destroyed when Run
		// returns; wait for the write to finish first (review 2026-11:
		// the writer raced Value.Destroy). The child has already exited
		// here, so a blocked write fails promptly with EPIPE; the timeout
		// is only a backstop.
		defer func() {
			select {
			case <-stdinDone:
			case <-time.After(2 * time.Second):
			}
		}()
	}
	kill := func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			if cmd.SysProcAttr != nil && cmd.SysProcAttr.Setpgid {
				_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			}
		}
	}
	stdoutRed.OnFail = kill
	stderrRed.OnFail = kill

	// Register the signal handler BEFORE the spawn. A Ctrl-C that lands
	// in the child's first instants (the e2e interrupt test sends SIGINT
	// as soon as the child exists) must be queued in the buffered
	// channel and forwarded once the child has started — never kill
	// keyref itself, which is what happened when Notify came after
	// Start (the race showed up on Linux).
	var interrupted atomic.Int32
	const signalGrace = 2 * time.Second
	childExited := make(chan struct{})
	var sigCh chan os.Signal
	var stopSigs chan struct{}
	if req.LoginRef == "" {
		sigCh = make(chan os.Signal, 2)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
		stopSigs = make(chan struct{})
		defer func() {
			signal.Stop(sigCh)
			close(stopSigs)
		}()
	}

	if serr := cmd.Start(); serr != nil {
		fmt.Fprintf(req.Stderr, "keyref: cannot start child: %s\n", redactStartError(secrets, serr))
		return deny(18, "cannot-start")
	}

	// The child runs in its own process group, so the terminal's SIGINT
	// reaches only keyref. Forward the signal keyref received to the
	// child's group — not SIGKILL, children have cleanup to do — and
	// escalate to SIGKILL only after a grace period or on a second
	// signal (issue #8). Redaction failures still kill immediately:
	// there the output must stop at once. The login path forwards
	// through cmd.Cancel above.
	if req.LoginRef == "" {
		go func() {
			first := true
			for {
				select {
				case s := <-sigCh:
					sig, ok := s.(syscall.Signal)
					if !ok {
						sig = syscall.SIGINT
					}
					interrupted.CompareAndSwap(0, int32(128+int(sig)))
					if !first {
						kill()
						continue
					}
					first = false
					forwardSignal(cmd, sig)
					go func() {
						select {
						case <-time.After(signalGrace):
							select {
							case <-childExited:
							default:
								kill()
							}
						case <-stopSigs:
						}
					}()
				case <-stopSigs:
					return
				}
			}
		}()
	}

	werr := cmd.Wait()
	stopLoginWatch()
	close(childExited)

	// The child has run from here on: record its real exit status so an
	// audited redaction failure is not mistaken for "child never ran".
	outcome.ChildExit = childExitCode(werr)
	if stdoutRed.Failed() || stderrRed.Failed() {
		fmt.Fprintln(req.Stderr, "keyref: redaction failed; output discarded")
		return deny(14, "redaction")
	}
	if ferr := stdoutRed.Flush(); ferr != nil {
		kill()
		fmt.Fprintln(req.Stderr, "keyref: redaction failed; output discarded")
		return deny(14, "redaction")
	}
	if ferr := stderrRed.Flush(); ferr != nil {
		kill()
		fmt.Fprintln(req.Stderr, "keyref: redaction failed; output discarded")
		return deny(14, "redaction")
	}

	childExit := outcome.ChildExit
	if werr != nil && !isExitError(werr) {
		fmt.Fprintf(req.Stderr, "keyref: child wait failed: %v\n", werr)
		return deny(14, "wait")
	}

	outcome.PolicyState = "allow"
	if code := interrupted.Load(); code != 0 {
		fmt.Fprintln(req.Stderr, "keyref: interrupted; the child was terminated")
		return int(code), outcome
	}
	return childExit, outcome
}

// loginPreflight keeps both login fields on stdin. An unrelated environment
// or fd injection remains independent.
func loginPreflight(req *Request) string {
	if req.StdinRef != "" || req.Pty {
		return "--stdin-login cannot be combined with --stdin or --pty"
	}
	if _, _, ok := SplitRefField(req.LoginRef); ok {
		return "--stdin-login requires a base ref"
	}
	if strings.HasPrefix(req.LoginRef, MessageRefPrefix) {
		return "--stdin-login requires a synchronized item"
	}
	if len(req.Argv) == 0 || !filepath.IsAbs(req.Argv[0]) || HasArgvPlaceholder(req.Argv[:1]) {
		return "--stdin-login requires a literal absolute command path"
	}
	sameLogin := func(ref string) bool {
		base, _, _ := SplitRefField(ref)
		return base == req.LoginRef
	}
	for _, spec := range req.EnvRefs {
		if _, ref, err := splitEnvSpec(spec); err == nil && sameLogin(ref) {
			return "--stdin-login cannot also inject the login item through --env"
		}
	}
	for _, spec := range req.FdRefs {
		if _, ref, err := splitFdSpec(spec); err == nil && sameLogin(ref) {
			return "--stdin-login cannot also inject the login item through --fd"
		}
	}
	for _, ref := range ArgvPlaceholderRefs(req.Argv) {
		if sameLogin(ref) {
			return "--stdin-login cannot also inject the login item in argv"
		}
	}
	return ""
}

func validLoginLine(value []byte) bool {
	return len(value) > 0 && len(value) <= 1024 && utf8.Valid(value) && bytes.IndexAny(value, "\r\n\x00") == -1
}

func (o *Outcome) addRef(ref string) {
	for _, r := range o.Refs {
		if r == ref {
			return
		}
	}
	o.Refs = append(o.Refs, ref)
	sort.Strings(o.Refs)
}

// guardedEnvEntry assembles NAME=value inside guarded memory and
// returns the single string os/exec requires. The returned string is
// the one unavoidable heap copy at the execve boundary (cmd.Env is
// []string); the secret is never heap-concatenated (design.md §12.2).
func guardedEnvEntry(name string, value []byte) string {
	total := len(name) + 1 + len(value)
	buf := memguard.NewBuffer(total)
	if !buf.IsAlive() {
		// Guarded allocation failed: assemble once in a plain buffer
		// (a single conversion, still no heap string concat of the
		// secret) — a missing env entry would break the exec.
		b := make([]byte, 0, total)
		b = append(b, name...)
		b = append(b, '=')
		b = append(b, value...)
		return string(b)
	}
	b := buf.Bytes()
	copy(b, name)
	b[len(name)] = '='
	copy(b[len(name)+1:], value)
	s := string(b)
	buf.Destroy()
	return s
}

func isPolicyErr(err error) bool {
	var pe *PolicyError
	return errors.As(err, &pe)
}

// isStartErr reports a safe-to-start failure (exit 18 class).
func isStartErr(err error) bool {
	var se *StartError
	return errors.As(err, &se)
}

func splitEnvSpec(spec string) (name, ref string, err error) {
	i := strings.IndexByte(spec, '=')
	if i <= 0 {
		return "", "", fmt.Errorf("--env expects NAME=REF")
	}
	return spec[:i], spec[i+1:], nil
}

func splitFdSpec(spec string) (fd int, ref string, err error) {
	i := strings.IndexByte(spec, '=')
	if i <= 0 {
		return 0, "", fmt.Errorf("--fd expects N=REF")
	}
	n, convErr := strconv.Atoi(spec[:i])
	if convErr != nil || n < 3 {
		return 0, "", fmt.Errorf("--fd expects a descriptor number >= 3")
	}
	return n, spec[i+1:], nil
}

// CollectRefs returns every ref a Request's injection specs name, in
// first-mention order. A caller that resolves refs itself — a local
// source, which has no synced item metas — uses this to populate Refs
// before calling Run. Malformed specs are skipped here: Run rejects them
// itself with the proper exit code, and pre-filling a ref from a spec
// that will be rejected would only widen what gets decrypted.
func CollectRefs(req *Request) []string {
	seen := map[string]bool{}
	var out []string
	add := func(ref string) {
		if ref == "" || seen[ref] {
			return
		}
		seen[ref] = true
		out = append(out, ref)
	}
	for _, spec := range req.EnvRefs {
		if _, ref, err := splitEnvSpec(spec); err == nil {
			add(ref)
		}
	}
	for _, spec := range req.FdRefs {
		if _, ref, err := splitFdSpec(spec); err == nil {
			add(ref)
		}
	}
	add(req.StdinRef)
	add(req.LoginRef)
	add(req.SSHRef)
	for _, rp := range req.Replies {
		add(rp.Ref)
	}
	if HasArgvPlaceholder(req.Argv) {
		for _, ref := range ArgvPlaceholderRefs(req.Argv) {
			add(ref)
		}
	}
	return out
}

// childExitCode maps a cmd.Wait error to the exit status keyref
// reports: 128+signal for a signalled child, the exit code otherwise,
// 0 for a clean exit.
func childExitCode(werr error) int {
	if werr == nil {
		return 0
	}
	var ee *osexec.ExitError
	if !errors.As(werr, &ee) {
		return 0
	}
	if status, ok := ee.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		return 128 + int(status.Signal())
	}
	return ee.ExitCode()
}

func isExitError(err error) bool {
	var ee *osexec.ExitError
	return errors.As(err, &ee)
}

// stillResolvesTo re-checks, immediately before Start, that the
// PATH-resolved first-hop path still resolves to the real file that
// ResolveCommand policy-checked.
func stillResolvesTo(rc *ResolvedCommand) bool {
	real, err := filepath.EvalSymlinks(rc.First)
	return err == nil && real == rc.FirstReal
}

// redactStartError renders a cmd.Start error with every secret value
// redacted, so a start failure can never echo a secret.
func redactStartError(secrets map[string][]byte, err error) string {
	var buf bytes.Buffer
	r := newRedactor(secrets, nil)
	defer r.Destroy()
	r.Attach(&buf)
	_, _ = r.Write([]byte(err.Error()))
	if r.Flush() != nil {
		return "start failed"
	}
	return buf.String()
}
