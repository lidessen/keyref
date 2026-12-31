package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"time"

	"github.com/lidessen/keyref/cli/internal/approval"
	"github.com/lidessen/keyref/cli/internal/cache"
	"github.com/lidessen/keyref/cli/internal/config"
	"github.com/lidessen/keyref/cli/internal/device"
	"github.com/lidessen/keyref/cli/internal/meta"
	"github.com/lidessen/keyref/cli/internal/source"
	"github.com/lidessen/keyref/lib/exec"
	"github.com/lidessen/keyref/lib/local"
	"github.com/lidessen/keyref/lib/secret"
)

// `keyref mcp` serves the vault over stdio as an MCP-compatible JSON-RPC
// 2.0 server (design.md §7.8, §13 Phase 2, §17.5). The tool surface is
// list / get / exec (plus generate on local vaults) and the exec tool is
// semantically identical to `keyref exec`: the same runExecCore performs the
// policy checks, the spawn, the injection and the redaction. The source is
// selected once at startup and never changes for the session. Tool arguments
// carry refs — never secret values — and every result returns redacted output
// plus an exit code; tool-level failures are results with isError, never panics
// and never writes to the process stderr an MCP client cannot see.

// mcpProtocolVersion is the MCP protocol version this server speaks.
const mcpProtocolVersion = "2024-11-05"

// mcpRequest is one newline-delimited JSON-RPC message from the client.
type mcpRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// mcpResponse is one message back to the client. Exactly one of result
// and error is set. JSONRPC is filled by reply() — every response MUST
// carry "jsonrpc":"2.0" (JSON-RPC 2.0 §6.1; strict MCP clients reject
// messages without it).
type mcpResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *mcpError       `json:"error,omitempty"`
}

// reply builds a successful response for the given request id.
func reply(id json.RawMessage, result any) *mcpResponse {
	return &mcpResponse{JSONRPC: "2.0", ID: id, Result: result}
}

// replyError builds an error response for the given request id.
func replyError(id json.RawMessage, rpcErr *mcpError) *mcpResponse {
	return &mcpResponse{JSONRPC: "2.0", ID: id, Error: rpcErr}
}

// mcpError is a JSON-RPC error object.
type mcpError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// JSON-RPC error codes used here.
const (
	errParse      = -32700
	errInvalidReq = -32600
	errNotFound   = -32601
)

type mcpTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
}

const refNotSecret = "Pass keyref refs (e.g. \"openai-prod\"); NEVER pass secret values, keys or tokens — keyref resolves refs against the vault itself."

const mcpCredentialTypes = "Credential types include secret (a single API key, token, or secret), login (username and password stored as one item), ssh (an SSH private key or password stored with its connection metadata), and passkey (a local-only WebAuthn passkey whose private key never leaves the vault)."
const mcpDiscovery = "Discover entries with list before calling exec. Optionally filter by type or url."
const mcpInjection = "For a login item, use REF.username and REF.password individually in env or stdin_ref, or use {{keyref:REF.username}} and {{keyref:REF.password}} in argv (requires allow_argv and item policy). For a local SSH item, pass ssh_ref to use an ephemeral ssh-agent or askpass broker."

func mcpTools(kind source.Kind) []mcpTool {
	tools := []mcpTool{
		{
			Name: "list",
			Description: "List the items of the selected vault with masked metadata and any expected consumer commands for local items. " +
				mcpCredentialTypes + " " + mcpDiscovery + " " + refNotSecret,
			InputSchema: json.RawMessage(`{"type":"object","properties":{"type":{"type":"string","enum":["secret","login","ssh","passkey"],"description":"filter by credential type"},"url":{"type":"string","description":"filter by URL or hostname"}},"additionalProperties":false}`),
		},
		{
			Name: "get",
			Description: "Show one item's masked metadata by ref, including any expected consumer commands for a local item. " +
				refNotSecret,
			InputSchema: json.RawMessage(`{"type":"object","properties":{"ref":{"type":"string","description":"the item ref, e.g. openai-prod"}},"required":["ref"],"additionalProperties":false}`),
		},
		{
			Name: "exec",
			Description: "Run a command with credentials injected. Bind env variables to refs, pass a ref via stdin_ref, or use {{keyref:REF}} in argv with allow_argv and item policy. " +
				mcpDiscovery + " " + mcpInjection + " " +
				"Child stdout/stderr are returned REDACTED together with the exit code. " +
				refNotSecret,
			InputSchema: json.RawMessage(`{"type":"object","properties":{` +
				`"argv":{"type":"array","items":{"type":"string"},"description":"command and arguments; may contain {{keyref:REF}} placeholders"},` +
				`"env":{"type":"object","additionalProperties":{"type":"string"},"description":"environment variable name to item ref or login field selector"},` +
				`"stdin_ref":{"type":"string","description":"item ref or login field selector written to the child's stdin"},` +
				`"ssh_ref":{"type":"string","description":"local SSH credential ref injected via an ephemeral agent or askpass without exposing the secret"},` +
				`"allow_argv":{"type":"boolean","description":"allow {{keyref:REF}} placeholders in argv (also needs the item's allowArgv policy)"},` +
				`"timeout":{"type":"number","description":"approval wait timeout in seconds (approval items, default 120)"}` +
				`},"required":["argv"],"additionalProperties":false}`),
		},
	}
	if kind == source.KindLocal {
		tools = append(tools, mcpTool{
			Name: "generate",
			Description: "Generate a random strong password and store it directly in the local vault without returning plaintext, mask, or length. " +
				"Fails if the ref already exists (never overwrites). " + refNotSecret,
			InputSchema: json.RawMessage(`{"type":"object","properties":{` +
				`"ref":{"type":"string","description":"the new item ref, e.g. db-admin-password"},` +
				`"type":{"type":"string","enum":["secret","login"],"description":"credential type (default: secret)"},` +
				`"username":{"type":"string","description":"username (required when type is login, forbidden when type is secret)"},` +
				`"url":{"type":"string","description":"optional URL (login items only)"},` +
				`"description":{"type":"string","description":"description stored in entry metadata"},` +
				`"length":{"type":"integer","minimum":8,"maximum":128,"description":"password length (default: 16, range: 8..128)"},` +
				`"charset":{"type":"string","enum":["full","alnum"],"description":"character set (default: full)"}` +
				`},"required":["ref"],"additionalProperties":false}`),
		})
	}
	return tools
}

// mcpServer holds one MCP session: the data directory and the source
// selected at startup (design §17.5 — the source never changes for the
// session), plus the lazily initialized sync store and identity.
type mcpServer struct {
	p    config.Paths
	spec source.Spec
	st   *cache.Store
	id   *device.Identity
	init bool
}

// serveMCP reads newline-delimited JSON-RPC from in and writes responses
// to out for the source that the command resolved at startup. It returns
// when the input ends, releasing everything the session holds.
func serveMCP(in io.Reader, out io.Writer, p config.Paths, spec source.Spec) {
	srv := &mcpServer{p: p, spec: spec}
	defer srv.close()
	srv.serve(in, out)
}

// serve is the session loop. Every tool call is recovered: a panic
// becomes an error result, never a crash.
func (s *mcpServer) serve(in io.Reader, out io.Writer) {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64*1024), 4<<20)
	w := bufio.NewWriter(out)
	defer w.Flush()
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		resp := s.handle(line)
		if resp == nil {
			continue // notification: no response
		}
		b, err := json.Marshal(resp)
		if err != nil {
			b = []byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"internal encode failure"}}`)
		}
		w.Write(b)
		w.WriteByte('\n')
		w.Flush()
	}
}

// close releases what the session opened. The local vault is opened and
// closed per tool call; only the sync cache outlives one call.
func (s *mcpServer) close() {
	if s.st != nil {
		_ = s.st.Close()
		s.st = nil
	}
}

// handle decodes and dispatches one request line.
func (s *mcpServer) handle(line []byte) *mcpResponse {
	var req mcpRequest
	if err := json.Unmarshal(line, &req); err != nil {
		return replyError(json.RawMessage("null"), &mcpError{Code: errParse, Message: "parse error"})
	}
	if req.JSONRPC != "2.0" || req.Method == "" {
		return replyError(req.ID, &mcpError{Code: errInvalidReq, Message: "invalid request"})
	}
	if len(req.ID) == 0 {
		// Notification (e.g. notifications/initialized): acknowledge by
		// silence.
		return nil
	}
	result, rpcErr := s.dispatch(req.Method, req.Params)
	if rpcErr != nil {
		return replyError(req.ID, rpcErr)
	}
	return reply(req.ID, result)
}

// dispatch routes one method. Tool-level failures never reach here as
// errors: they become results with isError and an exit code.
func (s *mcpServer) dispatch(method string, params json.RawMessage) (any, *mcpError) {
	switch method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(params, &p)
		protoVersion := p.ProtocolVersion
		if protoVersion == "" {
			protoVersion = mcpProtocolVersion
		}
		return map[string]any{
			"protocolVersion": protoVersion,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "keyref", "version": version},
			"instructions":    refNotSecret + " " + mcpCredentialTypes + " " + mcpDiscovery + " " + mcpInjection,
		}, nil
	case "notifications/initialized", "initialized":
		return nil, &mcpError{Code: errInvalidReq, Message: "notifications must not carry an id"}
	case "ping":
		return map[string]any{}, nil
	case "tools/list":
		return map[string]any{"tools": mcpTools(s.spec.Kind)}, nil
	case "tools/call":
		return s.toolsCall(params)
	default:
		return nil, &mcpError{Code: errNotFound, Message: "method not found: " + method}
	}
}

// mcpCallResult is the tools/call result shape.
type mcpCallResult struct {
	Content []mcpContent `json:"content"`
	IsError bool         `json:"isError,omitempty"`
}

type mcpContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// textResult wraps one text payload as a result.
func textResult(text string, isError bool) mcpCallResult {
	return mcpCallResult{
		Content: []mcpContent{{Type: "text", Text: text}},
		IsError: isError,
	}
}

type mcpToolError struct {
	ExitCode int    `json:"exit_code"`
	Message  string `json:"message"`
}

func mcpErrorResult(code int, message string) mcpCallResult {
	data, err := marshalJSON(mcpToolError{ExitCode: code, Message: message})
	if err != nil {
		data = []byte(fmt.Sprintf(`{"exit_code":%d,"message":"internal encode failure"}`, code))
	}
	return textResult(string(data), true)
}

type mcpExecResult struct {
	ExitCode int    `json:"exit_code"`
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
}

// mcpExecArgs is the exec tool's argument object, mirroring the CLI
// flags of `keyref exec` (design.md §7.8 semantic isomorphism).
type mcpExecArgs struct {
	Argv      []string          `json:"argv"`
	Env       map[string]string `json:"env"`
	SSHRef    string            `json:"ssh_ref"`
	StdinRef  string            `json:"stdin_ref"`
	AllowArgv bool              `json:"allow_argv"`
	Timeout   float64           `json:"timeout"`
}

// toolsCall executes one tools/call. Every failure path returns a
// result carrying the mapped CLI exit code; a panic in the shared core
// is recovered into the same shape.
func (s *mcpServer) toolsCall(params json.RawMessage) (result any, rpcErr *mcpError) {
	defer func() {
		if rec := recover(); rec != nil {
			result = mcpErrorResult(1, fmt.Sprintf("keyref: internal error: %v", rec))
			rpcErr = nil
		}
	}()
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	dec := json.NewDecoder(bytes.NewReader(params))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return mcpErrorResult(2, "keyref: invalid tools/call arguments: "+err.Error()), nil
	}
	switch p.Name {
	case "list":
		return s.toolList(p.Arguments)
	case "get":
		return s.toolGet(p.Arguments)
	case "exec":
		return s.toolExec(p.Arguments)
	case "generate":
		return s.toolGenerate(p.Arguments)
	default:
		available := "list, get, exec"
		if s.spec.Kind == source.KindLocal {
			available = "list, get, exec, generate"
		}
		return mcpErrorResult(2, fmt.Sprintf("keyref: unknown tool %q (available: %s)", p.Name, available)), nil
	}
}

// errMCPNotPaired is what a tool call reports for a data directory with
// no paired vault when the session's source is the paired one. It must
// not grow a cache.sqlite for a local-only installation (issue #7).
var errMCPNotPaired = errors.New("not paired; run keyref pair first")

// ensureInit lazily opens the paired cache and loads the device identity
// strictly read-only once per MCP session. It never creates the cache
// file, keyring directories, or device keys.
func (s *mcpServer) ensureInit() error {
	if s.init {
		return nil
	}
	st, err := cache.OpenReadOnly(s.p.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return errMCPNotPaired
	}
	if err != nil {
		return err
	}
	ks, err := secretStoreReadOnlyOrError()
	if err != nil {
		_ = st.Close()
		return err
	}
	id, err := device.Load(ks)
	if err != nil {
		_ = st.Close()
		return err
	}
	s.st = st
	s.id = id
	s.init = true
	return nil
}

// toolList mirrors `keyref list --json` for the session's
// source: the same meta layer on both backends, never a secret.
func (s *mcpServer) toolList(args json.RawMessage) (any, *mcpError) {
	var filter listFilter
	if len(args) > 0 {
		dec := json.NewDecoder(bytes.NewReader(args))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&filter); err != nil {
			return mcpErrorResult(2, "keyref: invalid list arguments: "+err.Error()), nil
		}
	}
	if err := filter.validate(); err != nil {
		return mcpErrorResult(2, "keyref: "+err.Error()), nil
	}
	if s.spec.Kind == source.KindLocal {
		return s.toolListLocal(filter)
	}
	if err := s.ensureInit(); err != nil {
		return mcpErrorResult(1, "keyref: "+err.Error()), nil
	}
	if locked(s.p) {
		return mcpErrorResult(12, "keyref: session is locked; run keyref unlock"), nil
	}
	entries, err := meta.Items(s.st, s.id, s.spec.Name)
	if err != nil {
		return mcpErrorResult(1, "keyref: "+err.Error()), nil
	}
	return metadataToolResult(encodeEntries(filterEntries(entries, filter)))
}

// toolListLocal lists a local source's encrypted meta. The vault is
// opened and closed per tool call, so `keyref lock` takes effect inside
// a running session and the master key is fetched only while needed.
func (s *mcpServer) toolListLocal(filter listFilter) (any, *mcpError) {
	vault, err := openLocalReadOnly(s.p, s.spec)
	if err != nil {
		return localToolError(err), nil
	}
	defer vault.Close()
	entries, err := readLocalEntries(vault, s.spec.Name)
	if err != nil {
		return mcpErrorResult(1, "keyref: "+err.Error()), nil
	}
	return metadataToolResult(encodeEntries(filterEntries(entries, filter)))
}

func metadataToolResult(data []byte, err error) (any, *mcpError) {
	if err != nil {
		return mcpErrorResult(1, "keyref: "+err.Error()), nil
	}
	return textResult(string(data)+"\n", false), nil
}

// localToolError maps an openLocal failure onto a tool result: the same
// message the CLI prints, with a locked session reported as exit 12
// (design §17.8) — never as a message on the process stderr.
func localToolError(err error) mcpCallResult {
	return mcpErrorResult(localOpenCode(err), fmt.Sprintf("keyref: %v", err))
}

// toolGet mirrors `keyref get <ref> --json`.
func (s *mcpServer) toolGet(args json.RawMessage) (any, *mcpError) {
	var p struct {
		Ref string `json:"ref"`
	}
	dec := json.NewDecoder(bytes.NewReader(args))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil || p.Ref == "" {
		return mcpErrorResult(2, `keyref: get requires {"ref": "..."}`), nil
	}
	if s.spec.Kind == source.KindLocal {
		return s.toolGetLocal(p.Ref)
	}
	if err := s.ensureInit(); err != nil {
		return mcpErrorResult(1, "keyref: "+err.Error()), nil
	}
	if locked(s.p) {
		return mcpErrorResult(12, "keyref: session is locked; run keyref unlock"), nil
	}
	e, err := meta.Lookup(s.st, s.id, s.spec.Name, p.Ref)
	if errors.Is(err, meta.ErrUnknownRef) || errors.Is(err, meta.ErrNoViewGrant) {
		return mcpErrorResult(11, fmt.Sprintf("keyref: unknown ref %q", p.Ref)), nil
	}
	if err != nil {
		return mcpErrorResult(1, "keyref: "+err.Error()), nil
	}
	return metadataToolResult(encodeEntry(e))
}

// toolGetLocal reads one local row's encrypted meta. Like the CLI it
// never decrypts the secret, and there is no reveal path at all.
func (s *mcpServer) toolGetLocal(ref string) (any, *mcpError) {
	vault, err := openLocalReadOnly(s.p, s.spec)
	if err != nil {
		return localToolError(err), nil
	}
	defer vault.Close()
	m, err := vault.Stat(context.Background(), ref)
	if errors.Is(err, local.ErrNotFound) {
		return mcpErrorResult(11, fmt.Sprintf("keyref: unknown ref %q", ref)), nil
	}
	if err != nil {
		return mcpErrorResult(1, fmt.Sprintf("keyref: could not read %q: %v", ref, err)), nil
	}
	e, err := localEntry(*m, s.spec.Name)
	if err != nil {
		return mcpErrorResult(1, "keyref: "+err.Error()), nil
	}
	return metadataToolResult(encodeEntry(&e))
}

// toolExec mirrors `keyref exec`: the shared runExecCore performs the
// policy checks, the approval flow, the spawn and the redaction; the
// MCP result carries compact JSON with exit_code, stdout, and stderr.
func (s *mcpServer) toolExec(args json.RawMessage) (any, *mcpError) {
	var a mcpExecArgs
	dec := json.NewDecoder(bytes.NewReader(args))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return mcpErrorResult(2, "keyref: invalid exec arguments: "+err.Error()), nil
	}
	if len(a.Argv) == 0 {
		return mcpErrorResult(2, "keyref: exec requires a non-empty argv"), nil
	}
	// Sorted, so a request with two invalid entries reports the same
	// error every time (issue #3).
	names := make([]string, 0, len(a.Env))
	for name := range a.Env {
		names = append(names, name)
	}
	sort.Strings(names)
	envs := make([]string, 0, len(names))
	for _, name := range names {
		envs = append(envs, name+"="+a.Env[name])
	}
	timeout := approvalTimeoutFromSeconds(a.Timeout)
	var out, errBuf bytes.Buffer
	code := runExecCore(execOptions{
		EnvRefs:   envs,
		StdinRef:  a.StdinRef,
		SSHRef:    a.SSHRef,
		AllowArgv: a.AllowArgv,
		Argv:      a.Argv,
		Timeout:   timeout,
		// The session's source is pinned at startup (design §17.5): the
		// resolved spec, including its path, decides which vault this
		// session reads for the rest of its life, so a mid-session
		// change to sources.json cannot move it to another vault.
		Paths:  &s.p,
		Spec:   &s.spec,
		Stdout: &out,
		Stderr: &errBuf,
	})
	data, err := marshalJSON(mcpExecResult{
		ExitCode: code,
		Stdout:   out.String(),
		Stderr:   errBuf.String(),
	})
	if err != nil {
		return mcpErrorResult(1, "keyref: "+err.Error()), nil
	}
	return textResult(string(data), code != 0), nil
}

// mcpGenerateArgs is the generate tool's argument object. Policy flags and
// vault selection are deliberately absent from the MCP surface.
type mcpGenerateArgs struct {
	Ref         string  `json:"ref"`
	Type        *string `json:"type"`
	Username    *string `json:"username"`
	URL         *string `json:"url"`
	Description *string `json:"description"`
	Length      *int    `json:"length"`
	Charset     *string `json:"charset"`
}

// toolGenerate generates a strong random password and stores it atomically
// (create-only, opaque mask "***") in a local vault. It rejects non-local
// sessions and never returns plaintext, mask, or length.
func (s *mcpServer) toolGenerate(args json.RawMessage) (any, *mcpError) {
	if err := s.spec.CheckOperation("generate"); err != nil {
		return mcpErrorResult(2, "keyref: "+err.Error()), nil
	}
	var a mcpGenerateArgs
	if len(args) == 0 {
		return mcpErrorResult(2, `keyref: generate requires {"ref": "..."}`), nil
	}
	dec := json.NewDecoder(bytes.NewReader(args))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return mcpErrorResult(2, "keyref: invalid generate arguments: "+err.Error()), nil
	}
	if a.Ref == "" {
		return mcpErrorResult(2, `keyref: generate requires {"ref": "..."}`), nil
	}
	req := generateRequest{
		Ref:      a.Ref,
		Type:     "secret",
		Username: a.Username,
		Length:   secret.DefaultPasswordLength,
		Charset:  secret.CharsetFull,
	}
	if a.Type != nil {
		req.Type = *a.Type
	}
	if a.URL != nil {
		req.URL = *a.URL
	}
	if a.Description != nil {
		req.Description = *a.Description
	}
	if a.Length != nil {
		req.Length = *a.Length
	}
	if a.Charset != nil {
		req.Charset = *a.Charset
	}
	if code, err := generateLocalEntry(s.p, s.spec, req); err != nil {
		return mcpErrorResult(code, "keyref: "+err.Error()), nil
	}
	data, err := marshalJSON(writeReceipt{Action: "generate", Vault: s.spec.Name, Ref: req.Ref})
	if err != nil {
		return mcpErrorResult(1, "keyref: "+err.Error()), nil
	}
	return textResult(string(data), false), nil
}

// approvalTimeoutFromSeconds maps the exec tool's timeout (seconds) to
// a duration, clamped to the server's 120-second window (protocol
// §6.19: expires_at − now ≤ 120000); 0 means the default.
func approvalTimeoutFromSeconds(secs float64) time.Duration {
	if secs <= 0 {
		return approval.DefaultTimeout
	}
	if secs > 120 {
		secs = 120
	}
	return time.Duration(secs * float64(time.Second))
}

// cmdMCP is the `keyref mcp` entry point. stdout is the JSON-RPC
// channel; the CLI's own notices stay on stderr. The source is selected
// here, once, by the same order as every data command (design §17.3):
// --vault, KEYREF_VAULT, the configured default, then `local`. It is
// fixed for the whole session (§17.5).
func cmdMCP(args []string) int {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	sourceName := fs.String("vault", "", "vault to serve")
	doc := commandHelp{
		args:    "[--vault NAME]",
		summary: "Serve list, get, exec (and generate on local vaults) over stdio as an MCP JSON-RPC server. The selected vault stays fixed for the session. Pass refs only.",
		groups: []flagGroup{
			{"Vault", []string{"vault NAME"}},
		},
		examples: []string{
			"keyref mcp --vault local",
		},
	}
	if handleHelp(fs, doc, args) {
		return 0
	}
	rest, err := parseArgs(fs, args)
	if err != nil {
		return parseError("mcp", err)
	}
	if len(rest) != 0 {
		return usageError("mcp", "unexpected argument %q", rest[0])
	}
	p, err := config.Locate()
	if err != nil {
		return fatalf(1, "%v", err)
	}
	spec, err := source.Resolve(p, *sourceName)
	if err != nil {
		return fatalf(1, "%v", err)
	}
	if err := spec.CheckOperation("mcp"); err != nil {
		return usageError("mcp", "%v", err)
	}
	exec.DisableCoreDumps()
	serveMCP(os.Stdin, os.Stdout, p, spec)
	return 0
}
