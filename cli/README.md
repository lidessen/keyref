# cli

The command line for AI agents. The binary is called `keyref`.

Run `keyref help COMMAND...` (for example, `keyref help vault add`) or append `--help` to a command for grouped flags and examples. The [Keyref Agent Skill](../skills/keyref/SKILL.md) covers choosing a credential type, finding refs, and injecting credentials with the CLI or MCP.

Keyref supports offline local vaults, a GitHub account vault, and the frozen paired owner vault.

On the paired vault the stdout never contains secret plaintext. `keyref get --reveal` is local-only and requires confirmation on the controlling terminal.

See the "reference syntax", "exec" and "CLI" sections of [docs/design.md](../docs/design.md) for the design, and [docs/protocol.md](../docs/protocol.md) for the wire format.

Commands (design §12.2 and §17, implemented):

| Command | Purpose |
| --- | --- |
| `keyref init` | Create the local vault; the master key goes to the OS keyring |
| `keyref set <ref>` | Store a secret read from stdin (`--raw` keeps every byte) in the selected writable vault |
| `keyref generate <ref>` | Generate a random strong password and store it directly in a local vault (create-only, opaque mask `***`, never outputs plaintext/mask/length) |
| `keyref import-env --file PATH --map NAME=REF` | Import explicitly selected assignments into a local vault |
| `keyref get <ref>` | Masked metadata as text or JSON. The `--reveal` mode is local-only, requires terminal confirmation, and writes raw bytes |
| `keyref rename <old-ref> <new-ref> [--vault NAME]` | Change an entry's ref within one local vault |
| `keyref push [--all] [--from NAME] [--overwrite] [--dry-run] [REF...]` | Copy local entries to the signed-in remote vault |
| `keyref pull [--all] [--to NAME] [--overwrite] [--dry-run] [REF...]` | Copy remote entries into a local vault |
| `keyref delete <ref>` | Delete an entry from a local or remote vault |
| `keyref doctor [--vault NAME]` | Diagnose the selected vault without changing it |
| `keyref list` | Names, refs, masks and vault names in the effective vault; `--all` lists every available vault |
| `keyref exec -- ...` | Inject secrets into a child process, redact stdout/stderr; supports `--env`, `--stdin`, `--stdin-login`, `--fd`, `--pty`/`--reply` |
| `keyref vault list\|default\|add\|remove` | Show or configure vaults |
| `keyref pair` | Generate a device key, show a QR code in the terminal, pair with the owner vault (owner app deferred; path frozen) |
| `keyref session` | Establish or renew a server session (challenge for a token, protocol §6.7) |
| `keyref status [--vault NAME] [--all]` | Report the selected vault, or use `--all` to report every configured vault. Local status shows the vault file, key source, and lock flag. Sync status shows pairing, session, and grant lifetime. Remote status shows the origin and session state. |
| `keyref lock` / `keyref unlock` | Set or clear the lock flag (`<data dir>/locked`); while set, no unwrap path runs |
| `keyref update [--check]` | Check for or install the latest stable CLI release from GitHub, using its SHA-256 manifest |
| `keyref --version` | Print the CLI version; the MCP `serverInfo.version` is the same value |
| `keyref sync` | Pull the ciphertext within the granted scope |
| `keyref server` | View or set the sync server URL |
| `keyref mcp [--vault NAME]` | JSON-RPC 2.0 (MCP) over stdio: tools are `list` / `get` / `exec`, plus `generate` on local vaults, with a single vault (design §7.8). The selected local or sync vault is fixed for the session. Remote vaults are unavailable through MCP (design §17.5) |

On the paired vault there is no `reveal`, no `export` and no `--print`; the JSON of `get` has no `value` field.

### Vault selection and output

Vault selection follows `--vault NAME`, `KEYREF_VAULT`, the saved default, legacy paired detection, then the built-in `local` vault. Legacy paired detection selects `sync` in memory.

By default, `keyref list` queries only the effective default vault. `keyref list --all` discovers across initialized local vaults, the signed-in account vault, and the paired vault if present, and is mutually exclusive with `--vault`. Under `--all`, if the configured account vault is signed out or its session has expired, listing shows the other available vaults and prints a warning to stderr. An explicit query of an unavailable remote vault fails, as does `--all` when there are no available vaults. Output identifies each vault, including when a ref appears in multiple vaults. `keyref list --vault NAME` selects one vault. Use `--type secret|login|ssh` to match a credential type and `--url github.com` (or a full URL) to match a hostname. Hostnames are case-insensitive; a filter with a port requires that port, while a filter without one matches any port. Both filters can be combined and work with `--json`. The MCP `list` tool accepts the same optional `type` and `url` filters. For SSH entries the filter can also match the stored host and port.

`keyref set REF` honors an explicit vault or saved default. Without either, it uses the sole available writable vault, and requires a selection when several are available.

Commands with `--json` emit compact JSON with snake_case keys for metadata, status, and receipts. Check command help for support. Interactive flows such as `remote login` and streaming `exec` have their own output contracts.

Read-only CLI operations such as `list`, masked `get`, `status`, `doctor`, `vault list`, and dry runs make no local state writes. They leave configuration, keyring state, and SQLite files unchanged, including on uninitialized or older data directories.

MCP returns compact JSON in the text content of tool results. An `exec` result contains `exit_code`, `stdout`, and `stderr` with captured output redacted. Tool errors can return `exit_code` and `message`.

| Vault | Kind | Notes |
| --- | --- | --- |
| `local` | local | The standalone offline vault at `<data dir>/local.db`. Read and write |
| `remote` | remote | The account vault for the current server. Read and write after `keyref remote login` |
| `sync` | sync | The paired owner vault. Read only: the CLI may never create, edit or delete an item (design §2.1); frozen while the owner app is deferred |

`keyref vault list` shows the configured vaults and effective default. `keyref vault default [NAME]` shows or sets the default. `keyref vault add NAME [--path /absolute/vault.db]` registers another local vault. Initialize it with `keyref init --vault NAME`; `keyref vault remove NAME` drops it from the configuration and leaves its file alone. A local vault's directory must be private (mode 0700) — keyref refuses to create or open one otherwise.

`keyref pair` makes `sync` the default vault, which is what the commands did before vaults existed; `keyref vault default local` switches back.

### Local vaults

```sh
keyref init                                   # create the local vault
keyref set my-ref < /path/to/secret-input     # store a secret, read from stdin
keyref generate db-pass                       # generate and store a strong password (local only, create-only)
keyref generate app-login --type login --username admin --url https://example.com --length 24 --charset alnum
keyref set my-ref --description "docs proxy" < key
keyref get my-ref                             # ref, name, description, type, mask
keyref get my-ref --reveal                    # the raw bytes, nothing else
keyref rename my-ref new-ref --vault local
keyref exec --env TOKEN=new-ref -- /absolute/path/to/consumer
keyref delete new-ref
```

The master key is 32 random bytes. `keyref init` generates one and stores it in the OS keyring (macOS Keychain, Linux Secret Service); `KEYREF_LOCAL_MASTER` overrides it for headless use, carrying the same key as the standard base64 encoding of 32 bytes. An environment-provided key is used as-is and never copied into the keyring. Losing the key means losing the vault — keyref cannot recover or regenerate it.

`set` reads 1 byte to 1 MiB from stdin. By default exactly one trailing newline (`\n` or `\r\n`) is stripped, so `echo "$TOKEN" | keyref set tok` stores the token itself; `--raw` keeps every byte. When stdin is a terminal the value is read as one line without echo. The value never appears in the command arguments or in any output, and the result says `Set local/tok` (or `{"action":"set","vault":"local","ref":"tok"}` with `--json`). A value shorter than 8 bytes gets a warning on stderr because redaction is less reliable for short values. A ref follows design §6.1 — one lowercase letter, or 2–64 lowercase letters, digits and hyphens starting with a letter and ending with a letter or digit — and `set` refuses anything else. `--description`, repeatable `--allow-host`, repeatable `--expect-command`, and `--allow-argv` write the entry meta; a replacement rewrites the whole meta, so a caller that does not know the value cannot keep or widen the old policy. `get` prints the mask sealed at write time (a known §6.1 prefix plus the last four characters when the value is long enough, otherwise `***`). `--reveal` writes only the raw secret bytes to stdout and is available only for local vaults. It asks for confirmation on the controlling terminal (`/dev/tty`, answering `y` or `yes`), never on stdin/stdout, so `keyref get tok --reveal | pbcopy` still works; without a controlling terminal it refuses with exit 10. There is no flag or environment variable that skips the confirmation.

A local vault stores each row id as an HMAC of the ref, but the ref itself, mask, size, description and policy live in a separately encrypted meta blob; `list` and `get` decrypt only that meta, never the secret. Without the master key the file reveals neither refs nor values. Vaults created before encrypted meta keep working: `get <ref>` returns a conservative `***` mask without decrypting or writing the row. Legacy rows remain absent from `list` until an authorized `exec` reads the secret and backfills its actual mask and size, or `set` replaces the row. The library marks unknown metadata as `Incomplete`; a lost original write time remains zero. Schema migration and backfill are safe across concurrent opens, replacements and deletions.

`get --json` returns masked metadata, including the username and URL for login items. For local items with expected consumers, `get`, JSON `list`, and MCP metadata include `expected_commands`. `get --json` cannot be combined with `--reveal`.

`rename` uses the selected local vault. It moves the value and metadata, including the login fields and execution policy, in one transaction. The old ref disappears on success. If the destination exists, both entries are kept. The receipt identifies the vault and the old and new refs.

`exec` injects credentials into the consumer and redacts captured stdout and stderr. For local items, built-in matches such as `sh`, `node`, and `tee` emit a warning in stderr or in the MCP result. Use `set --expect-command CMD` to record the expected consumer names. Keyref warns when the resolved executable or a shebang interpreter differs from a configured name and allows execution to continue. Opening an older local vault for writing migrates the stored command names to `expectedCommands`. Keep credential files generated by the child out of agent context. Argv substitution requires both `set --allow-argv` and `exec --allow-argv`. The `--allow-host` option checks HTTP(S) URLs in argv against the actual hostname, including URLs with userinfo, ports or IPv6 addresses. Malformed URLs fail closed without echoing their contents. Redirects and endpoints loaded from a child's configuration are outside this argument check. Paired vault access uses the device’s item grant or owner approval. The CLI ignores command-name fields on older paired items.

With `--pty`, Keyref drains the terminal output after the child exits. The drain uses a two-second read deadline and accepts at most 1 MiB after draining begins; time spent writing redacted output does not count against the deadline. If the terminal cannot be fully drained, Keyref returns exit code 14 and discards remaining buffered output. Redacted output already delivered to the caller cannot be recalled.

### Importing selected environment variables

```sh
keyref import-env --vault local --file /path/to/input.env \
  --map PROVIDER_KEY=provider-key --map OTHER_KEY=other-key
```

Each repeatable `--map` explicitly selects a case-sensitive variable name and a distinct ref. Put values only in the input file; `--map` takes names and refs, which can appear in output. Names use ASCII letters, digits and underscores, starting with a letter or underscore. Duplicate names or refs, missing selected variables, and selected empty values are rejected. A selected value must fit the same 1-byte to 1-MiB range as `set`. A file is limited to 16 MiB and 10,000 assignments, a name to 256 bytes and a batch to 256 mappings.

The input must be a regular file. It accepts blank lines, comments, `NAME=value` and `export NAME=value`, with optional leading spaces or tabs. Lines may end with LF or CRLF, and the last line may omit the newline; a bare carriage return is rejected. Values may be one unquoted token, one single-quoted token, or one double-quoted token. A comment can follow a value after whitespace. Single quotes preserve their contents literally; double quotes allow a backslash before a backslash, double quote, dollar sign or backtick. An unquoted token cannot contain whitespace, `$`, backticks, backslashes, either quote, `;`, `&`, `|`, `<`, `>`, `(` or `)`. Characters such as `*`, `?`, `[`, `]`, `~`, `{` and `}` are accepted literally. Unescaped `$` or backticks in double quotes, multiple quote fragments, multiline values, and other escapes are rejected. The parser never executes a shell or expands variables, commands or process substitutions. Syntax on unselected lines is validated too; duplicate variable assignments are rejected.

The entire input and all mappings are validated before the vault is opened. Entries are committed together: replacements preserve their existing description, login metadata and execution policy, and equal values return `unchanged` without rewriting ciphertext or incrementing the write counter. Existing legacy rows with no meta remain unchanged on an equal-value import and may stay absent from `list` until normal backfill. A corrupt existing row fails the batch. Opening an older vault may separately migrate its schema before the batch begins. The commit is atomic, but `exec` reads multiple refs separately and can observe values from different commits; coordinate imports with consumers that require a matching set.

Output contains only the variable name, ref and `created`, `replaced` or `unchanged` status; error diagnostics contain fixed codes and, for line-specific errors, a line number. Before writing, the command rejects an input if a selected or unselected assignment value would appear in any possible success output; short values can therefore be rejected even when their size is valid. Such a collision reports `OUTPUT_CONFLICT` when it can do so without disclosing a value; after the file is read, a diagnostic that would itself contain a value is suppressed. Invalid value syntax, binary input or an input exceeding the assignment limit can also produce a nonzero exit without a diagnostic because its values cannot be fully checked. Errors reported before the file is read use fixed diagnostics that do not depend on its contents, but they cannot be checked for a coincidental match with a value in the file. No value, mask, hash or value length is intentionally printed. The input file itself is left in place and can contain plaintext; protect or remove it separately as appropriate. Newly created entries use the local default of advisory command warnings. Short values are less reliably redacted. A commit or output I/O failure can leave the outcome unknown. Before retrying, coordinate other writers and check the intended current state: reimporting an older value can overwrite a concurrent rotation.

### Login items

```sh
keyref exec --stdin-login login-ref -- /absolute/path/to/consumer
```

Create a local login with `keyref set login-ref --type login --username NAME --url URL` and supply its password on stdin. The URL is optional; username and URL are included in encrypted metadata and list/get output. Use `keyref set login-ref --type login` on a terminal to enter a username and password interactively; with piped input, specify `--username`. Inject individual fields with `login-ref.username` and `login-ref.password` in `--env`, `--stdin`, `--fd`, or `{{keyref:login-ref.username}}` / `{{keyref:login-ref.password}}` argv placeholders (subject to the usual argv policy). Both fields are redacted from child output. A login password must be UTF-8 and its encoded login payload must fit within 1 MiB. Ordinary injection and reveal use the password alone.

The caller supplies the absolute path of a trusted subcommand and an injectable login item. For a synchronized item, the CLI must be paired and unlocked. Keyref runs the synchronized authorization flow, including waiting for one owner decision when its meta says `sensitivity = approval` or this device holds no usable `use` grant (protocol v2 I). After authorization, `username` and `value` are read from the same decryption and written to the child's anonymous stdin pipe as two separate lines, in that order, each line terminated by LF, after which the input is closed. Each field must be 1 to 1024 bytes of UTF-8 and must not contain CR, LF or NUL. If the item or a field is missing, unsupported or fails validation, the child is not started. Both fields join the byte-stream redaction of the child's output and are replaced with the marker `***`. The replacement acts on raw bytes and may therefore change machine-readable content such as JSON. This entry point is for CLI use only.

Neowind's `run --login REF` launches `keyref` from its `PATH` and reads the login item through `--stdin-login`. For a local login, `keyref set REF --type login --vault NAME` creates a compatible entry from hidden terminal input. Use `KEYREF_VAULT=NAME` when launching Neowind to select a particular configured vault.

`--stdin-login` is mutually exclusive with `--stdin` and `--pty`. The same item cannot be used in another injection position at the same time. `--env` and the ordinary `--pass` of other items follow the original rules. Keyref validates the command policy; the consuming program validates where the secret actually ends up.

`--timeout` still bounds the approval wait, not the child's runtime. The child stays in the caller's process group, so the caller can cancel Keyref and the child together. Sending a standalone SIGINT or SIGTERM to the child after it started terminates that child. Operations already issued still have to be settled against the consuming program's receipt. Keyref does not automatically re-issue an approval or restart the child after a cancellation, a timeout or the child's exit.

### SSH credentials

Save an SSH password in a local vault and enter it at the hidden prompt, or
supply it on stdin. Save a private key with `--key-file` or pipe its exact bytes
with `--auth key`. An encrypted key prompts for its passphrase on the
controlling terminal.

```sh
keyref set server-password --type ssh --auth password --host server.example.com --username alice --port 2222
keyref set git-key --type ssh --auth key --host git.example.com --username git --port 0 --key-file ./id_ed25519
keyref ssh server-password -- uptime
keyref ssh git-key --dry-run
keyref exec --ssh git-key -- ssh git@git.example.com
```

`keyref ssh` uses the stored host, optional username and port, connecting
directly through the ephemeral `SSH_AUTH_SOCK` agent or askpass broker. `keyref exec --ssh`
uses the destination in your command. Both launch an ephemeral SSH agent for
private keys or an askpass helper for passwords, with redaction of matching
bytes in captured output. The MCP `exec` tool accepts the same local ref in
`ssh_ref`, for example `{"argv":["ssh","git@git.example.com"],"ssh_ref":"git-key"}`.

Use `keyref list --type ssh`, `keyref list --url server.example.com:2222` or
`keyref get git-key` to inspect masked metadata. Key entries include the public
key fingerprint.

### Go library

`github.com/lidessen/keyref/lib` is the standalone module for embedding. It holds the local store, the execution engine and the shared low-level packages; it must not import `cli/`.

`lib/local` provides the offline store (`Create`, `Open`, `Put`, `Import`, `Use`, `Stat`, `List`, `Delete`, `Close`, plus `ValidRef` and `Mask`). `Put` takes `PutOptions` (description, allowedHosts) and reports whether it created the row; `Import` performs an atomic idempotent batch, and its caller owns and wipes the input values. `Stat` and `List` decrypt only the encrypted meta. `Use` provides the plaintext only inside the callback; callers should avoid retaining or logging it, and in-memory clearing is not isolation from a same-user process:

```go
vault, err := local.Open(path, masterKey) // local.Create makes a new vault
// check err; call Close when done with the vault.
```

`lib/exec` is the execution engine (`Run`, `Redactor`, `CheckCommand`, `CollectRefs`). It knows no sources: adapters translate their metadata into `exec.Policy`, and a source whose empty allow-list allows nothing sets `RequireAllowList` (the paired vault does; the local one does not). `lib/secret` holds the guarded buffers and `lib/exitcode` pins the exit-code table.

Store failures are distinguishable without parsing messages (design §17.7): `errors.Is` separates a missing vault from an existing one, insecure permissions, a wrong key, an invalid ref or value, a missing entry, a spent write budget and a corrupt vault, while a cancelled `context` comes back unchanged. `Error()` is a fixed, safe text — the underlying cause stays reachable through `Unwrap`. The table is in [lib/local/README.md](../lib/local/README.md).

`lib/localvault` is the public adapter for the CLI's default local layout: it resolves the data directory (`KEYREF_HOME`), parses `sources.json` strictly, discovers the local vault path (`ResolvePath`), fetches the master key from `KEYREF_LOCAL_MASTER` or the OS keyring / `KEYREF_KEYRING_DIR` (binding the entry to `local-master-<store id>`), enforces the `<home>/locked` flag, and creates/opens vaults through `Create`, `Open`, `OpenReadOnly`, `UseSecret` and `UseLogin`. Read-only calls never create files or permissions. The CLI reuses this package for its local vault paths and master keys, and reaches the engine through adapters in `cli/cmd/keyref`. No other backend ships today: the paired vault is read through the synced path, not through `lib/local`.

The default server is the official hosted service. `keyref server set https://keys.example.com` or the `KEYREF_SERVER` environment variable points the CLI at a self-hosted one. The pairing QR code carries that origin, and the owner confirms a server change; this pairing path is frozen while the owner app is deferred. Encryption on both sides does not depend on who is running the server.

- The language is **Go** (since design v0.4, the same language as the server; the earlier "Rust + zeroize" decision was overturned and memory hygiene was downgraded to guarded allocation plus explicit zeroing — see design §12.2).
- Private keys go into the OS keyring (macOS Keychain, Linux Secret Service). Unwrapped item keys and secret plaintext live only in guarded memory (memguard: mlock, invisible to the GC, explicitly zeroed at `lock` and on exit).
- Keyref starts the requested executable directly. A shell runs only when selected by the caller or the script's shebang.
- Machine-readable output uses English headers so agents can parse it.

Directory layout (actual tree, checked 2026-11-19):

```
lib/                      # standalone module for embedding
├── exec/                 # policy (including shebang parsing), injection, redaction, pty/reply
├── exitcode/             # the exit-code table of design §7.6
├── local/                # the offline encrypted store
├── localvault/           # local vault paths, keyring/KEYREF_LOCAL_MASTER master keys, safe open/create
└── secret/               # memguard guarded buffers, secret JSON parsing without strings

cli/
├── cmd/keyref/           # command entry points (main.go + mcp.go: stdio JSON-RPC) and source adapters
├── internal/approval/    # approval requests / polling / one-time unwrap for approval items (design §8.3)
├── internal/audit/       # boxing and upload of exec audit events
├── internal/client/      # a thin HTTP client for the sync API
├── internal/config/      # origin configuration (0700 directory)
├── internal/decider/     # the optional auto-approval delegate and its mandatory review gate (design v0.8 §14.8)
├── internal/device/      # device identity: X25519 HPKE key + signing key
├── internal/itemcrypt/   # grant unwrap, meta/secret decryption
├── internal/meta/        # list/get: decrypts only the meta and prints masks
├── internal/pair/        # QR code generation, pair/register, pair/status polling
├── internal/qr/          # terminal QR rendering
├── internal/session/     # challenge → token, token reuse and renewal
├── internal/cache/       # cache.sqlite (0600, ciphertext cache)
├── internal/source/      # the vault registry: local (default), remote and sync
├── internal/syncing/     # applying server changes to the local cache
├── internal/testowner/   # a software P-256 owner for tests and e2e
└── e2e/                  # //go:build e2e end-to-end tests
```

Accept against fixed fixtures: the fixture plaintext must not appear in the stdout/stderr of `list`, `get` or `exec`, including base64, hex and URL encodings.

## GitHub account vault

On a server with the account vault enabled, point the CLI at its HTTPS
origin and run the GitHub device authorization flow:

```sh
keyref remote login https://keys.example.com --default
keyref status --vault remote
keyref set example-token --vault remote < /path/to/token
keyref get example-token --vault remote --json
keyref exec --vault remote --dry-run --env TOKEN=example-token -- my-client
keyref exec --vault remote --env TOKEN=example-token -- my-client
keyref doctor --vault remote
keyref delete example-token --vault remote
keyref remote logout
```

`keyref remote login [ORIGIN] [--default] [--open] [--force]` saves the
optional server origin. The `KEYREF_SERVER` environment variable takes
precedence over the saved origin. Login reuses an active session by default.
Use `--force` to start a new GitHub device authorization. During authorization,
Keyref prints the one-time code and attempts to copy it to the clipboard.
Use `--open` to also open the verification page in your browser.

Use `--default` at login or run `keyref vault default remote` to select the
account vault by default. `keyref status --vault remote` shows the origin and
checks the session with the server. Use `keyref status --all` to include all
configured vaults.

Masked `get` supports text and JSON.
`exec` checks command policy and requires terminal confirmation before
injecting credentials. `exec --dry-run` checks metadata and policy without
a prompt or a child process. Remote vaults support environment, stdin, fd and PTY injection with
`--vault remote`; `--stdin-login`, `--ssh`, `--reply` and `--allow-argv` are
rejected. `doctor` reports the configured origin and whether a
session is available in the keyring without contacting the server.

`keyref remote` only manages the account session (`login` and `logout`); use
the unified `list`, `get`, `set`, `delete`, and `exec` commands with
`--vault remote`.

The server operator holds the account vault's wrapping key and can
decrypt stored entries. The CLI keeps its session and vault key in the
OS keyring, scoped to the server origin and Keyref data directory.
Signing into the same GitHub account on another device accesses the
same vault. The account vault supports up to 128 entries with values
up to 64 KiB each.

### Copy entries between vaults

After signing in with `keyref remote login`, use `keyref push` to copy entries
to the account vault or `keyref pull` to copy them back. Without an explicit
`--from` or `--to`, both commands use the effective vault, which must be a
local vault. Use `--from NAME` with push or `--to NAME` with pull to select a
different local vault. Initialize the pull destination with
`keyref init --vault NAME` first.

```sh
keyref push --all --dry-run
keyref push example-token
keyref pull --all --dry-run
keyref pull --all
```

Choose `--all` or pass one or more refs. Existing destination entries are
skipped unless you pass `--overwrite`. A dry run uses only metadata and shows
the planned actions and counts. A transfer with pending writes asks once on the
controlling terminal. Answer `y` or `yes` to proceed.

Transfers copy secret bytes and descriptions. Push reports when entries have
login fields, SSH metadata or local execution policy that the account vault
cannot preserve. For an encrypted SSH key, the transfer copies the private
key bytes and drops the separately stored passphrase.
The remote vault limits each secret to 64 KiB. Pull stores entries as ordinary
local secrets. An overwrite replaces the destination entry and its metadata.
