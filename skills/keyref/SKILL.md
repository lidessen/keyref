---
name: keyref
description: Use keyref CLI and MCP tools to store, discover, and inject API keys, login username/password pairs, and SSH credentials without exposing plaintext secrets.
---

# Keyref

Pass stable refs to Keyref. It injects credentials into trusted child processes
and redacts matching values from captured stdout and stderr.

## Hard rules

- NEVER use `--reveal` or read raw credentials back. Keep plaintext out of
  prompts, logs, command arguments, and tool inputs. Use a protected input
  file supplied by the user or have the user enter the value at a terminal.
- NEVER split a username and password into two entries. Store one login item.
- NEVER split an SSH key or password, its passphrase, or its connection
  metadata into separate entries. Store one SSH item.
- Prefer `--env`, `--stdin`, or `--ssh` over `--allow-argv`. Argv injection
  requires explicit item policy and exposes values to process inspection.

## Store a credential

| Use | Type | Non-interactive storage |
| --- | --- | --- |
| API key, token, or other single value | `secret` (default) | `keyref set api-key --type secret < api-key-file` |
| Username and password | `login` | `keyref set acme --type login --username USER --url https://example.com < password-file` |
| SSH password | `ssh` | `keyref set prod --type ssh --auth password --host prod.example.com --username deploy < password-file` |
| Unencrypted SSH private key | `ssh` | `keyref set prod --type ssh --auth key --host prod.example.com --username deploy --key-file ~/.ssh/id_ed25519` |

Create a local vault with `keyref init`. Use a local vault for login and SSH
storage. Select a vault with `--vault NAME` or `KEYREF_VAULT`. Use
`keyref vault list` to check names and `keyref vault default [NAME]` to show
or set the default. An encrypted
SSH key prompts for its passphrase on the controlling terminal. Add `--port`
for a nondefault SSH port.

For interactive login entry, have the user run `keyref set acme --type login`
at a terminal and enter the username and password when prompted. The URL is
optional. Use `--expect-command CMD` to record an expected local consumer.

## Discover and inspect

```sh
keyref list --type login --url example.com
keyref list --type ssh --vault local
keyref list --all --type secret --json
keyref get acme --json --vault local
```

Use the ref and vault from list output. List searches one selected vault by
default. Use `--all` to search across available vaults and
`--type secret|login|ssh` to filter by credential type. Use a URL or hostname
to find an entry for the intended service. List and masked get make no local
state writes. Commands with `--json` return compact JSON with snake_case keys.

Use `keyref vault add NAME` to register another local vault and
`keyref init --vault NAME` to create it. `keyref vault remove NAME` removes
the registration and leaves the data file intact. For the account vault,
`keyref remote login` and `keyref remote logout` manage the session. Use the
shared data commands with `--vault remote`. Reveal requires a local vault and
human confirmation on the controlling terminal. Agents must keep using
masked get and injection.

## Inject credentials into trusted consumers

```sh
keyref exec --env GH_TOKEN=github-token -- gh api user --jq .login
keyref exec --env ACME_USER=acme.username --env ACME_PASSWORD=acme.password -- acme-cli sync
keyref exec --stdin acme.password -- acme-cli password-stdin
keyref exec --stdin-login acme -- /opt/acme/bin/login
keyref exec --ssh prod -- ssh deploy@prod.example.com uptime
keyref ssh prod --dry-run
keyref ssh prod -- uptime
```

Use `REF.username` and `REF.password` to select individual login fields.
Use `--stdin-login REF` with an absolute executable path when the consumer
expects two lines, username first and password second. Keep that ref out of
other injection positions in the same invocation. `keyref ssh REF` uses
the stored host, username, and port, and opens an interactive connection
when no remote command follows `--`.

To import selected standalone variables from an existing env file, pass names
and refs only. Use `set --type login` for a username/password pair.

```sh
keyref import-env --file /path/to/input.env --map PROVIDER_KEY=provider-key --vault local
```

## Use MCP

Start `keyref mcp --vault local` to serve one vault over stdio. Call `list`
first, optionally with `type` or `url`, then use `get` to inspect masked
metadata or `exec` to inject by ref. Map environment variable names to refs
or field selectors in `env`. Use `stdin_ref` for one ref or selected login
field, and `ssh_ref` for an SSH item via an ephemeral ssh-agent or askpass.
Argv placeholders such as `{{keyref:acme.password}}` require `allow_argv`
and an item policy that permits argv injection.

MCP serves a local or paired sync vault. Parse the compact JSON in the
result's text content for `exit_code`, `stdout`, and `stderr`. Tool errors
can return `exit_code` and `message`.

Run `keyref help COMMAND...` for flags and examples.
