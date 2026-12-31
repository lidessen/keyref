package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

type commandHelp struct {
	args     string
	summary  string
	groups   []flagGroup
	examples []string
}

type flagGroup struct {
	title string
	flags []string
}

// Flag labels include their argument names. Descriptions come from the flag
// registrations so help and the parser share the same wording.
func setCommandUsage(fs *flag.FlagSet, doc commandHelp) {
	fs.Usage = func() { doc.write(fs) }
}

func (doc commandHelp) write(fs *flag.FlagSet) {
	doc.writeTo(fs.Output(), fs)
}

func (doc commandHelp) writeTo(w io.Writer, fs *flag.FlagSet) {
	fmt.Fprintf(w, "usage: keyref %s\n%s\n", strings.TrimSpace(fs.Name()+" "+doc.args), doc.summary)
	width := 0
	for _, group := range doc.groups {
		for _, label := range group.flags {
			width = max(width, len(label))
		}
	}
	for _, group := range doc.groups {
		fmt.Fprintf(w, "\n%s:\n", group.title)
		for _, label := range group.flags {
			name, _, _ := strings.Cut(label, " ")
			fmt.Fprintf(w, "  --%-*s  %s\n", width, label, fs.Lookup(name).Usage)
		}
	}
	fmt.Fprintln(w, "\nexamples:")
	for _, example := range doc.examples {
		fmt.Fprintln(w, "  "+example)
	}
}

// handleHelp prints the command's help to stdout and returns true when
// the arguments request it. Otherwise it configures the flag set so
// parsing errors never print raw flag output or the full help screen.
func handleHelp(fs *flag.FlagSet, doc commandHelp, args []string) bool {
	setCommandUsage(fs, doc)
	help, _, _ := scanArgs(fs, args)
	if !help {
		fs.SetOutput(io.Discard)
		fs.Usage = func() {}
		return false
	}
	fs.SetOutput(os.Stdout)
	doc.write(fs)
	return true
}

// showCommandHelp handles explicit help for commands that dispatch by
// positional arguments or need to answer before opening a vault.
func showCommandHelp(fs *flag.FlagSet, args []string, doc commandHelp) bool {
	return handleHelp(fs, doc, args)
}

// helpRoutes maps "keyref help <path>" to the command that owns that
// help definition. Routing to the command with --help keeps one source
// of truth for every help screen and never runs business logic.
var helpRoutes = map[string][]string{
	"version":       {"version"},
	"server":        {"server"},
	"server set":    {"server", "set"},
	"pair":          {"pair"},
	"session":       {"session"},
	"sync":          {"sync"},
	"init":          {"init"},
	"set":           {"set"},
	"generate":      {"generate"},
	"import-env":    {"import-env"},
	"rename":        {"rename"},
	"delete":        {"delete"},
	"list":          {"list"},
	"get":           {"get"},
	"status":        {"status"},
	"lock":          {"lock"},
	"unlock":        {"unlock"},
	"ssh":            {"ssh"},
	"passkey":              {"passkey"},
	"passkey list":         {"passkey", "list"},
	"passkey get":          {"passkey", "get"},
	"passkey policy":       {"passkey", "policy"},
	"passkey rename":       {"passkey", "rename"},
	"passkey delete":       {"passkey", "delete"},
	"passkey arm":          {"passkey", "arm"},
	"passkey install-host": {"passkey", "install-host"},
	"exec":           {"exec"},
	"doctor":        {"doctor"},
	"mcp":           {"mcp"},
	"update":        {"update"},
	"push":          {"push"},
	"pull":          {"pull"},
	"decider":       {"decider"},
	"decider run":   {"decider", "run"},
	"vault":         {"vault"},
	"vault list":    {"vault", "list"},
	"vault default": {"vault", "default"},
	"vault add":     {"vault", "add"},
	"vault remove":  {"vault", "remove"},
	"remote":        {"remote"},
	"remote login":  {"remote", "login"},
	"remote logout": {"remote", "logout"},
}

func cmdHelp(args []string) int {
	if len(args) == 0 || (len(args) == 1 && (args[0] == "-h" || args[0] == "--help")) {
		usage(os.Stdout)
		return 0
	}
	key := strings.Join(args, " ")
	route, ok := helpRoutes[key]
	if !ok {
		return usageError("help", "unknown command %q", key)
	}
	invoke := append(append([]string{}, route[1:]...), "--help")
	return dispatch(route[0], invoke)
}
