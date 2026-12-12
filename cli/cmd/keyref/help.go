package main

import (
	"flag"
	"fmt"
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
	w := fs.Output()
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

// showCommandHelp handles explicit help for commands that dispatch by
// positional arguments or need to answer before opening a vault.
func showCommandHelp(fs *flag.FlagSet, args []string, doc commandHelp) bool {
	prepareHelp(fs, args)
	if fs.Output() != os.Stdout {
		return false
	}
	setCommandUsage(fs, doc)
	fs.Usage()
	return true
}
