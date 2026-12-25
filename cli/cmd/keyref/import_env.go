package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/lidessen/keyref/cli/internal/config"
	"github.com/lidessen/keyref/cli/internal/source"
	"github.com/lidessen/keyref/lib/exitcode"
	"github.com/lidessen/keyref/lib/local"
	"github.com/lidessen/keyref/lib/secret"
)

func cmdImportEnv(args []string) int {
	fs := flag.NewFlagSet("import-env", flag.ContinueOnError)
	filePath := fs.String("file", "", "input file")
	sourceName := fs.String("vault", "", "local vault")
	jsonOut := fs.Bool("json", false, "output compact JSON")
	var mappingArgs stringList
	fs.Var(&mappingArgs, "map", "NAME=REF mapping (repeatable)")
	doc := commandHelp{
		args:     "--file PATH --map NAME=REF [--map NAME=REF ...] [--vault NAME] [--json]",
		summary:  "Import selected variables from a regular file into a local vault. Keyref validates the entire file before writing and never runs shell code or expansion.",
		groups:   []flagGroup{{"Input", []string{"file PATH", "map NAME=REF"}}, {"Vault", []string{"vault NAME"}}, {"Output", []string{"json"}}},
		examples: []string{"keyref import-env --file /path/to/input.env --map PROVIDER_KEY=provider-key --vault local"},
	}
	if handleHelp(fs, doc, args) {
		return 0
	}
	rest, err := parseArgs(fs, args)
	// flag's error messages quote invalid argument contents. They may contain
	// input the caller supplied by mistake, so report only a fixed safe code.
	if err != nil || *filePath == "" || len(rest) != 0 {
		return usageError("import-env", "INVALID_ARGUMENTS")
	}
	mappings, err := parseImportEnvMappings(mappingArgs)
	if err != nil {
		return fatalf(2, "import-env: %s", err)
	}
	data, err := readImportEnvFile(*filePath)
	if err != nil {
		return fatalf(1, "import-env: %s", err)
	}
	defer secret.Wipe(data)
	parsed, err := parseImportEnv(data, mappings)
	if err != nil {
		return importEnvDiagnostic(2, err.Error(), parsed)
	}
	// Names, refs and statuses are intentionally public, but a value can
	// coincidentally equal one of them. Check every possible success line
	// before changing the vault, including values on unselected lines.
	if importEnvOutputConflicts(parsed) {
		return importEnvDiagnostic(2, "OUTPUT_CONFLICT", parsed)
	}

	p, err := config.Resolve()
	if err != nil {
		return importEnvDiagnostic(1, "SOURCE_ERROR", parsed)
	}
	spec, err := source.Resolve(p, *sourceName)
	if err != nil {
		return importEnvDiagnostic(1, "SOURCE_ERROR", parsed)
	}
	if spec.Kind != source.KindLocal {
		return importEnvDiagnostic(2, "SOURCE_READ_ONLY", parsed)
	}
	if *jsonOut && importEnvJSONConflicts(parsed, spec.Name) {
		return importEnvDiagnostic(2, "OUTPUT_CONFLICT", parsed)
	}
	vault, err := openLocal(p, spec)
	if errors.Is(err, errLocalLocked) {
		return importEnvDiagnostic(exitcode.SessionLocked, "SOURCE_LOCKED", parsed)
	}
	if err != nil {
		return importEnvDiagnostic(1, "SOURCE_ERROR", parsed)
	}
	defer vault.Close()
	items := make([]local.ImportItem, len(parsed.entries))
	for i, entry := range parsed.entries {
		items[i] = local.ImportItem{Ref: entry.ref, Value: entry.value}
	}
	results, err := vault.Import(context.Background(), items)
	if err != nil {
		return importEnvDiagnostic(1, "IMPORT_FAILED", parsed)
	}
	if *jsonOut {
		receipt := buildImportEnvReceipt(spec.Name, parsed.entries, results)
		if err := writeJSON(os.Stdout, receipt); err != nil {
			return importEnvDiagnostic(1, "OUTPUT_FAILED", parsed)
		}
		return 0
	}
	for i, entry := range parsed.entries {
		if _, err := fmt.Fprintf(os.Stdout, "%s\t%s\t%s\n", entry.name, entry.ref, results[i]); err != nil {
			return importEnvDiagnostic(1, "OUTPUT_FAILED", parsed)
		}
	}
	return 0
}

func buildImportEnvReceipt(target string, entries []importEnvEntry, results []local.ImportStatus) batchReceipt {
	items := make([]batchItemReceipt, len(entries))
	summary := map[string]int{
		string(local.ImportCreated):   0,
		string(local.ImportReplaced):  0,
		string(local.ImportUnchanged): 0,
	}
	for i, entry := range entries {
		status := string(results[i])
		items[i] = batchItemReceipt{Ref: entry.ref, Status: status}
		summary[status]++
	}
	return batchReceipt{
		Action:  "import-env",
		Target:  target,
		Items:   items,
		Summary: summary,
	}
}

func importEnvJSONConflicts(parsed parsedImportEnv, target string) bool {
	var candidates bytes.Buffer
	for _, status := range []local.ImportStatus{local.ImportCreated, local.ImportReplaced, local.ImportUnchanged} {
		results := make([]local.ImportStatus, len(parsed.entries))
		for i := range results {
			results[i] = status
		}
		if err := writeJSON(&candidates, buildImportEnvReceipt(target, parsed.entries, results)); err != nil {
			return true
		}
	}
	return importEnvContainsValue(candidates.Bytes(), parsed.values)
}

// importEnvDiagnostic never formats a file value. A coincidental overlap with
// a value, or an incomplete value scan, suppresses the diagnostic entirely;
// the nonzero exit code still reports failure.
func importEnvDiagnostic(code int, message string, parsed parsedImportEnv) int {
	line := []byte("keyref: import-env: " + message + "\n")
	if parsed.complete && !importEnvContainsValue(line, parsed.values) {
		_, _ = os.Stderr.Write(line)
	}
	return code
}

func importEnvOutputConflicts(parsed parsedImportEnv) bool {
	var candidates bytes.Buffer
	for _, entry := range parsed.entries {
		for _, status := range []local.ImportStatus{local.ImportCreated, local.ImportReplaced, local.ImportUnchanged} {
			fmt.Fprintf(&candidates, "%s\t%s\t%s\n", entry.name, entry.ref, status)
		}
	}
	return importEnvContainsValue(candidates.Bytes(), parsed.values)
}

func importEnvContainsValue(output []byte, values [][]byte) bool {
	for _, value := range values {
		if len(value) > 0 && bytes.Contains(output, value) {
			return true
		}
	}
	return false
}
