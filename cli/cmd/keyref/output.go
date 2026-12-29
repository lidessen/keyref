package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/lidessen/keyref/cli/internal/meta"
	"golang.org/x/term"
)

// marshalJSON encodes v as compact single-line JSON without HTML escaping
// so markers like <redacted:ref> and URLs stay readable.
func marshalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte{'\n'}), nil
}

// writeJSON writes compact single-line JSON followed by a trailing newline.
func writeJSON(w io.Writer, v any) error {
	data, err := marshalJSON(v)
	if err != nil {
		return err
	}
	_, err = w.Write(append(data, '\n'))
	return err
}

func printJSON(v any) int {
	if err := writeJSON(os.Stdout, v); err != nil {
		return fatalf(1, "%v", err)
	}
	return 0
}

type writeReceipt struct {
	Action string `json:"action"`
	Vault  string `json:"vault,omitempty"`
	Ref    string `json:"ref,omitempty"`
	NewRef string `json:"new_ref,omitempty"`
	Path   string `json:"path,omitempty"`
}

func printReceipt(jsonOut bool, r writeReceipt, text string) int {
	if jsonOut {
		return printJSON(r)
	}
	if _, err := fmt.Fprintln(os.Stdout, text); err != nil {
		return fatalf(1, "%v", err)
	}
	return 0
}

type batchItemReceipt struct {
	Ref    string `json:"ref"`
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
}

type batchReceipt struct {
	Action  string             `json:"action"`
	Target  string             `json:"target,omitempty"`
	From    string             `json:"from,omitempty"`
	To      string             `json:"to,omitempty"`
	DryRun  *bool              `json:"dry_run,omitempty"`
	Items   []batchItemReceipt `json:"items"`
	Summary map[string]int     `json:"summary"`
}

type vaultInfo struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Path    string `json:"path,omitempty"`
	Default bool   `json:"default"`
}

type grantStatus struct {
	ItemID    string `json:"item_id"`
	Kind      string `json:"kind"`
	ExpiresAt string `json:"expires_at,omitempty"`
}

type vaultStatus struct {
	Vault     string        `json:"vault"`
	Kind      string        `json:"kind"`
	Path      string        `json:"path,omitempty"`
	Exists    *bool         `json:"exists,omitempty"`
	Key       string        `json:"key,omitempty"`
	KeyError  string        `json:"key_error,omitempty"`
	Locked    *bool         `json:"locked,omitempty"`
	Origin    string        `json:"origin,omitempty"`
	Paired    *bool         `json:"paired,omitempty"`
	VaultID   string        `json:"vault_id,omitempty"`
	LastSync  string        `json:"last_sync,omitempty"`
	Session   string        `json:"session,omitempty"`
	ExpiresAt string        `json:"expires_at,omitempty"`
	Error     string        `json:"error,omitempty"`
	Grants    []grantStatus `json:"grants,omitempty"`
}

// sanitizeText strips terminal escape sequences (CSI, OSC, DCS/SOS/PM/APC,
// and two-byte ESC sequences), converts line breaks and tabs to single spaces,
// and removes remaining control characters so untrusted metadata cannot
// corrupt tables, TSV rows, or terminals.
func sanitizeText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	lastSpace := false
	writeSpace := func() {
		if !lastSpace {
			b.WriteByte(' ')
			lastSpace = true
		}
	}
	for i := 0; i < len(s); {
		c := s[i]
		if c == 0x1b {
			i = skipEscape(s, i+1)
			continue
		}
		if c == '\r' {
			if i+1 < len(s) && s[i+1] == '\n' {
				i += 2
			} else {
				i++
			}
			writeSpace()
			continue
		}
		if c == '\n' || c == '\t' || c == '\v' || c == '\f' {
			i++
			writeSpace()
			continue
		}
		if c == 0x9b {
			i = skipCSI(s, i+1)
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == 0x9b {
			i = skipCSI(s, i+size)
			continue
		}
		if unicode.IsControl(r) {
			i += size
			continue
		}
		b.WriteString(s[i : i+size])
		lastSpace = r == ' '
		i += size
	}
	return strings.TrimSpace(b.String())
}

func skipEscape(s string, i int) int {
	if i >= len(s) {
		return i
	}
	switch s[i] {
	case '[':
		return skipCSI(s, i+1)
	case ']':
		return skipStringEscape(s, i+1, true)
	case 'P', 'X', '^', '_':
		return skipStringEscape(s, i+1, false)
	default:
		return i + 1
	}
}

func skipCSI(s string, i int) int {
	for i < len(s) {
		c := s[i]
		i++
		if c >= 0x40 && c <= 0x7e {
			return i
		}
	}
	return i
}

func skipStringEscape(s string, i int, allowBEL bool) int {
	for i < len(s) {
		if allowBEL && s[i] == 0x07 {
			return i + 1
		}
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '\\' {
			return i + 2
		}
		i++
	}
	return i
}

// displayWidth computes the terminal cell width of s using a zero-dependency
// Unicode East Asian Width table for wide/CJK/emoji and zero-width characters.
func displayWidth(s string) int {
	w := 0
	for _, r := range s {
		w += runeWidth(r)
	}
	return w
}

func runeWidth(r rune) int {
	if r == 0 || unicode.IsControl(r) {
		return 0
	}
	if unicode.In(r, unicode.Mn, unicode.Me, unicode.Cf) {
		return 0
	}
	if (r >= 0x1160 && r <= 0x11FF) || (r >= 0xFE00 && r <= 0xFE0F) {
		return 0
	}
	if isWideRune(r) {
		return 2
	}
	return 1
}

func isWideRune(r rune) bool {
	switch {
	case r < 0x1100:
		return false
	case r <= 0x115F: // Hangul Jamo init. consonants
		return true
	case r == 0x2329 || r == 0x232A:
		return true
	case r >= 0x2E80 && r <= 0xA4CF && r != 0x303F: // CJK, Hiragana, Katakana, Bopomofo, Yi
		return true
	case r >= 0xAC00 && r <= 0xD7A3: // Hangul Syllables
		return true
	case r >= 0xF900 && r <= 0xFAFF: // CJK Compatibility Ideographs
		return true
	case r >= 0xFE10 && r <= 0xFE19: // Vertical forms
		return true
	case r >= 0xFE30 && r <= 0xFE6F: // CJK Compatibility Forms
		return true
	case r >= 0xFF00 && r <= 0xFF60: // Fullwidth Forms
		return true
	case r >= 0xFFE0 && r <= 0xFFE6:
		return true
	case r >= 0x1F300 && r <= 0x1F9FF: // Emoji & symbols
		return true
	case r >= 0x1FA00 && r <= 0x1FAFF: // Symbols and Pictographs Extended-A
		return true
	case r >= 0x20000 && r <= 0x2FFFD: // CJK Ext B..F
		return true
	case r >= 0x30000 && r <= 0x3FFFD: // CJK Ext G..
		return true
	default:
		return false
	}
}

func padRight(s string, width int) string {
	pad := width - displayWidth(s)
	if pad <= 0 {
		return s
	}
	return s + strings.Repeat(" ", pad)
}

func sortEntries(entries []meta.Entry) []meta.Entry {
	out := make([]meta.Entry, len(entries))
	copy(out, entries)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Ref == out[j].Ref {
			return out[i].Vault < out[j].Vault
		}
		return out[i].Ref < out[j].Ref
	})
	return out
}

func stdoutTerminal() (isTTY bool, width int) {
	fd := int(os.Stdout.Fd())
	if !term.IsTerminal(fd) {
		return false, 0
	}
	w, _, err := term.GetSize(fd)
	if err != nil {
		return true, 0
	}
	return true, w
}

// printEntries renders the list as compact JSON or human text.
func printEntries(entries []meta.Entry, jsonOut bool) int {
	sorted := sortEntries(entries)
	if jsonOut {
		return printMetadataJSON(encodeEntries(sorted))
	}
	isTTY, width := stdoutTerminal()
	if err := renderEntriesText(os.Stdout, sorted, isTTY, width); err != nil {
		return fatalf(1, "%v", err)
	}
	return 0
}

type sanitizedEntryRow struct {
	vault  string
	ref    string
	typ    string
	masked string
}

func renderEntriesText(w io.Writer, entries []meta.Entry, isTTY bool, termWidth int) error {
	if len(entries) == 0 {
		_, err := io.WriteString(w, "No entries.\n")
		return err
	}
	rows := make([]sanitizedEntryRow, len(entries))
	for i, e := range entries {
		rows[i] = sanitizedEntryRow{
			vault:  sanitizeText(e.Vault),
			ref:    sanitizeText(e.Ref),
			typ:    sanitizeText(e.Type),
			masked: sanitizeText(e.Masked),
		}
	}
	if !isTTY {
		if _, err := io.WriteString(w, "VAULT\tREF\tTYPE\tMASKED\n"); err != nil {
			return err
		}
		for _, r := range rows {
			if _, err := fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", r.vault, r.ref, r.typ, r.masked); err != nil {
				return err
			}
		}
		return nil
	}
	const gap = "  "
	wVault := displayWidth("VAULT")
	wRef := displayWidth("REF")
	wType := displayWidth("TYPE")
	wMask := displayWidth("MASKED")
	for _, r := range rows {
		wVault = max(wVault, displayWidth(r.vault))
		wRef = max(wRef, displayWidth(r.ref))
		wType = max(wType, displayWidth(r.typ))
		wMask = max(wMask, displayWidth(r.masked))
	}
	totalWidth := wVault + len(gap) + wRef + len(gap) + wType + len(gap) + wMask
	if termWidth > 0 && totalWidth > termWidth {
		for i, r := range rows {
			if i > 0 {
				if _, err := io.WriteString(w, "\n"); err != nil {
					return err
				}
			}
			if _, err := fmt.Fprintf(w, "Vault:  %s\nRef:    %s\nType:   %s\nMasked: %s\n",
				r.vault, r.ref, r.typ, r.masked); err != nil {
				return err
			}
		}
		return nil
	}
	if _, err := fmt.Fprintf(w, "%s%s%s%s%s%s%s\n",
		padRight("VAULT", wVault), gap,
		padRight("REF", wRef), gap,
		padRight("TYPE", wType), gap,
		"MASKED"); err != nil {
		return err
	}
	for _, r := range rows {
		if _, err := fmt.Fprintf(w, "%s%s%s%s%s%s%s\n",
			padRight(r.vault, wVault), gap,
			padRight(r.ref, wRef), gap,
			padRight(r.typ, wType), gap,
			r.masked); err != nil {
			return err
		}
	}
	return nil
}

type kvField struct {
	label string
	value string
}

// printEntry renders one get result as compact JSON or clean aligned text.
func printEntry(e *meta.Entry, jsonOut bool) int {
	if jsonOut {
		return printMetadataJSON(encodeEntry(e))
	}
	if err := renderEntryText(os.Stdout, e); err != nil {
		return fatalf(1, "%v", err)
	}
	return 0
}

func renderEntryText(w io.Writer, e *meta.Entry) error {
	fields := []kvField{
		{"Vault", sanitizeText(e.Vault)},
		{"Ref", sanitizeText(e.Ref)},
	}
	if e.Type != "" {
		fields = append(fields, kvField{"Type", sanitizeText(e.Type)})
	}
	if e.Name != "" && e.Name != e.Ref {
		fields = append(fields, kvField{"Name", sanitizeText(e.Name)})
	}
	if e.Description != "" {
		fields = append(fields, kvField{"Description", sanitizeText(e.Description)})
	}
	if e.Username != "" {
		fields = append(fields, kvField{"Username", sanitizeText(e.Username)})
	}
	if e.URL != "" {
		fields = append(fields, kvField{"URL", sanitizeText(e.URL)})
	}
	if e.SSHAuth != "" {
		fields = append(fields, kvField{"SSH auth", sanitizeText(e.SSHAuth)})
	}
	if e.Host != "" {
		fields = append(fields, kvField{"Host", sanitizeText(e.Host)})
	}
	if e.Port > 0 {
		fields = append(fields, kvField{"Port", strconv.Itoa(e.Port)})
	}
	if e.Fingerprint != "" {
		fields = append(fields, kvField{"Fingerprint", sanitizeText(e.Fingerprint)})
	}
	if e.Passkey != nil {
		fields = append(fields, kvField{"RP ID", sanitizeText(e.Passkey.RPID)})
		if e.Passkey.RPName != "" {
			fields = append(fields, kvField{"RP name", sanitizeText(e.Passkey.RPName)})
		}
		if e.Passkey.UserName != "" {
			fields = append(fields, kvField{"User name", sanitizeText(e.Passkey.UserName)})
		}
		fields = append(fields,
			kvField{"Credential ID", sanitizeText(e.Passkey.CredentialID)},
			kvField{"Algorithm", strconv.Itoa(e.Passkey.Algorithm)},
			kvField{"Sign count", strconv.FormatUint(uint64(e.Passkey.SignCount), 10)},
			kvField{"Confirm", sanitizeText(e.Passkey.Confirm)},
		)
	}
	if e.Masked != "" {
		fields = append(fields, kvField{"Masked", sanitizeText(e.Masked)})
	}
	if e.Sensitivity != "" {
		fields = append(fields, kvField{"Sensitivity", sanitizeText(e.Sensitivity)})
	}
	fields = append(fields, kvField{"Injectable", yesNo(e.Injectable)})
	if len(e.ExpectedCommands) > 0 {
		cmds := make([]string, len(e.ExpectedCommands))
		for i, c := range e.ExpectedCommands {
			cmds[i] = sanitizeText(c)
		}
		fields = append(fields, kvField{"Expected commands", strings.Join(cmds, ", ")})
	}
	labelWidth := 0
	for _, f := range fields {
		labelWidth = max(labelWidth, len(f.label)+1)
	}
	for _, f := range fields {
		if _, err := fmt.Fprintf(w, "%-*s  %s\n", labelWidth, f.label+":", f.value); err != nil {
			return err
		}
	}
	return nil
}

func formatStatusName(name, kind string) string {
	if name == kind {
		return name
	}
	return fmt.Sprintf("%s (%s)", name, kind)
}
