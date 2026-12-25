package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/lidessen/keyref/cli/internal/meta"
)

type listFilter struct {
	Type *string `json:"type"`
	URL  *string `json:"url"`
	host string
	port string
}

// listHost parses a URL or a bare host, preserving an explicitly given port.
func listHost(value string) (host, port string, ok bool) {
	isURL := strings.Contains(value, "://")
	if !isURL {
		value = "//" + value
	}
	u, err := url.Parse(value)
	if err != nil || u.Host == "" || u.Hostname() == "" || strings.HasSuffix(u.Host, ":") ||
		(!isURL && (u.User != nil || u.Path != "" || strings.ContainsAny(value, "?#"))) {
		return "", "", false
	}
	if port := u.Port(); port != "" {
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return "", "", false
		}
	}
	return u.Hostname(), u.Port(), true
}

// validate checks filters before opening any vault.
func (filter *listFilter) validate() error {
	if filter.Type != nil {
		entryType := strings.ToLower(strings.TrimSpace(*filter.Type))
		switch entryType {
		case "secret", "login", "ssh":
			filter.Type = &entryType
		case "local", "remote":
			return fmt.Errorf("invalid credential type %q. Use --vault %s", entryType, entryType)
		default:
			return fmt.Errorf("invalid credential type %q", entryType)
		}
	}
	if filter.URL != nil {
		var ok bool
		filter.host, filter.port, ok = listHost(*filter.URL)
		if !ok {
			return fmt.Errorf("invalid URL filter; expected a URL or hostname")
		}
	}
	return nil
}

// filterEntries applies a validated filter to normalized metadata.
func filterEntries(entries []meta.Entry, filter listFilter) []meta.Entry {
	var out []meta.Entry
	for _, e := range entries {
		if filter.Type != nil && e.Type != *filter.Type {
			continue
		}
		if filter.URL != nil {
			entryHost, entryPort, ok := listHost(e.URL)
			if e.URL == "" && e.Host != "" {
				entryHost, ok = strings.TrimSuffix(strings.TrimPrefix(e.Host, "["), "]"), true
				if e.Port > 0 {
					entryPort = strconv.Itoa(e.Port)
				}
			}
			if !ok || !strings.EqualFold(filter.host, entryHost) || (filter.port != "" && filter.port != entryPort) {
				continue
			}
		}
		out = append(out, e)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Ref == out[j].Ref {
			return out[i].Vault < out[j].Vault
		}
		return out[i].Ref < out[j].Ref
	})
	return out
}

func encodeEntries(entries []meta.Entry) ([]byte, error) {
	if entries == nil {
		entries = []meta.Entry{}
	}
	return json.MarshalIndent(entries, "", "  ")
}

func encodeEntry(entry *meta.Entry) ([]byte, error) {
	return json.MarshalIndent(entry, "", "  ")
}

func printMetadataJSON(data []byte, err error) int {
	if err != nil {
		return fatalf(1, "%v", err)
	}
	if _, err := fmt.Println(string(data)); err != nil {
		return fatalf(1, "%v", err)
	}
	return 0
}
