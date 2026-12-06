// Package expiryrecipient validates addresses used by Integration Key expiry reminders.
package expiryrecipient

import (
	"errors"
	"strings"
)

const (
	MaxDomains   = 64
	MaxAddresses = 32
)

var (
	ErrDomains      = errors.New("enter up to 64 valid exact or wildcard email domains")
	ErrAddresses    = errors.New("enter up to 32 valid individual email addresses")
	ErrDomainDenied = errors.New("new recipient addresses must match the allowed email domains")
)

type Policy struct {
	exact      map[string]bool
	subdomains map[string]bool
}

func NewPolicy(rules []string) (Policy, error) {
	if len(rules) > MaxDomains {
		return Policy{}, ErrDomains
	}
	p := Policy{exact: make(map[string]bool), subdomains: make(map[string]bool)}
	for _, rule := range rules {
		domain, wildcard := strings.CutPrefix(rule, "*.")
		if !ValidDNSName(domain) {
			return Policy{}, ErrDomains
		}
		if wildcard {
			p.subdomains[strings.ToLower(domain)] = true
		} else {
			p.exact[strings.ToLower(domain)] = true
		}
	}
	return p, nil
}

func asciiAlphaNumeric(c rune) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

// ValidDNSName reports whether a name consists of ASCII DNS labels.
func ValidDNSName(domain string) bool {
	if len(domain) < 1 || len(domain) > 253 {
		return false
	}
	for label := range strings.SplitSeq(domain, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !asciiAlphaNumeric(c) && c != '-' {
				return false
			}
		}
	}
	return true
}

// Normalize accepts a single ASCII dot-atom mailbox suitable for the existing
// SMTP sender. It preserves the case and every character of the local-part.
func Normalize(address string) (string, bool) {
	local, domain, ok := strings.Cut(address, "@")
	if !ok || len(address) > 254 || len(local) < 1 || len(local) > 64 {
		return "", false
	}
	if !ValidDNSName(domain) {
		return "", false
	}
	for atom := range strings.SplitSeq(local, ".") {
		if atom == "" {
			return "", false
		}
		for _, c := range atom {
			if !asciiAlphaNumeric(c) && !strings.ContainsRune("!#$%&'*+-/=?^_`{|}~", c) {
				return "", false
			}
		}
	}
	return local + "@" + strings.ToLower(domain), true
}

func (p Policy) Allows(address string) bool {
	address, ok := Normalize(address)
	if !ok {
		return false
	}
	_, domain, _ := strings.Cut(address, "@")
	if p.exact[domain] {
		return true
	}
	for _, suffix, more := strings.Cut(domain, "."); more; _, suffix, more = strings.Cut(suffix, ".") {
		if p.subdomains[suffix] {
			return true
		}
	}
	return false
}

// Replace normalizes and deduplicates the requested set. Existing addresses may
// remain after a policy change, but no newly ineligible address can be saved.
func (p Policy) Replace(current, requested []string) ([]string, error) {
	if len(requested) > MaxAddresses {
		return nil, ErrAddresses
	}
	old := make(map[string]bool, len(current))
	for _, input := range current {
		address, ok := Normalize(input)
		if ok {
			old[address] = true
		}
	}
	var result []string
	seen := make(map[string]bool, len(requested))
	for _, input := range requested {
		address, ok := Normalize(input)
		if !ok {
			return nil, ErrAddresses
		}
		if !old[address] && !p.Allows(address) {
			return nil, ErrDomainDenied
		}
		if !seen[address] {
			result = append(result, address)
			seen[address] = true
		}
	}
	return result, nil
}
