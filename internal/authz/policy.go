// Package authz implements gatekeeper's allow-only, default-deny YAML RBAC
// policy engine and live LDAPS group/netgroup resolver.
package authz

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultLDAPTimeout is applied to LDAPS dials and searches when omitted.
	DefaultLDAPTimeout = 10 * time.Second
	// OIDCPrefix is auto-prepended to group claims originating from OIDC.
	OIDCPrefix = "oidc-"
	// LDAPPrefix is auto-prepended to groups and netgroups originating from LDAP.
	LDAPPrefix = "ldap-"
)

// ReservedPrefixes are banned from static YAML user group and target group names
// so external identity sources are unambiguous at a glance.
var ReservedPrefixes = []string{OIDCPrefix, LDAPPrefix}

// Policy represents a parsed and validated RBAC policy file.
type Policy struct {
	AllowedPorts []int
	Users        map[string][]string // username -> static group names
	Targets      map[string][]string // target group name -> host globs
	LDAP         *LDAPConfig
	Rules        []Rule
}

// LDAPConfig configures live LDAPS resolution of regular user groups and
// RFC 2307 nisNetgroup entries.
type LDAPConfig struct {
	URL             string
	BaseDN          string
	AuthBindUser    string
	BindPasswordEnv string
	Timeout         time.Duration
	CacheTTL        time.Duration
	CACertFile      string
	GroupBaseDN     string
	UserNetgroupDN  string
	HostNetgroupDN  string
}

// Rule is an allow-only authorization rule (OR semantics, default-deny).
type Rule struct {
	Subjects []string
	Targets  []string
	Ports    []int // optional override; falls back to Policy.AllowedPorts
}

// LoadPolicyFile reads and strictly validates an RBAC YAML policy file.
func LoadPolicyFile(path string) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read rbac policy %q: %w", path, err)
	}
	return ParsePolicy(data)
}

// ParsePolicy strictly parses gatekeeper's allow-only RBAC YAML format.
func ParsePolicy(data []byte) (*Policy, error) {
	p := &Policy{
		Users:   make(map[string][]string),
		Targets: make(map[string][]string),
	}

	section := ""
	subKey := ""
	userIndent := 0
	var curRule *Rule
	ruleIndent := 0
	ruleListKey := ""
	allowedPortsSeen := false

	lines := strings.Split(string(data), "\n")
	for idx, raw := range lines {
		lineNo := idx + 1
		stripped := stripComment(raw)
		trimmed := strings.TrimSpace(stripped)
		if trimmed == "" {
			continue
		}
		indent := countIndent(stripped)

		if indent == 0 {
			subKey = ""
			userIndent = 0
			curRule = nil
			ruleIndent = 0
			ruleListKey = ""
			key, val, ok := splitKV(trimmed)
			if !ok {
				return nil, fmt.Errorf("line %d: expected key: value", lineNo)
			}
			switch key {
			case "allowed_ports":
				allowedPortsSeen = true
				section = "allowed_ports"
				if val != "" {
					ports, err := parsePortList(val)
					if err != nil {
						return nil, fmt.Errorf("line %d: allowed_ports: %w", lineNo, err)
					}
					p.AllowedPorts = append(p.AllowedPorts, ports...)
				}
			case "users", "targets", "rules":
				section = key
			case "ldap":
				section = "ldap"
				if p.LDAP == nil {
					p.LDAP = &LDAPConfig{
						BindPasswordEnv: "LDAP_BIND_PASSWORD",
						Timeout:         DefaultLDAPTimeout,
					}
				}
			case "deny", "action":
				return nil, fmt.Errorf("line %d: %q is forbidden; RBAC is allow-only, default-deny", lineNo, key)
			default:
				return nil, fmt.Errorf("line %d: unknown top-level key %q", lineNo, key)
			}
			continue
		}

		switch section {
		case "allowed_ports":
			if !strings.HasPrefix(trimmed, "- ") {
				return nil, fmt.Errorf("line %d: expected port list item", lineNo)
			}
			port, err := parsePort(strings.TrimSpace(trimmed[2:]))
			if err != nil {
				return nil, fmt.Errorf("line %d: allowed_ports: %w", lineNo, err)
			}
			p.AllowedPorts = append(p.AllowedPorts, port)

		case "users":
			if userIndent == 0 {
				userIndent = indent
			}
			if indent == userIndent {
				key, _, ok := splitKV(trimmed)
				if !ok {
					return nil, fmt.Errorf("line %d: expected username key", lineNo)
				}
				subKey = unquote(key)
				if _, exists := p.Users[subKey]; !exists {
					p.Users[subKey] = nil
				}
				continue
			}
			if subKey == "" {
				return nil, fmt.Errorf("line %d: unexpected entry in users", lineNo)
			}
			key, val, ok := splitKV(trimmed)
			if !ok || key != "groups" {
				return nil, fmt.Errorf("line %d: expected groups under users.%s", lineNo, subKey)
			}
			groups, err := parseStringList(val)
			if err != nil {
				return nil, fmt.Errorf("line %d: users.%s.groups: %w", lineNo, subKey, err)
			}
			p.Users[subKey] = append(p.Users[subKey], groups...)

		case "targets":
			if strings.HasPrefix(trimmed, "- ") {
				if subKey == "" {
					return nil, fmt.Errorf("line %d: unexpected target item without group name", lineNo)
				}
				item := unquote(strings.TrimSpace(trimmed[2:]))
				if item != "" {
					p.Targets[subKey] = append(p.Targets[subKey], item)
				}
				continue
			}
			key, val, ok := splitKV(trimmed)
			if !ok {
				return nil, fmt.Errorf("line %d: expected target group key", lineNo)
			}
			subKey = unquote(key)
			if _, exists := p.Targets[subKey]; !exists {
				p.Targets[subKey] = nil
			}
			if val != "" {
				items, err := parseStringList(val)
				if err != nil {
					return nil, fmt.Errorf("line %d: targets.%s: %w", lineNo, subKey, err)
				}
				p.Targets[subKey] = append(p.Targets[subKey], items...)
			}

		case "ldap":
			key, val, ok := splitKV(trimmed)
			if !ok {
				return nil, fmt.Errorf("line %d: expected key: value under ldap", lineNo)
			}
			val = unquote(val)
			switch key {
			case "url":
				p.LDAP.URL = val
			case "base_dn":
				p.LDAP.BaseDN = val
			case "auth_bind_user":
				p.LDAP.AuthBindUser = val
			case "bind_password_env":
				p.LDAP.BindPasswordEnv = val
			case "bind_password":
				return nil, fmt.Errorf("line %d: ldap.bind_password is forbidden in YAML; use bind_password_env instead", lineNo)
			case "timeout":
				d, err := time.ParseDuration(val)
				if err != nil {
					return nil, fmt.Errorf("line %d: invalid ldap.timeout %q: %w", lineNo, val, err)
				}
				p.LDAP.Timeout = d
			case "cache_ttl":
				d, err := time.ParseDuration(val)
				if err != nil {
					return nil, fmt.Errorf("line %d: invalid ldap.cache_ttl %q: %w", lineNo, val, err)
				}
				p.LDAP.CacheTTL = d
			case "ca_cert_file":
				p.LDAP.CACertFile = val
			case "group_base_dn":
				p.LDAP.GroupBaseDN = val
			case "user_netgroup_dn":
				p.LDAP.UserNetgroupDN = val
			case "host_netgroup_dn":
				p.LDAP.HostNetgroupDN = val
			default:
				return nil, fmt.Errorf("line %d: unknown ldap key %q", lineNo, key)
			}

		case "rules":
			if strings.HasPrefix(trimmed, "- ") {
				if curRule != nil && ruleListKey != "" && indent > ruleIndent {
					item := strings.TrimSpace(trimmed[2:])
					if err := applyRuleKV(curRule, ruleListKey, item, lineNo); err != nil {
						return nil, err
					}
					continue
				}
				p.Rules = append(p.Rules, Rule{})
				curRule = &p.Rules[len(p.Rules)-1]
				ruleIndent = indent
				ruleListKey = ""
				rest := strings.TrimSpace(trimmed[2:])
				if rest == "" {
					continue
				}
				key, val, ok := splitKV(rest)
				if !ok {
					return nil, fmt.Errorf("line %d: expected key: value in rule", lineNo)
				}
				if val == "" {
					if key == "action" || key == "deny" {
						return nil, fmt.Errorf("line %d: %q is forbidden in rules; RBAC is allow-only, default-deny", lineNo, key)
					}
					if key != "subjects" && key != "targets" && key != "ports" {
						return nil, fmt.Errorf("line %d: unknown rule key %q", lineNo, key)
					}
					ruleListKey = key
					continue
				}
				if err := applyRuleKV(curRule, key, val, lineNo); err != nil {
					return nil, err
				}
				continue
			}
			if curRule == nil {
				return nil, fmt.Errorf("line %d: unexpected line in rules before '- '", lineNo)
			}
			key, val, ok := splitKV(trimmed)
			if !ok {
				return nil, fmt.Errorf("line %d: expected key: value in rule", lineNo)
			}
			if val != "" {
				ruleListKey = ""
				if err := applyRuleKV(curRule, key, val, lineNo); err != nil {
					return nil, err
				}
			} else if key == "action" || key == "deny" {
				return nil, fmt.Errorf("line %d: %q is forbidden in rules; RBAC is allow-only, default-deny", lineNo, key)
			} else if key == "subjects" || key == "targets" || key == "ports" {
				ruleListKey = key
			} else {
				return nil, fmt.Errorf("line %d: unknown rule key %q", lineNo, key)
			}

		default:
			return nil, fmt.Errorf("line %d: unexpected indented line", lineNo)
		}
	}

	if !allowedPortsSeen {
		p.AllowedPorts = []int{22}
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return p, nil
}

func applyRuleKV(r *Rule, key, val string, lineNo int) error {
	switch key {
	case "subjects":
		list, err := parseStringList(val)
		if err != nil {
			return fmt.Errorf("line %d: rule.subjects: %w", lineNo, err)
		}
		r.Subjects = append(r.Subjects, list...)
	case "targets":
		list, err := parseStringList(val)
		if err != nil {
			return fmt.Errorf("line %d: rule.targets: %w", lineNo, err)
		}
		r.Targets = append(r.Targets, list...)
	case "ports":
		ports, err := parsePortList(val)
		if err != nil {
			return fmt.Errorf("line %d: rule.ports: %w", lineNo, err)
		}
		r.Ports = append(r.Ports, ports...)
	case "action", "deny":
		return fmt.Errorf("line %d: %q is forbidden in rules; RBAC is allow-only, default-deny", lineNo, key)
	default:
		return fmt.Errorf("line %d: unknown rule key %q", lineNo, key)
	}
	return nil
}

// Validate checks all security invariants on the RBAC policy.
func (p *Policy) Validate() error {
	if p == nil {
		return errors.New("rbac policy is nil")
	}
	if len(p.AllowedPorts) == 0 {
		return errors.New("allowed_ports must contain at least one port")
	}
	for _, port := range p.AllowedPorts {
		if port < 1 || port > 65535 {
			return fmt.Errorf("invalid allowed_ports entry %d", port)
		}
	}

	for user, groups := range p.Users {
		for _, g := range groups {
			if HasReservedPrefix(g) {
				return fmt.Errorf("static user %q group %q uses reserved prefix (oidc- or ldap-)", user, g)
			}
		}
	}
	for groupName, globs := range p.Targets {
		if HasReservedPrefix(groupName) {
			return fmt.Errorf("static target group %q uses reserved prefix (oidc- or ldap-)", groupName)
		}
		if len(globs) == 0 {
			return fmt.Errorf("static target group %q must define at least one host pattern", groupName)
		}
	}

	if p.LDAP != nil {
		if !strings.HasPrefix(p.LDAP.URL, "ldaps://") {
			return fmt.Errorf("ldap.url %q must use ldaps:// (plaintext ldap:// is rejected)", p.LDAP.URL)
		}
		if strings.TrimSpace(p.LDAP.BaseDN) == "" {
			return errors.New("ldap.base_dn is required")
		}
		if strings.TrimSpace(p.LDAP.AuthBindUser) == "" {
			return errors.New("ldap.auth_bind_user is required")
		}
		if strings.TrimSpace(p.LDAP.BindPasswordEnv) == "" {
			return errors.New("ldap.bind_password_env is required")
		}
		if p.LDAP.Timeout <= 0 {
			return errors.New("ldap.timeout must be > 0")
		}
		if p.LDAP.CacheTTL < 0 {
			return errors.New("ldap.cache_ttl must be >= 0")
		}
	}

	staticUserGroups := make(map[string]struct{})
	for _, groups := range p.Users {
		for _, g := range groups {
			staticUserGroups[strings.TrimSpace(g)] = struct{}{}
		}
	}

	for i, r := range p.Rules {
		if len(r.Subjects) == 0 {
			return fmt.Errorf("rule[%d]: subjects must not be empty", i)
		}
		if len(r.Targets) == 0 {
			return fmt.Errorf("rule[%d]: targets must not be empty", i)
		}
		for _, s := range r.Subjects {
			if strings.HasPrefix(s, "@") {
				name := strings.TrimPrefix(s, "@")
				if !HasReservedPrefix(name) {
					if _, ok := staticUserGroups[name]; !ok {
						return fmt.Errorf("rule[%d]: undefined static subject group %q", i, s)
					}
				}
			}
		}
		for _, t := range r.Targets {
			if strings.HasPrefix(t, "@") {
				name := strings.TrimPrefix(t, "@")
				if !HasReservedPrefix(name) {
					if _, ok := p.Targets[name]; !ok {
						return fmt.Errorf("rule[%d]: undefined static target group %q", i, t)
					}
				}
			}
		}
		for _, port := range r.Ports {
			if port < 1 || port > 65535 {
				return fmt.Errorf("rule[%d]: invalid port %d", i, port)
			}
		}
	}
	return nil
}

// HasReservedPrefix reports whether name starts with a reserved external prefix.
func HasReservedPrefix(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	for _, prefix := range ReservedPrefixes {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

func parsePort(raw string) (int, error) {
	v := unquote(raw)
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("invalid port %q", v)
	}
	return n, nil
}

func parsePortList(val string) ([]int, error) {
	items, err := parseStringList(val)
	if err != nil {
		return nil, err
	}
	ports := make([]int, 0, len(items))
	for _, s := range items {
		p, err := parsePort(s)
		if err != nil {
			return nil, err
		}
		ports = append(ports, p)
	}
	return ports, nil
}

func parseStringList(val string) ([]string, error) {
	s := strings.TrimSpace(val)
	if !strings.HasPrefix(s, "[") || !strings.HasSuffix(s, "]") {
		if s == "" {
			return nil, errors.New("empty list")
		}
		return []string{unquote(s)}, nil
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return nil, errors.New("empty list")
	}
	parts := strings.Split(inner, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		item := unquote(p)
		if item == "" {
			continue
		}
		out = append(out, item)
	}
	if len(out) == 0 {
		return nil, errors.New("empty list")
	}
	return out, nil
}

func stripComment(line string) string {
	inSingle, inDouble := false, false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case '#':
			if !inSingle && !inDouble {
				return line[:i]
			}
		}
	}
	return line
}

func countIndent(s string) int {
	n := 0
	for n < len(s) && s[n] == ' ' {
		n++
	}
	return n
}

func splitKV(s string) (key, val string, ok bool) {
	idx := strings.IndexByte(s, ':')
	if idx < 0 {
		return "", "", false
	}
	return strings.TrimSpace(s[:idx]), strings.TrimSpace(s[idx+1:]), true
}

func unquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}
