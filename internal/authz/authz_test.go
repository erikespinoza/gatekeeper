package authz

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

type fakeLDAPResolver struct {
	groups       map[string][]string
	userNetgroup map[string]map[string]bool
	hostNetgroup map[string]map[string]bool
	err          error
}

func (f *fakeLDAPResolver) UserGroups(_ context.Context, username string) ([]string, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.groups[username], nil
}

func (f *fakeLDAPResolver) UserInNetgroup(_ context.Context, netgroup, username string) (bool, error) {
	if f.err != nil {
		return false, f.err
	}
	return f.userNetgroup[netgroup][username], nil
}

func (f *fakeLDAPResolver) HostInNetgroup(_ context.Context, netgroup, host string) (bool, error) {
	if f.err != nil {
		return false, f.err
	}
	return f.hostNetgroup[netgroup][strings.ToLower(host)], nil
}

func TestLoadExamplePolicies(t *testing.T) {
	files := []string{
		"allow-all.yaml.example",
		"yaml-only.yaml.example",
		"ldap-groups.yaml.example",
		"ldap-hybrid.yaml.example",
	}
	for _, name := range files {
		p := filepath.Join("..", "..", "configs", "rbac", name)
		pol, err := LoadPolicyFile(p)
		if err != nil {
			t.Fatalf("LoadPolicyFile(%s) failed: %v", name, err)
		}
		if len(pol.Rules) == 0 {
			t.Fatalf("policy %s parsed 0 rules", name)
		}
	}
}

func TestPolicyValidation_RejectsUnsafeRules(t *testing.T) {
	cases := []struct {
		name string
		yaml string
	}{
		{
			name: "deny forbidden",
			yaml: "rules:\n  - deny: [\"*\"]\n",
		},
		{
			name: "action forbidden",
			yaml: "rules:\n  - action: deny\n    subjects: [\"*\"]\n    targets: [\"*\"]\n",
		},
		{
			name: "oidc prefix banned in static user group",
			yaml: "users:\n  alice:\n    groups: [\"oidc-ops\"]\nrules:\n  - subjects: [\"*\"]\n    targets: [\"*\"]\n",
		},
		{
			name: "ldap prefix banned in static target group",
			yaml: "targets:\n  ldap-prod:\n    - \"*.prod.example.org\"\nrules:\n  - subjects: [\"*\"]\n    targets: [\"*\"]\n",
		},
		{
			name: "plaintext ldap rejected",
			yaml: "ldap:\n  url: \"ldap://ldap.example.org:389\"\n  base_dn: \"dc=example,dc=org\"\n  auth_bind_user: \"cn=ro,dc=example,dc=org\"\nrules:\n  - subjects: [\"*\"]\n    targets: [\"*\"]\n",
		},
		{
			name: "plaintext bind_password rejected",
			yaml: "ldap:\n  url: \"ldaps://ldap.example.org:636\"\n  base_dn: \"dc=example,dc=org\"\n  auth_bind_user: \"cn=ro,dc=example,dc=org\"\n  bind_password: \"secret\"\nrules:\n  - subjects: [\"*\"]\n    targets: [\"*\"]\n",
		},
		{
			name: "undefined static subject group rejected",
			yaml: "rules:\n  - subjects: [\"@ops\"]\n    targets: [\"*\"]\n",
		},
		{
			name: "undefined static target group rejected",
			yaml: "rules:\n  - subjects: [\"*\"]\n    targets: [\"@prod\"]\n",
		},
		{
			name: "negative ldap cache_ttl rejected",
			yaml: "ldap:\n  url: \"ldaps://ldap.example.org:636\"\n  base_dn: \"dc=example,dc=org\"\n  auth_bind_user: \"cn=ro,dc=example,dc=org\"\n  cache_ttl: \"-10s\"\nrules:\n  - subjects: [\"*\"]\n    targets: [\"*\"]\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParsePolicy([]byte(tc.yaml)); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestAuthorize_AllowOnlyAndOverlappingRules(t *testing.T) {
	yamlCfg := `
allowed_ports:
  - 22

users:
  alice:
    groups: ["dev"]

rules:
  - subjects: ["@dev"]
    targets: ["*.example.com"]
  - subjects: ["@dev"]
    targets: ["git.example.com"]
    ports: [22, 2222]
  - subjects: ["@oidc-sre"]
    targets: ["*.prod.example.org"]
`
	pol, err := ParsePolicy([]byte(yamlCfg))
	if err != nil {
		t.Fatalf("ParsePolicy: %v", err)
	}
	authz, err := NewAuthorizer(pol, nil)
	if err != nil {
		t.Fatalf("NewAuthorizer: %v", err)
	}
	ctx := context.Background()

	tests := []struct {
		name  string
		req   Request
		allow bool
	}{
		{
			name:  "dev allowed on wildcard port 22",
			req:   Request{Identity: "alice", TargetHost: "app.example.com", TargetPort: 22},
			allow: true,
		},
		{
			name:  "dev denied on wildcard port 2222",
			req:   Request{Identity: "alice", TargetHost: "app.example.com", TargetPort: 2222},
			allow: false,
		},
		{
			name:  "overlapping more specific rule allows git:2222",
			req:   Request{Identity: "alice", TargetHost: "git.example.com", TargetPort: 2222},
			allow: true,
		},
		{
			name:  "oidc claim group auto-prefixed",
			req:   Request{Identity: "bob", OIDCGroupClaims: []string{"sre"}, TargetHost: "db.prod.example.org", TargetPort: 22},
			allow: true,
		},
		{
			name:  "unmatched user default deny",
			req:   Request{Identity: "mallory", TargetHost: "git.example.com", TargetPort: 22},
			allow: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dec, err := authz.Authorize(ctx, tc.req)
			if err != nil {
				t.Fatalf("Authorize error: %v", err)
			}
			if dec.Allowed != tc.allow {
				t.Fatalf("got Allowed=%v (reason=%q), want %v", dec.Allowed, dec.Reason, tc.allow)
			}
		})
	}
}

func TestAuthorize_LDAPGroupsNetgroupsAndFailClosed(t *testing.T) {
	pol, err := LoadPolicyFile(filepath.Join("..", "..", "configs", "rbac", "ldap-hybrid.yaml.example"))
	if err != nil {
		t.Fatalf("LoadPolicyFile: %v", err)
	}
	resolver := &fakeLDAPResolver{
		groups: map[string][]string{"carol": {"dev"}},
		userNetgroup: map[string]map[string]bool{
			"ssh-admins": {"dave": true},
		},
		hostNetgroup: map[string]map[string]bool{
			"prod-netgroup": {"prod1.internal": true},
		},
	}
	authz, err := NewAuthorizer(pol, resolver)
	if err != nil {
		t.Fatalf("NewAuthorizer: %v", err)
	}
	ctx := context.Background()

	if dec, err := authz.Authorize(ctx, Request{Identity: "carol", TargetHost: "web.dev.example.com", TargetPort: 2222}); err != nil || !dec.Allowed {
		t.Fatalf("expected ldap group dev allowed, got dec=%+v err=%v", dec, err)
	}
	if dec, err := authz.Authorize(ctx, Request{Identity: "dave", TargetHost: "prod1.internal", TargetPort: 22}); err != nil || !dec.Allowed {
		t.Fatalf("expected ldap netgroup allowed, got dec=%+v err=%v", dec, err)
	}
	if dec, err := authz.Authorize(ctx, Request{Identity: "dave", TargetHost: "other.internal", TargetPort: 22}); err != nil || dec.Allowed {
		t.Fatalf("expected non-member host denied, got dec=%+v err=%v", dec, err)
	}

	// Fail closed when LDAP errors.
	resolver.err = errors.New("ldap down")
	dec, err := authz.Authorize(ctx, Request{Identity: "carol", TargetHost: "web.dev.example.com", TargetPort: 22})
	if err == nil || dec.Allowed {
		t.Fatalf("expected fail-closed on ldap error, got dec=%+v err=%v", dec, err)
	}
}

func TestParseNetgroupTriple(t *testing.T) {
	tr, ok := parseNetgroupTriple("(host1.example.org, alice, example.org)")
	if !ok || tr.host != "host1.example.org" || tr.user != "alice" || tr.domain != "example.org" {
		t.Fatalf("unexpected parse result: %+v ok=%v", tr, ok)
	}
	if matchTripleField("", "anyone") {
		t.Fatal("empty field must not match as wildcard (fail-closed)")
	}
	if matchTripleField("-", "anyone") {
		t.Fatal("'-' field should not match")
	}
	if !matchTripleField("alice", "alice") {
		t.Fatal("exact field should match")
	}
	if _, ok := parseNetgroupTriple("invalid"); ok {
		t.Fatal("expected invalid triple to fail")
	}
}

func TestParsePolicy_FlexibleIndentAndBlockRuleLists(t *testing.T) {
	yamlCfg := `
allowed_ports:
  - 22
users:
    alice:
        groups: ["ops"]
targets:
    prod:
        - "web*.example.org"
rules:
  - subjects:
      - "@ops"
    targets:
      - "@prod"
    ports:
      - 22
      - 2222
`
	pol, err := ParsePolicy([]byte(yamlCfg))
	if err != nil {
		t.Fatalf("ParsePolicy() error = %v", err)
	}
	if len(pol.Users["alice"]) != 1 || pol.Users["alice"][0] != "ops" {
		t.Fatalf("unexpected users map: %+v", pol.Users)
	}
	if len(pol.Rules) != 1 || len(pol.Rules[0].Subjects) != 1 || len(pol.Rules[0].Targets) != 1 || len(pol.Rules[0].Ports) != 2 {
		t.Fatalf("unexpected parsed rule: %+v", pol.Rules)
	}
}
