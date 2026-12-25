package authz

import (
	"context"
	"fmt"
	"path"
	"slices"
	"strings"
)

// Request describes a single SSH relay authorization check.
type Request struct {
	Identity        string
	Email           string
	OIDCGroupClaims []string
	TargetHost      string
	TargetPort      int
}

// Decision is the result of evaluating a Request against a Policy.
type Decision struct {
	Allowed   bool
	RuleIndex int // -1 when denied
	Reason    string
}

// LDAPResolver resolves regular LDAP user groups and RFC 2307 netgroups.
type LDAPResolver interface {
	UserGroups(ctx context.Context, username string) ([]string, error)
	UserInNetgroup(ctx context.Context, netgroup, username string) (bool, error)
	HostInNetgroup(ctx context.Context, netgroup, host string) (bool, error)
}

// Authorizer evaluates requests against an allow-only, default-deny Policy.
type Authorizer struct {
	policy   *Policy
	resolver LDAPResolver
}

// NewAuthorizer creates an Authorizer. resolver may be nil for non-LDAP policies.
func NewAuthorizer(policy *Policy, resolver LDAPResolver) (*Authorizer, error) {
	if err := policy.Validate(); err != nil {
		return nil, err
	}
	return &Authorizer{
		policy:   policy,
		resolver: resolver,
	}, nil
}

// Authorize evaluates req against all allow rules (OR semantics, default-deny).
// Errors from LDAP resolution fail closed (Allowed: false).
func (a *Authorizer) Authorize(ctx context.Context, req Request) (Decision, error) {
	identity := strings.TrimSpace(req.Identity)
	host := strings.ToLower(strings.TrimSpace(req.TargetHost))
	if identity == "" {
		return Decision{Allowed: false, RuleIndex: -1, Reason: "empty identity"}, nil
	}
	if host == "" {
		return Decision{Allowed: false, RuleIndex: -1, Reason: "empty target host"}, nil
	}
	if req.TargetPort < 1 || req.TargetPort > 65535 {
		return Decision{Allowed: false, RuleIndex: -1, Reason: "invalid target port"}, nil
	}

	// Build local subject tags: static YAML groups + auto-prefixed OIDC groups.
	subjectSet := make(map[string]struct{})
	for _, g := range a.policy.Users[identity] {
		subjectSet["@"+g] = struct{}{}
	}
	for _, g := range req.OIDCGroupClaims {
		if g = strings.TrimSpace(g); g != "" {
			subjectSet["@"+OIDCPrefix+g] = struct{}{}
		}
	}

	ldapGroupsLoaded := false
	ldapGroups := make(map[string]struct{})

	loadLDAPGroups := func() error {
		if ldapGroupsLoaded {
			return nil
		}
		ldapGroupsLoaded = true
		if a.resolver == nil || a.policy.LDAP == nil || a.policy.LDAP.GroupBaseDN == "" {
			return nil
		}
		groups, err := a.resolver.UserGroups(ctx, identity)
		if err != nil {
			return fmt.Errorf("resolve ldap groups for %q: %w", identity, err)
		}
		for _, g := range groups {
			if g = strings.TrimSpace(g); g != "" {
				ldapGroups["@"+LDAPPrefix+g] = struct{}{}
			}
		}
		return nil
	}

	for i, rule := range a.policy.Rules {
		allowedPorts := a.policy.AllowedPorts
		if len(rule.Ports) > 0 {
			allowedPorts = rule.Ports
		}
		if !slices.Contains(allowedPorts, req.TargetPort) {
			continue
		}

		subjMatch, err := a.matchAnySubject(ctx, rule.Subjects, identity, subjectSet, ldapGroups, loadLDAPGroups)
		if err != nil {
			return Decision{Allowed: false, RuleIndex: -1, Reason: "ldap subject error"}, err
		}
		if !subjMatch {
			continue
		}

		tgtMatch, err := a.matchAnyTarget(ctx, rule.Targets, host)
		if err != nil {
			return Decision{Allowed: false, RuleIndex: -1, Reason: "ldap target error"}, err
		}
		if tgtMatch {
			return Decision{Allowed: true, RuleIndex: i, Reason: "matched allow rule"}, nil
		}
	}

	return Decision{Allowed: false, RuleIndex: -1, Reason: "default deny"}, nil
}

func (a *Authorizer) matchAnySubject(
	ctx context.Context,
	subjects []string,
	identity string,
	subjectSet map[string]struct{},
	ldapGroups map[string]struct{},
	loadLDAPGroups func() error,
) (bool, error) {
	for _, s := range subjects {
		if s == "*" {
			return true, nil
		}
		if !strings.HasPrefix(s, "@") {
			if s == identity {
				return true, nil
			}
			continue
		}
		if _, ok := subjectSet[s]; ok {
			return true, nil
		}
		if strings.HasPrefix(s, "@"+LDAPPrefix) {
			if err := loadLDAPGroups(); err != nil {
				return false, err
			}
			if _, ok := ldapGroups[s]; ok {
				return true, nil
			}
			if a.resolver != nil && a.policy.LDAP != nil && a.policy.LDAP.UserNetgroupDN != "" {
				ngName := strings.TrimPrefix(s, "@"+LDAPPrefix)
				ok, err := a.resolver.UserInNetgroup(ctx, ngName, identity)
				if err != nil {
					return false, fmt.Errorf("resolve user netgroup %q: %w", ngName, err)
				}
				if ok {
					return true, nil
				}
			}
		}
	}
	return false, nil
}

func (a *Authorizer) matchAnyTarget(ctx context.Context, targets []string, host string) (bool, error) {
	for _, t := range targets {
		if t == "*" {
			return true, nil
		}
		if strings.HasPrefix(t, "@"+LDAPPrefix) {
			if a.resolver != nil && a.policy.LDAP != nil && a.policy.LDAP.HostNetgroupDN != "" {
				ngName := strings.TrimPrefix(t, "@"+LDAPPrefix)
				ok, err := a.resolver.HostInNetgroup(ctx, ngName, host)
				if err != nil {
					return false, fmt.Errorf("resolve host netgroup %q: %w", ngName, err)
				}
				if ok {
					return true, nil
				}
			}
			continue
		}
		if strings.HasPrefix(t, "@") {
			groupName := strings.TrimPrefix(t, "@")
			for _, pattern := range a.policy.Targets[groupName] {
				if matchHostGlob(pattern, host) {
					return true, nil
				}
			}
			continue
		}
		if matchHostGlob(t, host) {
			return true, nil
		}
	}
	return false, nil
}

func matchHostGlob(pattern, host string) bool {
	p := strings.ToLower(strings.TrimSpace(pattern))
	h := strings.ToLower(strings.TrimSpace(host))
	if p == "*" {
		return true
	}
	matched, err := path.Match(p, h)
	return err == nil && matched
}
