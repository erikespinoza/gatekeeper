package authz

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/erikespinoza/gatekeeper/internal/tlsx"
)

const (
	maxNetgroupDepth = 16
	maxLDAPCacheSize = 4096
)

type ldapCacheEntry struct {
	groups    []string
	member    bool
	expiresAt time.Time
}

// LiveLDAPResolver queries an LDAPS directory using TLS 1.3 (with TLS 1.2
// AEAD/ECDHE and X25519/P-256 fallback) and bounded timeouts on every dial and search.
type LiveLDAPResolver struct {
	cfg     *LDAPConfig
	rootCAs *x509.CertPool
	now     func() time.Time

	cacheMu sync.Mutex
	cache   map[string]ldapCacheEntry
}

func (r *LiveLDAPResolver) cacheGet(key string) (ldapCacheEntry, bool) {
	if r.cfg.CacheTTL <= 0 {
		return ldapCacheEntry{}, false
	}
	now := r.now()
	r.cacheMu.Lock()
	defer r.cacheMu.Unlock()
	ent, ok := r.cache[key]
	if !ok {
		return ldapCacheEntry{}, false
	}
	if !ent.expiresAt.After(now) {
		delete(r.cache, key)
		return ldapCacheEntry{}, false
	}
	return ent, true
}

func (r *LiveLDAPResolver) cachePut(key string, ent ldapCacheEntry) {
	if r.cfg.CacheTTL <= 0 {
		return
	}
	now := r.now()
	ent.expiresAt = now.Add(r.cfg.CacheTTL)
	r.cacheMu.Lock()
	defer r.cacheMu.Unlock()
	if r.cache == nil {
		r.cache = make(map[string]ldapCacheEntry)
	}
	if len(r.cache) >= maxLDAPCacheSize {
		for k, v := range r.cache {
			if !v.expiresAt.After(now) {
				delete(r.cache, k)
			}
		}
		if len(r.cache) >= maxLDAPCacheSize {
			return
		}
	}
	r.cache[key] = ent
}

// NewLiveLDAPResolver validates the LDAP configuration and loads any custom CA
// certificate bundle. When ca_cert_file is omitted, system ca-certificates are used.
func NewLiveLDAPResolver(cfg *LDAPConfig) (*LiveLDAPResolver, error) {
	if cfg == nil {
		return nil, errors.New("ldap config is nil")
	}
	if !strings.HasPrefix(cfg.URL, "ldaps://") {
		return nil, fmt.Errorf("ldap.url %q must use ldaps://", cfg.URL)
	}
	if cfg.Timeout <= 0 {
		return nil, errors.New("ldap.timeout must be > 0")
	}
	var rootCAs *x509.CertPool
	if cfg.CACertFile != "" {
		pool, err := tlsx.LoadCertPool([]string{cfg.CACertFile})
		if err != nil {
			return nil, fmt.Errorf("load ldap ca_cert_file: %w", err)
		}
		rootCAs = pool
	}
	return &LiveLDAPResolver{
		cfg:     cfg,
		rootCAs: rootCAs,
		now:     time.Now,
	}, nil
}

func (r *LiveLDAPResolver) dialAndBind(ctx context.Context) (*ldap.Conn, error) {
	bindPass := os.Getenv(r.cfg.BindPasswordEnv)
	if bindPass == "" {
		return nil, fmt.Errorf("ldap bind password env %q is not set", r.cfg.BindPasswordEnv)
	}
	dialer := &net.Dialer{Timeout: r.cfg.Timeout}
	if deadline, ok := ctx.Deadline(); ok {
		dialer.Deadline = deadline
	}
	tlsCfg := tlsx.NewClientConfig(r.rootCAs)
	// Allow TLS 1.2 (AEAD/ECDHE only) and X25519/P-256 fallback strictly for
	// older LDAP/AD servers; TLS 1.3 + PQ hybrid groups remain first/preferred.
	tlsCfg.MinVersion = tls.VersionTLS12
	tlsCfg.CurvePreferences = append(tlsCfg.CurvePreferences, tls.X25519, tls.CurveP256)
	tlsCfg.CipherSuites = []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
		tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
	}
	conn, err := ldap.DialURL(
		r.cfg.URL,
		ldap.DialWithDialer(dialer),
		ldap.DialWithTLSConfig(tlsCfg),
	)
	if err != nil {
		return nil, fmt.Errorf("dial ldaps %q: %w", r.cfg.URL, err)
	}
	conn.SetTimeout(r.cfg.Timeout)
	if err := conn.Bind(r.cfg.AuthBindUser, bindPass); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("ldap bind %q: %w", r.cfg.AuthBindUser, err)
	}
	return conn, nil
}

func (r *LiveLDAPResolver) searchTimeLimit() int {
	return max(1, int(r.cfg.Timeout.Seconds()))
}

// UserGroups returns unprefixed CNs of regular LDAP groups containing username.
// Supports posixGroup (memberUid), groupOfNames (member), and
// groupOfUniqueNames (uniqueMember).
func (r *LiveLDAPResolver) UserGroups(ctx context.Context, username string) ([]string, error) {
	if r.cfg.GroupBaseDN == "" {
		return nil, nil
	}
	cacheKey := "ug:" + username
	if ent, ok := r.cacheGet(cacheKey); ok {
		return append([]string(nil), ent.groups...), nil
	}
	conn, err := r.dialAndBind(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	escapedUser := ldap.EscapeFilter(username)
	parts := []string{
		fmt.Sprintf("(&(objectClass=posixGroup)(memberUid=%s))", escapedUser),
	}

	if userDN, err := r.findUserDN(conn, escapedUser); err == nil && userDN != "" {
		escapedDN := ldap.EscapeFilter(userDN)
		parts = append(parts,
			fmt.Sprintf("(&(objectClass=groupOfNames)(member=%s))", escapedDN),
			fmt.Sprintf("(&(objectClass=groupOfUniqueNames)(uniqueMember=%s))", escapedDN),
		)
	}

	filter := "(|" + strings.Join(parts, "") + ")"
	req := ldap.NewSearchRequest(
		r.cfg.GroupBaseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, r.searchTimeLimit(), false,
		filter,
		[]string{"cn"},
		nil,
	)
	res, err := conn.Search(req)
	if err != nil {
		return nil, fmt.Errorf("ldap group search: %w", err)
	}

	seen := make(map[string]struct{}, len(res.Entries))
	groups := make([]string, 0, len(res.Entries))
	for _, entry := range res.Entries {
		cn := strings.TrimSpace(entry.GetAttributeValue("cn"))
		if cn == "" {
			continue
		}
		if _, ok := seen[cn]; !ok {
			seen[cn] = struct{}{}
			groups = append(groups, cn)
		}
	}
	r.cachePut(cacheKey, ldapCacheEntry{groups: append([]string(nil), groups...)})
	return groups, nil
}

func (r *LiveLDAPResolver) findUserDN(conn *ldap.Conn, escapedUser string) (string, error) {
	filter := fmt.Sprintf("(&(|(objectClass=person)(objectClass=posixAccount)(objectClass=user))(|(uid=%s)(sAMAccountName=%s)(cn=%s)))", escapedUser, escapedUser, escapedUser)
	req := ldap.NewSearchRequest(
		r.cfg.BaseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, r.searchTimeLimit(), false,
		filter,
		[]string{"dn"},
		nil,
	)
	res, err := conn.Search(req)
	if err != nil || len(res.Entries) != 1 {
		return "", err
	}
	return res.Entries[0].DN, nil
}

// UserInNetgroup checks RFC 2307 nisNetgroup membership with cycle protection.
func (r *LiveLDAPResolver) UserInNetgroup(ctx context.Context, netgroup, username string) (bool, error) {
	if r.cfg.UserNetgroupDN == "" {
		return false, nil
	}
	cacheKey := "ung:" + netgroup + ":" + username
	if ent, ok := r.cacheGet(cacheKey); ok {
		return ent.member, nil
	}
	conn, err := r.dialAndBind(ctx)
	if err != nil {
		return false, err
	}
	defer conn.Close()

	found, err := r.searchNetgroup(conn, r.cfg.UserNetgroupDN, netgroup, func(t netgroupTriple) bool {
		return matchTripleField(t.user, username)
	}, map[string]bool{}, 0)
	if err != nil {
		return false, err
	}
	r.cachePut(cacheKey, ldapCacheEntry{member: found})
	return found, nil
}

// HostInNetgroup checks RFC 2307 nisNetgroup host membership with cycle protection.
func (r *LiveLDAPResolver) HostInNetgroup(ctx context.Context, netgroup, host string) (bool, error) {
	if r.cfg.HostNetgroupDN == "" {
		return false, nil
	}
	lowerHost := strings.ToLower(strings.TrimSpace(host))
	cacheKey := "hng:" + netgroup + ":" + lowerHost
	if ent, ok := r.cacheGet(cacheKey); ok {
		return ent.member, nil
	}
	conn, err := r.dialAndBind(ctx)
	if err != nil {
		return false, err
	}
	defer conn.Close()

	found, err := r.searchNetgroup(conn, r.cfg.HostNetgroupDN, netgroup, func(t netgroupTriple) bool {
		return matchTripleField(strings.ToLower(t.host), lowerHost)
	}, map[string]bool{}, 0)
	if err != nil {
		return false, err
	}
	r.cachePut(cacheKey, ldapCacheEntry{member: found})
	return found, nil
}

func (r *LiveLDAPResolver) searchNetgroup(
	conn *ldap.Conn,
	baseDN, name string,
	match func(netgroupTriple) bool,
	visited map[string]bool,
	depth int,
) (bool, error) {
	if depth > maxNetgroupDepth {
		return false, fmt.Errorf("netgroup %q exceeded max nesting depth %d", name, maxNetgroupDepth)
	}
	key := strings.ToLower(strings.TrimSpace(name))
	if key == "" || visited[key] {
		return false, nil
	}
	visited[key] = true

	filter := fmt.Sprintf("(&(objectClass=nisNetgroup)(cn=%s))", ldap.EscapeFilter(name))
	req := ldap.NewSearchRequest(
		baseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, r.searchTimeLimit(), false,
		filter,
		[]string{"nisNetgroupTriple", "memberNisNetgroup"},
		nil,
	)
	res, err := conn.Search(req)
	if err != nil {
		return false, fmt.Errorf("ldap netgroup search %q: %w", name, err)
	}

	var children []string
	for _, entry := range res.Entries {
		for _, rawTriple := range entry.GetAttributeValues("nisNetgroupTriple") {
			t, ok := parseNetgroupTriple(rawTriple)
			if ok && match(t) {
				return true, nil
			}
		}
		children = append(children, entry.GetAttributeValues("memberNisNetgroup")...)
	}
	for _, child := range children {
		found, err := r.searchNetgroup(conn, baseDN, child, match, visited, depth+1)
		if err != nil {
			return false, err
		}
		if found {
			return true, nil
		}
	}
	return false, nil
}

type netgroupTriple struct {
	host   string
	user   string
	domain string
}

func parseNetgroupTriple(raw string) (netgroupTriple, bool) {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(s, "(") || !strings.HasSuffix(s, ")") {
		return netgroupTriple{}, false
	}
	parts := strings.Split(s[1:len(s)-1], ",")
	if len(parts) != 3 {
		return netgroupTriple{}, false
	}
	return netgroupTriple{
		host:   strings.TrimSpace(parts[0]),
		user:   strings.TrimSpace(parts[1]),
		domain: strings.TrimSpace(parts[2]),
	}, true
}

func matchTripleField(field, value string) bool {
	if field == "-" || field == "" {
		return false
	}
	return field == value
}
