package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/erikespinoza/gatekeeper/internal/acme"
	"github.com/erikespinoza/gatekeeper/internal/audit"
	"github.com/erikespinoza/gatekeeper/internal/auth"
	"github.com/erikespinoza/gatekeeper/internal/authz"
	"github.com/erikespinoza/gatekeeper/internal/config"
	"github.com/erikespinoza/gatekeeper/internal/httpx"
	"github.com/erikespinoza/gatekeeper/internal/relayv4"
	"github.com/erikespinoza/gatekeeper/internal/server"
	"github.com/erikespinoza/gatekeeper/internal/tlsx"
)

func main() {
	cfgPath := flag.String("config", "/etc/gatekeeper/config.yaml", "path to gatekeeper YAML config")
	flag.Parse()

	if err := run(*cfgPath); err != nil {
		fmt.Fprintf(os.Stderr, "gatekeeper: %v\n", err)
		os.Exit(1)
	}
}

func run(cfgPath string) error {
	cfg, err := config.LoadFile(cfgPath)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	auditLog := audit.New(os.Stderr)
	metrics := &httpx.Metrics{}

	proxyCfg, err := httpx.NewProxyConfig(cfg.Server.TrustedProxyCIDRs)
	if err != nil {
		return err
	}
	obsAllowlist, err := httpx.ParseAllowlist(cfg.Server.ObservabilityAllowedCIDRs)
	if err != nil {
		return err
	}

	var reloader *tlsx.CertReloader
	var acmeMgr *acme.Manager
	var http01Srv *http.Server

	if cfg.ACME.Enabled {
		certPath := acme.CertPath(cfg.ACME.StorageDir)
		keyPath := acme.KeyPath(cfg.ACME.StorageDir)
		reloader, _ = tlsx.NewCertReloader(certPath, keyPath)
		acmeMgr, err = acme.NewManager(cfg.ACME, reloader, logger)
		if err != nil {
			return err
		}
		if cfg.UsesHTTP01() {
			http01Ln, err := net.Listen("tcp", cfg.ACME.HTTP01ListenAddr)
			if err != nil {
				return fmt.Errorf("listen http-01 %q: %w", cfg.ACME.HTTP01ListenAddr, err)
			}
			http01Srv = &http.Server{
				Addr:              cfg.ACME.HTTP01ListenAddr,
				Handler:           acmeMgr.HTTP01Handler(),
				ReadHeaderTimeout: 10 * time.Second,
				ReadTimeout:       15 * time.Second,
				WriteTimeout:      15 * time.Second,
				IdleTimeout:       30 * time.Second,
			}
			defer func() {
				if http01Srv != nil {
					_ = http01Srv.Close()
				}
			}()
			go func() {
				logger.Info("starting acme http-01 listener", "addr", cfg.ACME.HTTP01ListenAddr)
				if err := http01Srv.Serve(http01Ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
					logger.Error("http-01 listener failed", "error", err)
				}
			}()
		}
		if reloader == nil {
			if err := acmeMgr.EnsureCertificate(ctx); err != nil {
				return fmt.Errorf("initial acme issuance: %w", err)
			}
			reloader, err = tlsx.NewCertReloader(certPath, keyPath)
			if err != nil {
				return err
			}
			acmeMgr.SetReloader(reloader)
		} else if err := acmeMgr.EnsureCertificate(ctx); err != nil {
			// A valid certificate is already loaded on disk; keep serving it
			// and let the periodic renewal loop retry instead of blocking startup.
			logger.Warn("initial acme renewal failed; serving existing certificate", "error", err)
		}
		go acmeMgr.RunRenewalLoop(ctx)
	} else {
		reloader, err = tlsx.NewCertReloader(cfg.TLS.CertFile, cfg.TLS.KeyFile)
		if err != nil {
			return err
		}
	}

	var caStore *tlsx.CAStore
	if cfg.Server.MTLSListenAddr != "" {
		caStore, err = tlsx.NewCAStore(cfg.TLS.ClientCACerts, cfg.TLS.ClientCAURLs, nil)
		if err != nil {
			return err
		}
		if err := caStore.Refresh(ctx); err != nil {
			return fmt.Errorf("initial client CA load: %w", err)
		}
		logger.Info("client CA store loaded", "files", len(cfg.TLS.ClientCACerts), "urls", len(cfg.TLS.ClientCAURLs))
		caStore.StartRefreshLoop(ctx, 6*time.Hour, func(err error) {
			logger.Error("client CA refresh failed", "error", err)
		})
	}

	var oidcProvider *auth.OIDCProvider
	if cfg.OIDC.IssuerURL != "" {
		oidcProvider, err = auth.NewOIDCProvider(ctx, auth.OIDCConfig{
			IssuerURL:    cfg.OIDC.IssuerURL,
			ClientID:     cfg.OIDC.ClientID,
			ClientSecret: os.Getenv(cfg.OIDC.ClientSecretEnv),
			RedirectURI:  cfg.OIDC.RedirectURI,
			Scopes:       cfg.OIDC.Scopes,
			CACertFile:   cfg.OIDC.CACertFile,
			Timeout:      cfg.OIDC.Timeout,
		})
		if err != nil {
			return fmt.Errorf("init oidc: %w", err)
		}
	}

	var authorizer *authz.Authorizer
	if cfg.RBACPolicyFile != "" {
		pol, err := authz.LoadPolicyFile(cfg.RBACPolicyFile)
		if err != nil {
			return err
		}
		var resolver authz.LDAPResolver
		if pol.LDAP != nil {
			resolver, err = authz.NewLiveLDAPResolver(pol.LDAP)
			if err != nil {
				return err
			}
		}
		authorizer, err = authz.NewAuthorizer(pol, resolver)
		if err != nil {
			return err
		}
	}

	sessions := auth.NewSessionStore()
	go func() {
		ticker := time.NewTicker(15 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				sessions.PruneExpired()
				metrics.ActiveSessions.Store(int64(sessions.Count()))
			}
		}
	}()
	relayMgr := relayv4.NewManager(cfg.Server.MaxSessions, cfg.Server.MaxSessionAge, cfg.Server.DialTimeout)
	relayMgr.ReconnectGrace = cfg.Server.ReconnectGrace

	srv := &server.Server{
		Config:     cfg,
		Sessions:   sessions,
		OIDC:       oidcProvider,
		Authorizer: authorizer,
		Relay:      relayMgr,
		Audit:      auditLog,
		Metrics:    metrics,
		Proxy:      proxyCfg,
		Allowlist:  obsAllowlist,
		Ready: func() bool {
			if reloader == nil {
				return false
			}
			if cfg.Server.MTLSListenAddr != "" && (caStore == nil || caStore.Pool() == nil) {
				return false
			}
			return true
		},
	}

	mainTLS := tlsx.NewServerConfig(tls.NoClientCert, nil)
	mainTLS.GetCertificate = reloader.GetCertificate
	mainHTTP := &http.Server{
		Addr:              cfg.Server.ListenAddr,
		Handler:           srv.MainHandler(),
		TLSConfig:         mainTLS,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	errCh := make(chan error, 2)
	go func() {
		logger.Info("starting main https listener", "addr", cfg.Server.ListenAddr)
		if err := mainHTTP.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("main listener: %w", err)
		}
	}()

	var mtlsHTTP *http.Server
	if cfg.Server.MTLSListenAddr != "" {
		mtlsTLS := tlsx.NewServerConfig(tls.RequireAndVerifyClientCert, caStore.Pool())
		mtlsTLS.GetCertificate = reloader.GetCertificate
		mtlsTLS.GetConfigForClient = caStore.GetConfigForClient(mtlsTLS)
		mtlsHTTP = &http.Server{
			Addr:              cfg.Server.MTLSListenAddr,
			Handler:           srv.MTLSHandler(),
			TLSConfig:         mtlsTLS,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      15 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
		go func() {
			logger.Info("starting mtls listener", "addr", cfg.Server.MTLSListenAddr)
			if err := mtlsHTTP.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("mtls listener: %w", err)
			}
		}()
	}

	select {
	case <-ctx.Done():
		logger.Info("shutting down gatekeeper")
	case err := <-errCh:
		stop()
		return err
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	relayMgr.CloseAll()
	_ = mainHTTP.Shutdown(shutdownCtx)
	if mtlsHTTP != nil {
		_ = mtlsHTTP.Shutdown(shutdownCtx)
	}
	if http01Srv != nil {
		_ = http01Srv.Shutdown(shutdownCtx)
	}
	return nil
}
