// Package acme provides built-in RFC 8555 certificate management via
// github.com/go-acme/lego/v4 (Let's Encrypt default, optional EAB for CAs like
// ZeroSSL, multi-provider DNS-01 with configurable propagation delay, and
// unprivileged in-process HTTP-01).
package acme

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/go-acme/lego/v4/registration"
)

const (
	accountKeyFile  = "account.key"
	accountMetaFile = "account.json"
	certFileName    = "cert.pem"
	keyFileName     = "key.pem"
)

// EnsureStorageDir creates the ACME state directory with 0700 permissions.
func EnsureStorageDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create acme storage dir %q: %w", dir, err)
	}
	return nil
}

// CertPath returns the path to the stored certificate chain PEM.
func CertPath(dir string) string { return filepath.Join(dir, certFileName) }

// KeyPath returns the path to the stored private key PEM.
func KeyPath(dir string) string { return filepath.Join(dir, keyFileName) }

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := EnsureStorageDir(dir); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file in %q: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename %q -> %q: %w", tmpName, path, err)
	}
	cleanup = false
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func loadOrCreateAccountKey(dir string) (*ecdsa.PrivateKey, error) {
	path := filepath.Join(dir, accountKeyFile)
	if data, err := os.ReadFile(path); err == nil {
		block, _ := pem.Decode(data)
		if block == nil {
			return nil, fmt.Errorf("invalid PEM in %q", path)
		}
		key, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse EC key %q: %w", path, err)
		}
		return key, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read account key %q: %w", path, err)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate acme account key: %w", err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("marshal acme account key: %w", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	if err := writeFileAtomic(path, pemBytes, 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

func loadAccountRegistration(dir string) (*registration.Resource, error) {
	path := filepath.Join(dir, accountMetaFile)
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read account registration %q: %w", path, err)
	}
	var res registration.Resource
	if err := json.Unmarshal(data, &res); err != nil {
		return nil, fmt.Errorf("parse account registration %q: %w", path, err)
	}
	return &res, nil
}

func saveAccountRegistration(dir string, res *registration.Resource) error {
	data, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal account registration: %w", err)
	}
	return writeFileAtomic(filepath.Join(dir, accountMetaFile), data, 0o600)
}
