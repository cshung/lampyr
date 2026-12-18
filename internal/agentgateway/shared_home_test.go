// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

package agentgateway

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Azure/fiberd/pkg/handoff"
)

// Two Revisions on one shared Home are served from one Pod address with
// keys the Home derives from one master key, so only the grant UID, which
// is the CapacityGrant's, sets them apart. Each route must still trust its
// own Revision's certificate alone, and a replaced Home Pod, which derives
// the same certificates, must need no reload.
func TestSharedHomeRevisionsAreEachPinnedToTheirOwnCertificate(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPEM, keyPEM, _ := generateTestClientKeyPair(t, priv, "fiber-router", 1)
	srcCert, srcKey := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	for path, data := range map[string][]byte{srcCert: certPEM, srcKey: keyPEM} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	store, err := NewHandoffTLSStore(filepath.Join(dir, "handoff-tls"), srcCert, srcKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	var reloads atomic.Int32
	store.OnReload = func(context.Context) error {
		reloads.Add(1)
		return nil
	}

	const masterKey = 7
	grantUIDs := map[string]string{
		"default/svc-a": "0b6f7c1e-0000-4000-8000-00000000000a",
		"default/svc-b": "0b6f7c1e-0000-4000-8000-00000000000b",
	}
	trustAll := func() {
		t.Helper()
		for revision, uid := range grantUIDs {
			identity, _ := newTestGrantServerIdentity(t, masterKey, uid)
			if err := store.EnsureRevisionTrusted(context.Background(), revision, string(identity.CertPEM)); err != nil {
				t.Fatal(err)
			}
		}
	}
	trustAll()
	before := reloads.Load()
	trustAll()
	if got := reloads.Load(); got != before {
		t.Fatalf("a replaced Home Pod caused %d reloads, want none: its certificates are the same", got-before)
	}

	for revision := range grantUIDs {
		pem, err := os.ReadFile(store.Config().RevisionRoots[revision])
		if err != nil {
			t.Fatal(err)
		}
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM(pem)
		for other, uid := range grantUIDs {
			identity, _ := newTestGrantServerIdentity(t, masterKey, uid)
			leaf, err := x509.ParseCertificate(identity.Cert)
			if err != nil {
				t.Fatal(err)
			}
			_, err = leaf.Verify(x509.VerifyOptions{DNSName: "fiber" + handoff.Suffix, Roots: roots})
			if trusted := err == nil; trusted != (other == revision) {
				t.Errorf("route of %s trusts the certificate of %s = %v", revision, other, trusted)
			}
		}
	}

	dns := NewHandoffDNS(nil)
	for _, routingKey := range []string{"fiber-a", "fiber-b"} {
		if err := dns.Register(routingKey, "10.0.0.1", time.Now().Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	for _, routingKey := range []string{"fiber-a", "fiber-b"} {
		if addr, ok := dns.lookup(routingKey); !ok || addr != netip.MustParseAddr("10.0.0.1") {
			t.Errorf("%s.fiberd = %v, %v, want the shared Home's address", routingKey, addr, ok)
		}
	}
}
