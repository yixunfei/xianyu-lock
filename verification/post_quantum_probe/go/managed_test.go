package interop

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

type managedSignature struct {
	Format    string `json:"format"`
	Version   int    `json:"version"`
	Purpose   string `json:"purpose"`
	Algorithm string `json:"algorithm"`
	Suite     string `json:"suite"`
	KID       string `json:"publicKeyFingerprint"`
	Signature []byte `json:"signature"`
}

func managedMessage(public *mldsa.PublicKey) (string, []byte) {
	id := sha256.Sum256(fields([]byte("CVT/KID/1"), []byte("signer"), []byte("ML-DSA-65"), public.Bytes()))
	kid := hex.EncodeToString(id[:])
	statement := append([]byte("CVT/managed-signature/v1\x01"), kid...)
	statement = binary.BigEndian.AppendUint64(statement, uint64(len(plain)))
	digest := sha512.Sum512([]byte(plain))
	return kid, append(statement, digest[:]...)
}

func TestManagedSignature(t *testing.T) {
	opts := &mldsa.Options{Context: "CVT/managed-signature/ML-DSA-65/v1"}
	key := signingKey(t)
	kid, statement := managedMessage(key.PublicKey())
	if dir := os.Getenv("CVT_PQ_MANAGED_EXCHANGE"); dir != "" {
		sig, err := key.Sign(rand.Reader, statement, opts)
		doc := managedSignature{"cipher_vault_managed_signature_v1", 1, "message", "ml_dsa_65", "ML-DSA-65", kid, require(t, sig, err)}
		data, err := json.Marshal(doc)
		if err := os.WriteFile(filepath.Join(dir, "go.json"), require(t, data, err), 0600); err != nil {
			t.Fatal(err)
		}
	}
	public := key.PublicKey()
	path := "../fixtures/go-managed-signature.json"
	if root := os.Getenv("CVT_PQ_MANAGED_APP"); root != "" {
		keyPEM, err := os.ReadFile(filepath.Join(root, "app.pem"))
		block, tail := pem.Decode(require(t, keyPEM, err))
		if block == nil || block.Type != "PUBLIC KEY" || len(tail) != 0 {
			t.Fatal("invalid public PEM")
		}
		pk, err := x509.ParsePKIXPublicKey(block.Bytes)
		var ok bool
		public, ok = require(t, pk, err).(*mldsa.PublicKey)
		if !ok {
			t.Fatal("expected ML-DSA public key")
		}
		path = filepath.Join(root, "app.json")
	}
	kid, statement = managedMessage(public)
	raw, err := os.ReadFile(path)
	var doc managedSignature
	if err := json.Unmarshal(require(t, raw, err), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Format != "cipher_vault_managed_signature_v1" || doc.Version != 1 || doc.Algorithm != "ml_dsa_65" || doc.Suite != "ML-DSA-65" || doc.Purpose != "message" || doc.KID != kid {
		t.Fatal("unexpected managed signature identity, type or purpose")
	}
	if err := mldsa.Verify(public, statement, doc.Signature, opts); err != nil {
		t.Fatal(err)
	}
}
