package interop

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func TestDetachedFileManifest(t *testing.T) {
	sk := signingKey(t)
	pk := sk.PublicKey()
	id := sha256.Sum256(fields([]byte("CVT/KID/1"), []byte("signer"), []byte("ML-DSA-65"), pk.Bytes()))
	digest := sha512.Sum512([]byte(plain))
	manifest := append([]byte("CVTPQFS1\x01\x01\xff\x01"), id[:]...)
	manifest = binary.BigEndian.AppendUint64(manifest, uint64(len(plain)))
	manifest = append(manifest, digest[:]...)
	opts := &mldsa.Options{Context: "CVT/probe/file-manifest/1"}
	der, err := x509.MarshalPKIXPublicKey(pk)
	require(t, der, err)
	if dir := os.Getenv("CVT_PQ_MANIFEST_OUT"); dir != "" {
		sig, err := sk.Sign(rand.Reader, manifest, opts)
		for name, data := range map[string][]byte{"signer.der": der, "message.txt": []byte(plain), "manifest.cvtsig": append(bytes.Clone(manifest), require(t, sig, err)...)} {
			f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = f.Write(data); err != nil {
				t.Fatal(err)
			}
			if err = f.Close(); err != nil {
				t.Fatal(err)
			}
		}
	}
	wire, err := os.ReadFile("../fixtures/manifest.cvtsig")
	require(t, wire, err)
	if len(wire) != len(manifest)+3309 || !bytes.Equal(wire[:len(manifest)], manifest) {
		t.Fatal("manifest mismatch")
	}
	if err = mldsa.Verify(pk, manifest, wire[len(manifest):], opts); err != nil {
		t.Fatal(err)
	}
}
