package interop

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"os"
	"testing"
)

const signContext = "CVT/probe/delivery/1"
const metadata = "fixture.txt\x00text/plain\x00"
const plain = "CVT public migration fixture\n"

func fields(parts ...[]byte) []byte {
	var encoded []byte
	for _, p := range parts {
		encoded = binary.BigEndian.AppendUint32(encoded, uint32(len(p)))
		encoded = append(encoded, p...)
	}
	return encoded
}
func require[T any](t *testing.T, value T, err error) T {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	return value
}
func recipientKey(t *testing.T) hpke.PrivateKey {
	seed := sha256.Sum256([]byte("CVT probe recipient"))
	sk, err := hpke.MLKEM768X25519().NewPrivateKey(seed[:])
	return require(t, sk, err)
}
func signingKey(t *testing.T) *mldsa.PrivateKey {
	seed := sha256.Sum256([]byte("CVT probe sender"))
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed[:])
	return require(t, sk, err)
}

// Check only public bytes. The RFC 7748 scalar after clamping is 2^254.
func checkPublicComponent(u []byte) error {
	curve := ecdh.X25519()
	public, err := curve.NewPublicKey(u)
	if err != nil {
		return err
	}
	probe, err := curve.NewPrivateKey(make([]byte, 32))
	if err != nil {
		return err
	}
	_, err = probe.ECDH(public)
	return err
}
func prefix(t *testing.T, id []byte) []byte {
	rp := recipientKey(t).PublicKey().Bytes()
	sp := signingKey(t).PublicKey().Bytes()
	r := sha256.Sum256(fields([]byte("CVT/KID/1"), []byte("recipient"), []byte("X-Wing"), rp))
	s := sha256.Sum256(fields([]byte("CVT/KID/1"), []byte("signer"), []byte("ML-DSA-65"), sp))
	return bytes.Join([][]byte{[]byte("CVTPQPR1\x01\x02\xff\x01"), id, r[:], {1}, s[:], {1}}, nil)
}
func record(t *testing.T, seal bool, dek, h []byte, role string, count, input []byte) []byte {
	info := fields([]byte("CVT/probe/key"), []byte(role), h)
	key, err := hkdf.Key(sha512.New384, dek, h, string(info), 32)
	block, err2 := aes.NewCipher(require(t, key, err))
	g, err := cipher.NewGCM(require(t, block, err2))
	aead := require(t, g, err)
	aad := fields([]byte("CVT/probe/record"), []byte(role), h, make([]byte, 4), count)
	nonce := make([]byte, 12)
	if seal {
		return aead.Seal(nil, nonce, input, aad)
	}
	out, err := aead.Open(nil, nonce, input, aad)
	return require(t, out, err)
}
func headerHash(p, w []byte) []byte {
	digest := sha512.Sum384(fields([]byte("CVT/probe/header"), p, w, nil))
	return digest[:]
}
func statement(p, h, frames []byte) []byte {
	digest := sha512.Sum512(frames)
	return fields([]byte("CVT/probe/signed"), p, h, digest[:])
}
func sealFixture(t *testing.T) []byte {
	id := make([]byte, 16)
	rand.Read(id)
	p := prefix(t, id)
	dek := make([]byte, 32)
	rand.Read(dek)
	public := recipientKey(t).PublicKey()
	if err := checkPublicComponent(public.Bytes()[1184:]); err != nil {
		t.Fatal(err)
	}
	enc, s, err := hpke.NewSender(public, hpke.HKDFSHA384(), hpke.AES256GCM(), fields([]byte("CVT/probe/wrap"), p))
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := s.Seal(fields(p, nil), dek)
	w := append(enc, require(t, wrapped, err)...)
	h := headerHash(p, w)
	count := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, uint32(len(plain))), 1)
	manifest := append(bytes.Clone(count), []byte(metadata)...)
	frames := record(t, true, dek, h, "manifest", nil, manifest)
	frames = append(frames, record(t, true, dek, h, "chunk", count[4:], []byte(plain))...)
	digest := sha512.Sum512(frames)
	frames = append(frames, record(t, true, dek, h, "end", count[4:], append(bytes.Clone(count), digest[:]...))...)
	sig, err := signingKey(t).Sign(rand.Reader, statement(p, h, frames), &mldsa.Options{Context: signContext})
	return bytes.Join([][]byte{p, w, frames, require(t, sig, err)}, nil)
}

// This oracle accepts only the agreed synthetic message and metadata.
func checkFixture(t *testing.T, data []byte) {
	t.Helper()
	const manifestLen = 8 + len(metadata) + 16
	const chunkLen = len(plain) + 16
	const endLen = 8 + 64 + 16
	if len(data) != 94+1168+manifestLen+chunkLen+endLen+3309 {
		t.Fatal("unexpected test object size")
	}
	p := data[:94]
	w := data[94 : 94+1168]
	frames := data[94+1168 : len(data)-3309]
	if !bytes.Equal(p, prefix(t, p[12:28])) {
		t.Fatal("unexpected identities or policy")
	}
	h := headerHash(p, w)
	if err := mldsa.Verify(signingKey(t).PublicKey(), statement(p, h, frames), data[len(data)-3309:], &mldsa.Options{Context: signContext}); err != nil {
		t.Fatal(err)
	}
	if err := checkPublicComponent(w[1088:1120]); err != nil {
		t.Fatal(err)
	}
	r, err := hpke.NewRecipient(w[:1120], recipientKey(t), hpke.HKDFSHA384(), hpke.AES256GCM(), fields([]byte("CVT/probe/wrap"), p))
	dek, err := require(t, r, err).Open(fields(p, nil), w[1120:])
	require(t, dek, err)
	manifest := record(t, false, dek, h, "manifest", nil, frames[:manifestLen])
	count := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, uint32(len(plain))), 1)
	if !bytes.Equal(manifest, append(bytes.Clone(count), []byte(metadata)...)) {
		t.Fatal("manifest mismatch")
	}
	end := record(t, false, dek, h, "end", count[4:], frames[manifestLen+chunkLen:])
	digest := sha512.Sum512(frames[:manifestLen+chunkLen])
	if !bytes.Equal(end, append(bytes.Clone(count), digest[:]...)) {
		t.Fatal("end mismatch")
	}
	if string(record(t, false, dek, h, "chunk", count[4:], frames[manifestLen:manifestLen+chunkLen])) != plain {
		t.Fatal("content mismatch")
	}
}
func TestGoWrites(t *testing.T) {
	object := sealFixture(t)
	checkFixture(t, object)
	if out := os.Getenv("CVT_PQ_GO_FIXTURE_OUT"); out != "" {
		f, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.Write(object); err != nil {
			t.Fatal(err)
		}
		if err = f.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
func TestRustWritesGoReads(t *testing.T) {
	object, err := os.ReadFile("../fixtures/rust-signed.probe")
	checkFixture(t, require(t, object, err))
	if path := os.Getenv("CVT_PQ_RUST_FIXTURE_IN"); path != "" {
		fresh, err := os.ReadFile(path)
		checkFixture(t, require(t, fresh, err))
	}
}
func TestGoRejectsNonContributoryX25519(t *testing.T) {
	pk := bytes.Clone(recipientKey(t).PublicKey().Bytes())
	clear(pk[1184:])
	low, err := hpke.MLKEM768X25519().NewPublicKey(pk)
	if err == nil {
		_, _, err = hpke.NewSender(low, hpke.HKDFSHA384(), hpke.AES256GCM(), nil)
	}
	if err == nil {
		t.Fatal("candidate behavior changed: repeat differential review")
	}
}

func TestReceiverProfile(t *testing.T) {
	for _, n := range []int{31, 33} {
		if _, err := hpke.MLKEM768X25519().NewPrivateKey(make([]byte, n)); err == nil {
			t.Fatal("unexpected seed length")
		}
	}
	for _, first := range []byte{0, 1} {
		for _, high := range []byte{0, 128} {
			u := make([]byte, 32)
			u[0], u[31] = first, high
			if checkPublicComponent(u) == nil {
				t.Fatal("accepted low-order component")
			}
		}
	}
}
