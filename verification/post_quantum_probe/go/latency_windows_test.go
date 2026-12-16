package interop

import (
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/rand"
	"slices"
	"syscall"
	"testing"
	"unsafe"
)

// Standalone host latency measurement; run with -benchtime=200x.
func BenchmarkProvider(b *testing.B) {
	kernel := syscall.NewLazyDLL("kernel32.dll")
	counter := kernel.NewProc("QueryPerformanceCounter")
	readCounter := func(proc *syscall.LazyProc) int64 {
		var value int64
		ok, _, err := proc.Call(uintptr(unsafe.Pointer(&value)))
		if ok == 0 {
			b.Fatal(err)
		}
		return value
	}
	microsecondsPerTick := 1e6 / float64(readCounter(kernel.NewProc("QueryPerformanceFrequency")))
	kem := hpke.MLKEM768X25519()
	key, err := kem.GenerateKey()
	if err != nil {
		b.Fatal(err)
	}
	recipient := key.PublicKey()
	signer, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		b.Fatal(err)
	}
	verifier := signer.PublicKey()
	opts := &mldsa.Options{Context: signContext}
	statement := []byte("CVT synthetic latency sample")
	signature, err := signer.Sign(rand.Reader, statement, opts)
	if err != nil {
		b.Fatal(err)
	}
	info := []byte("CVT synthetic HPKE latency")
	aad := []byte("prefix")
	dek := make([]byte, 32)
	rand.Read(dek)
	enc, s, err := hpke.NewSender(recipient, hpke.HKDFSHA384(), hpke.AES256GCM(), info)
	if err != nil {
		b.Fatal(err)
	}
	wrapped, err := s.Seal(aad, dek)
	if err != nil {
		b.Fatal(err)
	}

	measure := func(name string, run func() error) {
		b.Run(name, func(b *testing.B) {
			samples := make([]int64, 0, b.N)
			for i := 0; i < b.N; i++ {
				start := readCounter(counter)
				err := run()
				samples = append(samples, readCounter(counter)-start)
				if err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()
			slices.Sort(samples)
			b.ReportMetric(float64(samples[(b.N-1)/2])*microsecondsPerTick, "us/p50")
			b.ReportMetric(float64(samples[(b.N*95+99)/100-1])*microsecondsPerTick, "us/p95")
		})
	}
	measure("XWingKeyGen", func() error { _, err := kem.GenerateKey(); return err })
	measure("HPKEWrap", func() error {
		_, sender, err := hpke.NewSender(recipient, hpke.HKDFSHA384(), hpke.AES256GCM(), info)
		if err != nil {
			return err
		}
		_, err = sender.Seal(aad, dek)
		return err
	})
	measure("HPKEUnwrap", func() error {
		r, err := hpke.NewRecipient(enc, key, hpke.HKDFSHA384(), hpke.AES256GCM(), info)
		if err != nil {
			return err
		}
		_, err = r.Open(aad, wrapped)
		return err
	})
	measure("MLDSAKeyGen", func() error { _, err := mldsa.GenerateKey(mldsa.MLDSA65()); return err })
	measure("MLDSASign", func() error { _, err := signer.Sign(rand.Reader, statement, opts); return err })
	measure("MLDSAVerify", func() error { return mldsa.Verify(verifier, statement, signature, opts) })
}
