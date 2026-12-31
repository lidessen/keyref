package secret

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func containsAny(data []byte, alphabet string) bool {
	for _, b := range data {
		if bytes.IndexByte([]byte(alphabet), b) >= 0 {
			return true
		}
	}
	return false
}

func onlyFrom(data []byte, alphabet string) bool {
	for _, b := range data {
		if bytes.IndexByte([]byte(alphabet), b) < 0 {
			return false
		}
	}
	return true
}

func TestGeneratePasswordDefaultsAndBounds(t *testing.T) {
	pw, err := GeneratePassword(GenerateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer pw.Destroy()
	got := pw.Bytes()
	if len(got) != DefaultPasswordLength {
		t.Fatalf("default length = %d, want %d", len(got), DefaultPasswordLength)
	}
	if !onlyFrom(got, genUpper+genLower+genDigit+genSymbols) {
		t.Fatal("default password contains characters outside full alphabet")
	}
	for _, class := range []string{genUpper, genLower, genDigit, genSymbols} {
		if !containsAny(got, class) {
			t.Fatal("default password missing a required character class")
		}
	}

	for _, length := range []int{MinPasswordLength, 16, 32, MaxPasswordLength} {
		for _, charset := range []string{CharsetFull, CharsetAlnum} {
			p, err := GeneratePassword(GenerateOptions{Length: length, Charset: charset})
			if err != nil {
				t.Fatalf("GeneratePassword(len=%d, charset=%s): %v", length, charset, err)
			}
			b := p.Bytes()
			if len(b) != length {
				p.Destroy()
				t.Fatalf("len = %d, want %d", len(b), length)
			}
			allowed := genUpper + genLower + genDigit
			classes := []string{genUpper, genLower, genDigit}
			if charset == CharsetFull {
				allowed += genSymbols
				classes = append(classes, genSymbols)
			}
			if !onlyFrom(b, allowed) {
				p.Destroy()
				t.Fatalf("charset %s contained unexpected character", charset)
			}
			for _, class := range classes {
				if !containsAny(b, class) {
					p.Destroy()
					t.Fatalf("charset %s length %d missing required class", charset, length)
				}
			}
			p.Destroy()
			if p.Bytes() != nil {
				t.Fatal("Destroy did not clear Plaintext")
			}
		}
	}
}

func TestGeneratePasswordInvalidOptions(t *testing.T) {
	for _, length := range []int{-1, 1, 7, 129, 1024} {
		p, err := GeneratePassword(GenerateOptions{Length: length})
		if p != nil || !errors.Is(err, ErrInvalidPasswordLength) {
			t.Fatalf("length %d: got (%v, %v), want ErrInvalidPasswordLength", length, p, err)
		}
	}
	for _, charset := range []string{"hex", "ascii", "FULL", "ALNUM", "symbols"} {
		p, err := GeneratePassword(GenerateOptions{Charset: charset})
		if p != nil || !errors.Is(err, ErrInvalidPasswordCharset) {
			t.Fatalf("charset %q: got (%v, %v), want ErrInvalidPasswordCharset", charset, p, err)
		}
	}
}

func TestGeneratePasswordNoUnsafeCharacters(t *testing.T) {
	forbidden := " \t\r\n\x00\"'`\\$&|;<>(){}[]*?!#~^%/"
	for i := 0; i < 200; i++ {
		p, err := GeneratePassword(GenerateOptions{Length: 32, Charset: CharsetFull})
		if err != nil {
			t.Fatal(err)
		}
		b := p.Bytes()
		if containsAny(b, forbidden) {
			p.Destroy()
			t.Fatal("generated password contained a forbidden character")
		}
		p.Destroy()
	}
	// Alnum must exclude confusing chars 0, O, 1, l, I.
	confusing := "0O1lI"
	for i := 0; i < 200; i++ {
		p, err := GeneratePassword(GenerateOptions{Length: 32, Charset: CharsetAlnum})
		if err != nil {
			t.Fatal(err)
		}
		b := p.Bytes()
		if containsAny(b, confusing) {
			p.Destroy()
			t.Fatal("alnum password contained an ambiguous character")
		}
		p.Destroy()
	}
}

func TestRandIntNRejectionSampling(t *testing.T) {
	// For n = 65 (size of full alphabet), limit = 256 - (256 % 65) = 195.
	// Bytes 195..255 must be rejected and 194 % 65 == 64 returned.
	r := bytes.NewReader([]byte{255, 254, 195, 194})
	got, err := randIntN(r, 65)
	if err != nil {
		t.Fatal(err)
	}
	if got != 194%65 {
		t.Fatalf("randIntN = %d, want %d", got, 194%65)
	}
	if r.Len() != 0 {
		t.Fatalf("expected all rejected bytes to be consumed, %d left", r.Len())
	}
}

type failAfterReader struct {
	remaining int
	err       error
}

func (f *failAfterReader) Read(p []byte) (int, error) {
	if f.remaining <= 0 {
		return 0, f.err
	}
	n := len(p)
	if n > f.remaining {
		n = f.remaining
	}
	for i := 0; i < n; i++ {
		p[i] = 0
	}
	f.remaining -= n
	return n, nil
}

func TestGeneratePasswordRandFailure(t *testing.T) {
	sentinel := errors.New("entropy exhausted")
	for _, after := range []int{0, 2, 10, 18} {
		p, err := generatePassword(&failAfterReader{remaining: after, err: sentinel}, GenerateOptions{Length: 16, Charset: CharsetFull})
		if p != nil || !errors.Is(err, sentinel) {
			t.Fatalf("fail after %d bytes: got (%v, %v), want sentinel error", after, p, err)
		}
	}
	// Immediate EOF during shuffle.
	p, err := generatePassword(&failAfterReader{remaining: 15, err: io.EOF}, GenerateOptions{Length: 16, Charset: CharsetFull})
	if p != nil || !errors.Is(err, io.EOF) {
		t.Fatalf("EOF during generation: got (%v, %v), want io.EOF", p, err)
	}
}

func TestGeneratePasswordDistributionAndUniqueness(t *testing.T) {
	seen := make(map[string]struct{}, 200)
	firstClassCounts := map[string]int{"upper": 0, "lower": 0, "digit": 0, "symbol": 0}
	for i := 0; i < 400; i++ {
		p, err := GeneratePassword(GenerateOptions{Length: 16, Charset: CharsetFull})
		if err != nil {
			t.Fatal(err)
		}
		b := p.Bytes()
		// Test-only uniqueness check (synthetic random values, never logged).
		k := string(b)
		if _, dup := seen[k]; dup {
			p.Destroy()
			t.Fatal("duplicate random password generated")
		}
		seen[k] = struct{}{}
		c := b[0:1]
		switch {
		case containsAny(c, genUpper):
			firstClassCounts["upper"]++
		case containsAny(c, genLower):
			firstClassCounts["lower"]++
		case containsAny(c, genDigit):
			firstClassCounts["digit"]++
		case containsAny(c, genSymbols):
			firstClassCounts["symbol"]++
		}
		p.Destroy()
	}
	// Because of Fisher-Yates shuffling, position 0 must receive every class
	// (not be stuck on genUpper).
	for name, count := range firstClassCounts {
		if count == 0 {
			t.Fatalf("position 0 never received class %q across 400 samples: %v", name, firstClassCounts)
		}
	}
}
