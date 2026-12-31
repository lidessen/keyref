package secret

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
)

const (
	// MinPasswordLength is the shortest password GeneratePassword will produce.
	MinPasswordLength = 8
	// MaxPasswordLength is the longest password GeneratePassword will produce.
	MaxPasswordLength = 128
	// DefaultPasswordLength is used when GenerateOptions.Length is 0.
	DefaultPasswordLength = 16

	// CharsetFull includes uppercase, lowercase, digits, and safe ASCII symbols.
	CharsetFull = "full"
	// CharsetAlnum includes uppercase, lowercase, and digits (excluding 0, O, 1, l, I).
	CharsetAlnum = "alnum"
)

// Ambiguous characters (0, O, 1, l, I) are excluded for readability.
// Symbols avoid whitespace, quotes, backslash, CR/LF/NUL, braces, and shell
// metacharacters.
const (
	genUpper   = "ABCDEFGHJKLMNPQRSTUVWXYZ"
	genLower   = "abcdefghijkmnopqrstuvwxyz"
	genDigit   = "23456789"
	genSymbols = "-_.+=@:,"
)

var (
	// ErrInvalidPasswordLength reports a password length outside 8..128.
	ErrInvalidPasswordLength = errors.New("secret: password length must be between 8 and 128")
	// ErrInvalidPasswordCharset reports an unsupported charset name.
	ErrInvalidPasswordCharset = errors.New("secret: password charset must be \"full\" or \"alnum\"")
)

// GenerateOptions configures GeneratePassword.
type GenerateOptions struct {
	Length  int    // 0 means DefaultPasswordLength (16); otherwise 8..128.
	Charset string // "" means CharsetFull ("full"); otherwise "full" or "alnum".
}

// GeneratePassword creates a cryptographically random password stored directly
// in guarded memory (Plaintext). The caller must call Destroy when done.
//
// It uses crypto/rand with unbiased rejection sampling for both character
// selection and Fisher-Yates shuffling, guaranteeing at least one character
// from each required class of the selected charset.
func GeneratePassword(opts GenerateOptions) (*Plaintext, error) {
	return generatePassword(rand.Reader, opts)
}

func generatePassword(r io.Reader, opts GenerateOptions) (*Plaintext, error) {
	length := opts.Length
	if length == 0 {
		length = DefaultPasswordLength
	}
	if length < MinPasswordLength || length > MaxPasswordLength {
		return nil, fmt.Errorf("%w (got %d)", ErrInvalidPasswordLength, length)
	}
	charset := opts.Charset
	if charset == "" {
		charset = CharsetFull
	}

	var classes []string
	var pool string
	switch charset {
	case CharsetAlnum:
		classes = []string{genUpper, genLower, genDigit}
		pool = genUpper + genLower + genDigit
	case CharsetFull:
		classes = []string{genUpper, genLower, genDigit, genSymbols}
		pool = genUpper + genLower + genDigit + genSymbols
	default:
		return nil, fmt.Errorf("%w (got %q)", ErrInvalidPasswordCharset, charset)
	}

	buf, err := NewPlaintext(length)
	if err != nil {
		return nil, err
	}
	out := buf.Bytes()
	pos := 0
	for _, class := range classes {
		idx, err := randIntN(r, len(class))
		if err != nil {
			buf.Destroy()
			return nil, fmt.Errorf("secret: failed to generate random password: %w", err)
		}
		out[pos] = class[idx]
		pos++
	}
	for pos < length {
		idx, err := randIntN(r, len(pool))
		if err != nil {
			buf.Destroy()
			return nil, fmt.Errorf("secret: failed to generate random password: %w", err)
		}
		out[pos] = pool[idx]
		pos++
	}
	// Fisher-Yates shuffle using crypto/rand so required-class characters
	// have no positional bias.
	for i := length - 1; i > 0; i-- {
		j, err := randIntN(r, i+1)
		if err != nil {
			buf.Destroy()
			return nil, fmt.Errorf("secret: failed to shuffle random password: %w", err)
		}
		out[i], out[j] = out[j], out[i]
	}
	return &Plaintext{buf: buf}, nil
}

// randIntN returns a uniformly distributed integer in [0, n) using
// rejection sampling over single bytes from r (no modulo bias).
func randIntN(r io.Reader, n int) (int, error) {
	if n <= 0 || n > 256 {
		return 0, fmt.Errorf("secret: rand range out of bounds: %d", n)
	}
	limit := 256 - (256 % n)
	var b [1]byte
	defer Wipe(b[:])
	for {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return 0, err
		}
		v := int(b[0])
		if v < limit {
			return v % n, nil
		}
	}
}
