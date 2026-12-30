package crypto

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Nazivi algoritama. PREDLOG: tim još nije potvrdio tačne vrednosti.
// Menjaju se samo ovde.
const (
	AlgTEAECB = "TEA-ECB"
	AlgTEACBC = "TEA-CBC"
	AlgLEACTR = "LEA-CTR"
)

// DefaultTEAAlg je TEA varijanta koju aplikacija koristi. Kad tim odluči, menja se samo ovde.
const DefaultTEAAlg = AlgTEAECB

const (
	streamChunkSize = 64 * 1024 // veličina dela pri strimovanju; umnožak od 8 i 16
	derivedKeySize  = 16        // TEA i LEA-128 koriste ključ iste dužine
)

var (
	ErrUnknownAlgorithm = errors.New("nepoznat algoritam")
	ErrEmptyPassword    = errors.New("lozinka je prazna")
)

// Cipher šifruje i dešifruje tok podataka, deo po deo.
// Svaki poziv kreće od istog IV-a, pa za svaku poruku treba nov NewIV i nov New.
// Ako metoda vrati grešku, u dst je možda već upisan deo podataka; treba ga odbaciti.
type Cipher interface {
	Encrypt(dst io.Writer, src io.Reader) error
	Decrypt(dst io.Writer, src io.Reader) error
}

// New pravi šifru za zadati algoritam. TEA-ECB ne koristi iv.
func New(alg string, key, iv []byte) (Cipher, error) {
	switch alg {
	case AlgTEAECB:
		return newTEA(key, TEAModeECB, iv)
	case AlgTEACBC:
		return newTEA(key, TEAModeCBC, iv)
	case AlgLEACTR:
		return newLEACTRCipher(key, iv)
	default:
		return nil, fmt.Errorf("%w: %q", ErrUnknownAlgorithm, alg)
	}
}

// NewIV pravi nov IV za algoritam; za TEA-ECB vraća nil jer mu IV ne treba.
func NewIV(alg string) ([]byte, error) {
	switch alg {
	case AlgTEAECB:
		return nil, nil
	case AlgTEACBC:
		iv := make([]byte, teaBlockSize)
		if _, err := rand.Read(iv); err != nil {
			return nil, fmt.Errorf("pravljenje IV-a: %w", err)
		}
		return iv, nil
	case AlgLEACTR:
		return NewCTRIV()
	default:
		return nil, fmt.Errorf("%w: %q", ErrUnknownAlgorithm, alg)
	}
}

// CheckIV proverava IV iz primljene poruke pre nego što se napravi šifra.
func CheckIV(alg string, iv []byte) error {
	want := 0
	switch alg {
	case AlgTEAECB:
	case AlgTEACBC:
		want = teaBlockSize
	case AlgLEACTR:
		want = ctrBlockSize
	default:
		return fmt.Errorf("%w: %q", ErrUnknownAlgorithm, alg)
	}
	if len(iv) != want {
		return fmt.Errorf("IV za %s mora imati %d B, a ima %d", alg, want, len(iv))
	}
	// Po protokolu CTR brojač uvek kreće od 0.
	if alg == AlgLEACTR && binary.BigEndian.Uint64(iv[ctrNonceSize:]) != 0 {
		return errors.New("CTR brojač u IV-u mora biti 0")
	}
	return nil
}

// CheckCiphertextSize proverava da li šifrat može imati zadatu dužinu.
// TEA uvek ima padding, pa je bar 8 B; za LEA-CTR je dozvoljena svaka dužina.
func CheckCiphertextSize(alg string, size uint64) error {
	switch alg {
	case AlgTEAECB, AlgTEACBC:
		if size == 0 || size%teaBlockSize != 0 {
			return errTEALength
		}
		return nil
	case AlgLEACTR:
		return nil
	default:
		return fmt.Errorf("%w: %q", ErrUnknownAlgorithm, alg)
	}
}

// DeriveKey vraća prvih 16 B od SHA-256(lozinka), po dogovoru sa timom.
//
// Ovo je pojednostavljenje. U stvarnoj aplikaciji je slabo jer:
//   - nema soli: ista lozinka uvek daje isti ključ, pa napadač može
//     unapred da izračuna ključeve za česte lozinke;
//   - SHA-256 je brz: može da se isproba ogroman broj lozinki u sekundi.
//
// Zato se koriste spori KDF-ovi sa solju: Argon2, scrypt ili PBKDF2.
func DeriveKey(password string) ([]byte, error) {
	if password == "" {
		return nil, ErrEmptyPassword
	}
	sum := Sum256([]byte(password))
	return sum[:derivedKeySize], nil
}

// leaCTRCipher povezuje LEA i CTR sa interfejsom Cipher.
type leaCTRCipher struct {
	block Block
	iv    []byte
}

func newLEACTRCipher(key, iv []byte) (Cipher, error) {
	block, err := NewLEA(key)
	if err != nil {
		return nil, err
	}
	// Proveravamo IV odmah, a ne tek pri šifrovanju.
	if _, err := NewCTR(block, iv); err != nil {
		return nil, err
	}
	return &leaCTRCipher{block: block, iv: bytes.Clone(iv)}, nil
}

func (c *leaCTRCipher) Encrypt(dst io.Writer, src io.Reader) error {
	return c.xorStream(dst, src)
}

// Decrypt je ista operacija kao Encrypt: (P xor K) xor K = P.
func (c *leaCTRCipher) Decrypt(dst io.Writer, src io.Reader) error {
	return c.xorStream(dst, src)
}

func (c *leaCTRCipher) xorStream(dst io.Writer, src io.Reader) error {
	ctr, err := NewCTR(c.block, c.iv)
	if err != nil {
		return err
	}
	return forEachChunk(src, func(chunk []byte, _ bool) error {
		if err := ctr.XORKeyStream(chunk, chunk); err != nil {
			return err
		}
		return writeChunk(dst, chunk)
	})
}

// forEachChunk čita src do kraja i poziva f za svaki deo.
// Svi delovi osim poslednjeg imaju tačno streamChunkSize bajtova.
// Poslednji ima last = true i može biti prazan.
func forEachChunk(src io.Reader, f func(chunk []byte, last bool) error) error {
	buf := make([]byte, streamChunkSize)
	for {
		n, last := 0, false
		for n < len(buf) && !last {
			m, err := src.Read(buf[n:])
			n += m
			if err == io.EOF {
				last = true
			} else if err != nil {
				return fmt.Errorf("čitanje ulaza: %w", err)
			}
		}
		if err := f(buf[:n], last); err != nil || last {
			return err
		}
	}
}

// writeChunk upisuje podatke; prazan deo preskače.
func writeChunk(dst io.Writer, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	if _, err := dst.Write(data); err != nil {
		return fmt.Errorf("upis izlaza: %w", err)
	}
	return nil
}
