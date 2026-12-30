package crypto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// TEA algoritam; knjiga str. 60-62, Listing 5.5.

const (
	teaKeySize    = 16 // ključ: 128 bita
	teaBlockSize  = 8  // blok: 64 bita
	teaRounds     = 32
	teaDelta      = 0x9E3779B9
	teaDecryptSum = 0xC6EF3720 // 32 * delta po modulu 2^32
)

// TEAMode je mod rada kodera (knjiga str. 47-48).
type TEAMode uint8

// Nulta vrednost namerno nije ispravan mod, da se greška odmah vidi.
const (
	TEAModeECB TEAMode = iota + 1
	TEAModeCBC
)

var (
	errTEAPadding = errors.New("neispravan PKCS#7 padding")
	errTEALength  = errors.New("dužina TEA šifrata mora biti pozitivan umnožak od 8")
)

// TEAEncrypt dodaje padding i šifruje podatke iz memorije. ECB ne koristi iv.
func TEAEncrypt(key []byte, mode TEAMode, iv []byte, plaintext []byte) ([]byte, error) {
	c, err := newTEA(key, mode, iv)
	if err != nil {
		return nil, err
	}
	return runInMemory(c.Encrypt, plaintext)
}

// TEADecrypt dešifruje podatke iz memorije i uklanja padding. ECB ne koristi iv.
func TEADecrypt(key []byte, mode TEAMode, iv []byte, ciphertext []byte) ([]byte, error) {
	c, err := newTEA(key, mode, iv)
	if err != nil {
		return nil, err
	}
	return runInMemory(c.Decrypt, ciphertext)
}

// runInMemory pokreće strim funkciju nad nizom bajtova.
func runInMemory(f func(io.Writer, io.Reader) error, in []byte) ([]byte, error) {
	var out bytes.Buffer
	out.Grow(len(in) + teaBlockSize)
	if err := f(&out, bytes.NewReader(in)); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// teaCipher je TEA u zadatom modu; ispunjava interfejs Cipher.
type teaCipher struct {
	key  [4]uint32
	mode TEAMode
	iv   [2]uint32
}

func newTEA(key []byte, mode TEAMode, iv []byte) (Cipher, error) {
	k, first, err := teaSetup(key, mode, iv)
	if err != nil {
		return nil, err
	}
	return &teaCipher{key: k, mode: mode, iv: first}, nil
}

// Encrypt šifruje pune blokove odmah, a padding dodaje tek na kraju ulaza.
func (c *teaCipher) Encrypt(dst io.Writer, src io.Reader) error {
	prev := c.iv
	encrypt := func(p [2]uint32) [2]uint32 {
		if c.mode == TEAModeCBC {
			p = xorBlock(p, prev) // Ci = E(Pi xor Ci-1, K)
		}
		prev = teaEncryptBlock(p, c.key)
		return prev
	}

	return forEachChunk(src, func(chunk []byte, last bool) error {
		if last {
			chunk = pkcs7Pad(chunk)
		}
		return writeChunk(dst, teaMapBlocks(chunk, encrypt))
	})
}

// Decrypt uvek zadržava poslednji dešifrovani blok, jer se tek na kraju
// ulaza zna da li je u njemu padding.
func (c *teaCipher) Decrypt(dst io.Writer, src io.Reader) error {
	prev := c.iv
	decrypt := func(ct [2]uint32) [2]uint32 {
		p := teaDecryptBlock(ct, c.key)
		if c.mode == TEAModeCBC {
			p = xorBlock(p, prev) // Pi = D(Ci, K) xor Ci-1
		}
		prev = ct
		return p
	}

	var held []byte // zadržani blok; prazan samo pre prvog bloka
	return forEachChunk(src, func(chunk []byte, last bool) error {
		if len(chunk)%teaBlockSize != 0 {
			return errTEALength
		}
		if len(chunk) > 0 {
			plain := teaMapBlocks(chunk, decrypt)
			// Stigao je nov blok, pa zadržani sigurno nije poslednji.
			if err := writeChunk(dst, held); err != nil {
				return err
			}
			cut := len(plain) - teaBlockSize
			held = plain[cut:]
			if err := writeChunk(dst, plain[:cut]); err != nil {
				return err
			}
		}
		if !last {
			return nil
		}

		if len(held) == 0 {
			return errTEALength // prazan šifrat
		}
		data, err := pkcs7Unpad(held)
		if err != nil {
			return err
		}
		return writeChunk(dst, data)
	})
}

// teaSetup proverava parametre i deli ključ i IV na reči od 32 bita.
func teaSetup(key []byte, mode TEAMode, iv []byte) (k [4]uint32, prev [2]uint32, err error) {
	if len(key) != teaKeySize {
		return k, prev, fmt.Errorf("TEA ključ mora imati %d B, a ima %d", teaKeySize, len(key))
	}
	for i := range k {
		k[i] = binary.BigEndian.Uint32(key[i*4:])
	}

	switch mode {
	case TEAModeECB:
	case TEAModeCBC:
		if len(iv) != teaBlockSize {
			return k, prev, fmt.Errorf("IV za CBC mora imati %d B, a ima %d", teaBlockSize, len(iv))
		}
		prev = loadBlock(iv) // IV je C-1 za prvi blok (str. 48)
	default:
		return k, prev, fmt.Errorf("nepoznat TEA mod: %d", mode)
	}
	return k, prev, nil
}

// teaMapBlocks primenjuje f redom na svaki blok; ulaz se ne menja.
func teaMapBlocks(in []byte, f func([2]uint32) [2]uint32) []byte {
	out := make([]byte, len(in))
	for i := 0; i < len(in); i += teaBlockSize {
		v := f(loadBlock(in[i:]))
		binary.BigEndian.PutUint32(out[i:], v[0])
		binary.BigEndian.PutUint32(out[i+4:], v[1])
	}
	return out
}

// loadBlock čita 8 B kao dve big-endian reči.
func loadBlock(b []byte) [2]uint32 {
	return [2]uint32{binary.BigEndian.Uint32(b), binary.BigEndian.Uint32(b[4:])}
}

func xorBlock(a, b [2]uint32) [2]uint32 {
	return [2]uint32{a[0] ^ b[0], a[1] ^ b[1]}
}

// teaEncryptBlock šifruje jedan blok (knjiga str. 61-62).
func teaEncryptBlock(v [2]uint32, k [4]uint32) [2]uint32 {
	v0, v1 := v[0], v[1]
	var sum uint32
	for i := 0; i < teaRounds; i++ {
		sum += teaDelta
		v0 += ((v1 << 4) + k[0]) ^ (v1 + sum) ^ ((v1 >> 5) + k[1])
		v1 += ((v0 << 4) + k[2]) ^ (v0 + sum) ^ ((v0 >> 5) + k[3])
	}
	return [2]uint32{v0, v1}
}

// teaDecryptBlock radi iste korake obrnutim redom (knjiga str. 62).
func teaDecryptBlock(v [2]uint32, k [4]uint32) [2]uint32 {
	v0, v1 := v[0], v[1]
	sum := uint32(teaDecryptSum)
	for i := 0; i < teaRounds; i++ {
		v1 -= ((v0 << 4) + k[2]) ^ (v0 + sum) ^ ((v0 >> 5) + k[3])
		v0 -= ((v1 << 4) + k[0]) ^ (v1 + sum) ^ ((v1 >> 5) + k[1])
		sum -= teaDelta
	}
	return [2]uint32{v0, v1}
}

// pkcs7Pad dodaje n bajtova vrednosti n (1-8), uvek bar jedan. Vraća kopiju.
func pkcs7Pad(data []byte) []byte {
	n := teaBlockSize - len(data)%teaBlockSize
	out := make([]byte, len(data)+n)
	copy(out, data)
	for i := len(data); i < len(out); i++ {
		out[i] = byte(n)
	}
	return out
}

// pkcs7Unpad proverava svaki bajt paddinga i uklanja ga.
func pkcs7Unpad(data []byte) ([]byte, error) {
	if len(data) == 0 || len(data)%teaBlockSize != 0 {
		return nil, errTEAPadding
	}
	n := int(data[len(data)-1])
	if n == 0 || n > teaBlockSize {
		return nil, errTEAPadding
	}
	for _, b := range data[len(data)-n:] {
		if int(b) != n {
			return nil, errTEAPadding
		}
	}
	return data[:len(data)-n], nil
}
