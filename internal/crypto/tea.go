package crypto

import (
	"encoding/binary"
	"errors"
	"fmt"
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

// DefaultTEAMode je mod koji aplikacija koristi. Kad tim odluči, menja se samo ovde.
const DefaultTEAMode = TEAModeECB

var errTEAPadding = errors.New("neispravan PKCS#7 padding")

// TEAEncrypt dodaje padding i šifruje podatke. ECB ne koristi iv.
func TEAEncrypt(key []byte, mode TEAMode, iv []byte, plaintext []byte) ([]byte, error) {
	k, prev, err := teaSetup(key, mode, iv)
	if err != nil {
		return nil, err
	}

	return teaMapBlocks(pkcs7Pad(plaintext), func(p [2]uint32) [2]uint32 {
		if mode == TEAModeCBC {
			p = xorBlock(p, prev) // Ci = E(Pi xor Ci-1, K)
		}
		c := teaEncryptBlock(p, k)
		prev = c
		return c
	}), nil
}

// TEADecrypt dešifruje podatke, proverava padding i uklanja ga. ECB ne koristi iv.
func TEADecrypt(key []byte, mode TEAMode, iv []byte, ciphertext []byte) ([]byte, error) {
	k, prev, err := teaSetup(key, mode, iv)
	if err != nil {
		return nil, err
	}
	if len(ciphertext) == 0 || len(ciphertext)%teaBlockSize != 0 {
		return nil, fmt.Errorf("dužina TEA šifrata mora biti pozitivan umnožak od %d, a dobijeno je %d", teaBlockSize, len(ciphertext))
	}

	padded := teaMapBlocks(ciphertext, func(c [2]uint32) [2]uint32 {
		p := teaDecryptBlock(c, k)
		if mode == TEAModeCBC {
			p = xorBlock(p, prev) // Pi = D(Ci, K) xor Ci-1
		}
		prev = c
		return p
	})
	return pkcs7Unpad(padded)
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
