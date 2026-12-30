package crypto

import (
	"encoding/binary"
	"fmt"
	"math/bits"
)

// LEA-128 po KISA specifikaciji (KS X 3246); nije u knjizi.
//
// VAŽNO: LEA čita bajtove u reči LITTLE-ENDIAN, kako propisuje specifikacija.
// To je izuzetak: TEA, SHA-256, CTR brojač i protokol koriste big-endian.

const (
	leaKeySize   = 16 // ključ: 128 bita
	leaBlockSize = 16 // blok: 128 bita
	leaRounds    = 24
	leaKeyWords  = 4 // broj reči ključa
)

// leaDelta su konstante iz specifikacije. LEA-128 koristi samo prve 4,
// ostale su za LEA-192 i LEA-256.
var leaDelta = [8]uint32{
	0xc3efe9db, 0x44626b02, 0x79e27c8a, 0x78df30ec,
	0x715ea49e, 0xc785da0a, 0xe04ef22a, 0xe5c40957,
}

// leaCipher čuva ključeve rundi, izračunate jednom u konstruktoru.
// Dešifrovanje bloka ne postoji jer CTR mod koristi samo enkripciju.
type leaCipher struct {
	roundKeys [leaRounds][6]uint32
}

// NewLEA pravi LEA-128 koder; ključ mora imati tačno 16 B.
func NewLEA(key []byte) (Block, error) {
	if len(key) != leaKeySize {
		return nil, fmt.Errorf("LEA ključ mora imati %d B, a ima %d", leaKeySize, len(key))
	}
	c := &leaCipher{}
	c.expandKey(key)
	return c, nil
}

// expandKey pravi 24 ključa runde od po 6 reči.
func (c *leaCipher) expandKey(key []byte) {
	t := leaLoad(key)
	for i := range c.roundKeys {
		d := leaDelta[i%leaKeyWords]
		t[0] = rotl(t[0]+rotl(d, i), 1)
		t[1] = rotl(t[1]+rotl(d, i+1), 3)
		t[2] = rotl(t[2]+rotl(d, i+2), 6)
		t[3] = rotl(t[3]+rotl(d, i+3), 11)
		// Specifikacija koristi t[1] tri puta.
		c.roundKeys[i] = [6]uint32{t[0], t[1], t[2], t[1], t[3], t[1]}
	}
}

// BlockSize vraća dužinu bloka u bajtovima.
func (c *leaCipher) BlockSize() int { return leaBlockSize }

// Encrypt šifruje jedan blok; dst i src moraju imati bar 16 B i smeju biti isti niz.
func (c *leaCipher) Encrypt(dst, src []byte) {
	x := leaLoad(src)
	for _, k := range c.roundKeys {
		// Desna strana se računa cela pre dodele, pa koristi stare vrednosti.
		x[0], x[1], x[2], x[3] =
			rotl((x[0]^k[0])+(x[1]^k[1]), 9),
			rotr((x[1]^k[2])+(x[2]^k[3]), 5),
			rotr((x[2]^k[4])+(x[3]^k[5]), 3),
			x[0]
	}
	for i, w := range x {
		binary.LittleEndian.PutUint32(dst[i*4:], w)
	}
}

// leaLoad čita 16 B kao četiri little-endian reči.
func leaLoad(b []byte) (w [4]uint32) {
	for i := range w {
		w[i] = binary.LittleEndian.Uint32(b[i*4:])
	}
	return w
}

// rotl je kružna rotacija ulevo za n bitova (rotr je u sha256.go).
func rotl(x uint32, n int) uint32 {
	return bits.RotateLeft32(x, n)
}
