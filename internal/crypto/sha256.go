// Package crypto sadrži sopstvene implementacije algoritama.
package crypto

import (
	"encoding/binary"
	"hash"
	"math/bits"
)

// SHA-256 po FIPS 180-4; knjiga str. 85-88, Listing 7.5.

const (
	sha256Size      = 32 // dužina heša u bajtovima
	sha256BlockSize = 64 // dužina bloka u bajtovima
	sha256Rounds    = 64
	sha256LenOffset = 56 // mesto dužine poruke u poslednjem bloku
)

// Početne vrednosti h0..h7 (knjiga str. 86).
var sha256Init = [8]uint32{
	0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
	0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
}

// Konstante K[0..63], po jedna za svaku rundu (knjiga str. 86).
var sha256K = [sha256Rounds]uint32{
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
}

// sha256Hash čuva stanje između Write poziva.
type sha256Hash struct {
	h      [8]uint32             // trenutno stanje h0..h7
	buf    [sha256BlockSize]byte // nepotpun blok koji čeka obradu
	bufLen int                   // broj popunjenih bajtova u buf
	total  uint64                // ukupno primljenih bajtova
}

// NewSHA256 vraća novu SHA-256 instancu.
func NewSHA256() hash.Hash {
	s := &sha256Hash{}
	s.Reset()
	return s
}

// Sum256 računa heš celog niza odjednom.
func Sum256(data []byte) [sha256Size]byte {
	var s sha256Hash
	s.Reset()
	s.Write(data)
	return s.finish()
}

// Reset vraća početno stanje.
func (s *sha256Hash) Reset() {
	*s = sha256Hash{h: sha256Init}
}

// Size vraća dužinu heša u bajtovima.
func (s *sha256Hash) Size() int { return sha256Size }

// BlockSize vraća dužinu bloka u bajtovima.
func (s *sha256Hash) BlockSize() int { return sha256BlockSize }

// Write obrađuje pune blokove, a ostatak čuva u baferu. Nikad ne vraća grešku.
func (s *sha256Hash) Write(p []byte) (int, error) {
	n := len(p)
	s.total += uint64(n)

	// Prvo dopunjavamo započet blok.
	if s.bufLen > 0 {
		c := copy(s.buf[s.bufLen:], p)
		s.bufLen += c
		p = p[c:]

		if s.bufLen < sha256BlockSize {
			return n, nil
		}
		s.compress(s.buf[:])
		s.bufLen = 0
	}

	// Pune blokove obrađujemo direktno, bez kopiranja.
	for len(p) >= sha256BlockSize {
		s.compress(p[:sha256BlockSize])
		p = p[sha256BlockSize:]
	}

	s.bufLen = copy(s.buf[:], p)
	return n, nil
}

// Sum dodaje heš na kraj b. Radi nad kopijom, pa Write može da se nastavi.
func (s *sha256Hash) Sum(b []byte) []byte {
	kopija := *s
	digest := kopija.finish()
	return append(b, digest[:]...)
}

// finish dodaje padding i vraća heš (knjiga str. 87). Menja stanje.
func (s *sha256Hash) finish() [sha256Size]byte {
	bitLen := s.total * 8

	// Bit '1' i sedam nula; u baferu uvek ima mesta za bar jedan bajt.
	s.buf[s.bufLen] = 0x80
	s.bufLen++

	// Ako dužina ne staje u ovaj blok, dopunimo ga nulama i pređemo na novi.
	if s.bufLen > sha256LenOffset {
		clear(s.buf[s.bufLen:])
		s.compress(s.buf[:])
		s.bufLen = 0
	}

	// Nule do 56. bajta, pa dužina poruke u bitovima (8 B, big-endian).
	clear(s.buf[s.bufLen:sha256LenOffset])
	binary.BigEndian.PutUint64(s.buf[sha256LenOffset:], bitLen)
	s.compress(s.buf[:])

	// Heš je h0..h7 spojeno, big-endian.
	var out [sha256Size]byte
	for i, v := range s.h {
		binary.BigEndian.PutUint32(out[i*4:], v)
	}
	return out
}

// rotr je kružna rotacija udesno za n bitova.
func rotr(x uint32, n int) uint32 {
	return bits.RotateLeft32(x, -n)
}

// compress obrađuje jedan blok od 64 B (knjiga str. 87-88).
func (s *sha256Hash) compress(block []byte) {
	// Message schedule: 16 reči iz bloka proširujemo na 64.
	var w [sha256Rounds]uint32
	for i := 0; i < 16; i++ {
		w[i] = binary.BigEndian.Uint32(block[i*4:])
	}
	for i := 16; i < sha256Rounds; i++ {
		s0 := rotr(w[i-15], 7) ^ rotr(w[i-15], 18) ^ (w[i-15] >> 3)
		s1 := rotr(w[i-2], 17) ^ rotr(w[i-2], 19) ^ (w[i-2] >> 10)
		w[i] = w[i-16] + s0 + w[i-7] + s1
	}

	a, b, c, d := s.h[0], s.h[1], s.h[2], s.h[3]
	e, f, g, h := s.h[4], s.h[5], s.h[6], s.h[7]

	// 64 runde; sabiranje uint32 je samo po sebi po modulu 2^32.
	for i := 0; i < sha256Rounds; i++ {
		sum1 := rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
		ch := (e & f) ^ (^e & g) // bit iz e bira između f i g
		t1 := h + sum1 + ch + sha256K[i] + w[i]

		sum0 := rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
		maj := (a & b) ^ (a & c) ^ (b & c) // većinski bit od a, b, c
		t2 := sum0 + maj

		h, g, f, e = g, f, e, d+t1
		d, c, b, a = c, b, a, t1+t2
	}

	// Rezultat bloka dodajemo na prethodno stanje.
	s.h[0] += a
	s.h[1] += b
	s.h[2] += c
	s.h[3] += d
	s.h[4] += e
	s.h[5] += f
	s.h[6] += g
	s.h[7] += h
}
