package crypto

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
)

// CTR mod; knjiga str. 48 i 183-186.
// Blok brojača = nonce (8 B) || brojač (8 B, big-endian). Delovi se spajaju,
// a ne sabiraju ni XOR-uju (str. 183-184).

const (
	ctrBlockSize = 16
	ctrNonceSize = 8
)

var errCTRExhausted = errors.New("CTR brojač je potrošen: potreban je nov nonce")

// Block je blok koder. CTR zavisi samo od ovoga, a ne direktno od LEA.
type Block interface {
	BlockSize() int
	Encrypt(dst, src []byte)
}

// CTR pretvara blok koder u koder toka. Nije za istovremenu upotrebu iz više gorutina.
type CTR struct {
	block     Block
	input     [ctrBlockSize]byte // nonce || brojač
	counter   uint64             // vrednost za sledeći blok
	exhausted bool               // iskorišćen je i poslednji brojač
	stream    [ctrBlockSize]byte // tekući blok keystream-a
	used      int                // broj potrošenih bajtova iz stream
}

// NewCTRIV vraća nov IV: 8 nasumičnih bajtova (nonce) i brojač 0.
func NewCTRIV() ([]byte, error) {
	iv := make([]byte, ctrBlockSize)
	if _, err := rand.Read(iv[:ctrNonceSize]); err != nil {
		return nil, fmt.Errorf("pravljenje nonce-a: %w", err)
	}
	return iv, nil
}

// NewCTR pravi CTR; iv je početni blok brojača od 16 B (vidi NewCTRIV).
func NewCTR(block Block, iv []byte) (*CTR, error) {
	if block == nil {
		return nil, errors.New("CTR: nije zadat blok koder")
	}
	if block.BlockSize() != ctrBlockSize {
		return nil, fmt.Errorf("CTR: blok mora imati %d B, a ima %d", ctrBlockSize, block.BlockSize())
	}
	if len(iv) != ctrBlockSize {
		return nil, fmt.Errorf("CTR: IV mora imati %d B, a ima %d", ctrBlockSize, len(iv))
	}

	c := &CTR{
		block:   block,
		counter: binary.BigEndian.Uint64(iv[ctrNonceSize:]),
		used:    ctrBlockSize, // keystream još nije napravljen
	}
	copy(c.input[:], iv)
	return c, nil
}

// XORKeyStream računa dst = src xor keystream. Isti poziv šifruje i dešifruje.
// Podaci mogu da stižu u delovima bilo koje veličine; dst i src smeju biti isti niz.
// Ako vrati grešku, ništa nije obrađeno.
func (c *CTR) XORKeyStream(dst, src []byte) error {
	if len(dst) < len(src) {
		return fmt.Errorf("CTR: izlaz ima %d B, a potrebno je %d", len(dst), len(src))
	}
	if !c.hasKeystream(len(src)) {
		return errCTRExhausted
	}

	for i, b := range src {
		if c.used == ctrBlockSize {
			c.nextBlock()
		}
		dst[i] = b ^ c.stream[c.used]
		c.used++
	}
	return nil
}

// hasKeystream proverava da li ima dovoljno brojača za još n bajtova.
func (c *CTR) hasKeystream(n int) bool {
	n -= ctrBlockSize - c.used // ostatak tekućeg bloka
	if n <= 0 {
		return true
	}
	extraBlocks := uint64(n-1) / ctrBlockSize // novi blokovi posle prvog
	return !c.exhausted && extraBlocks <= math.MaxUint64-c.counter
}

// nextBlock šifruje nonce || brojač i uvećava brojač.
func (c *CTR) nextBlock() {
	binary.BigEndian.PutUint64(c.input[ctrNonceSize:], c.counter)
	c.block.Encrypt(c.stream[:], c.input[:])
	c.used = 0

	if c.counter == math.MaxUint64 {
		c.exhausted = true // sledeći bi krenuo opet od 0 i ponovio keystream
		return
	}
	c.counter++
}
