package crypto

import (
	"bytes"
	"errors"
	"fmt"
	"testing"
)

var ctrTestKey = []byte("0123456789abcdef")

// echoBlock je lažni koder koji vraća ulaz, pa je keystream sam blok brojača.
type echoBlock struct{ size int }

func (e echoBlock) BlockSize() int          { return e.size }
func (e echoBlock) Encrypt(dst, src []byte) { copy(dst, src) }

func newLEACTR(t *testing.T, key, iv []byte) *CTR {
	t.Helper()
	lea, err := NewLEA(key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewCTR(lea, iv)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func newIV(t *testing.T) []byte {
	t.Helper()
	iv, err := NewCTRIV()
	if err != nil {
		t.Fatal(err)
	}
	return iv
}

// xorAll obrađuje podatke odjednom i vraća nov niz.
func xorAll(t *testing.T, c *CTR, src []byte) []byte {
	t.Helper()
	dst := make([]byte, len(src))
	if err := c.XORKeyStream(dst, src); err != nil {
		t.Fatal(err)
	}
	return dst
}

// Izvor: LEA referentni test vektori (lea_vs.c), LEA-128/CTR, dva bloka;
// objavljeni i u Crypto++ biblioteci, TestVectors/lea.txt.
func TestCTRLEAVector(t *testing.T) {
	key := fromHex(t, "e9b828ef4187713164a4c95d8b71dbfc")
	iv := fromHex(t, "67ee743ebfd243a45adbddfc1f620392")
	plain := fromHex(t, "7b3228a5039a2e185bc1716a563a06e85ed8452117c4849b3fcc26c4d9fed52b")
	want := fromHex(t, "ff94a709f1d6c68332c661cc8b6ee75af18f0f878890d1be5ed793cce5071ecc")

	if got := xorAll(t, newLEACTR(t, key, iv), plain); !bytes.Equal(got, want) {
		t.Fatalf("dobijeno %x, očekivano %x", got, want)
	}
}

func TestCTRRoundTrip(t *testing.T) {
	inputs := []struct {
		name string
		data []byte
	}{
		{"prazno", nil},
		{"1 B", randomBytes(t, 1)},
		{"15 B", randomBytes(t, 15)},
		{"16 B", randomBytes(t, 16)},
		{"17 B", randomBytes(t, 17)},
		{"ćirilica", []byte("Здраво, свете! Ђурђевдан")},
		{"1 MB", randomBytes(t, 1<<20)},
	}

	for _, in := range inputs {
		t.Run(in.name, func(t *testing.T) {
			iv := newIV(t)
			enc := xorAll(t, newLEACTR(t, ctrTestKey, iv), in.data)
			if len(enc) != len(in.data) {
				t.Fatalf("šifrat ima %d B, a plaintext %d B", len(enc), len(in.data))
			}
			// Kratak keystream može slučajno da bude 0, pa ovo gledamo od 15 B.
			if len(in.data) >= 15 && bytes.Equal(enc, in.data) {
				t.Fatal("podaci nisu šifrovani")
			}
			if dec := xorAll(t, newLEACTR(t, ctrTestKey, iv), enc); !bytes.Equal(dec, in.data) {
				t.Fatal("dešifrovani podaci nisu isti kao original")
			}
		})
	}
}

func TestCTRChunks(t *testing.T) {
	data := randomBytes(t, 1<<20)
	iv := newIV(t)
	want := xorAll(t, newLEACTR(t, ctrTestKey, iv), data)

	for _, size := range []int{1, 7, 16, 1000} {
		t.Run(fmt.Sprintf("po %d B", size), func(t *testing.T) {
			c := newLEACTR(t, ctrTestKey, iv)
			got := bytes.Clone(data) // obrada u istom nizu
			for i := 0; i < len(got); i += size {
				part := got[i:min(i+size, len(got))]
				if err := c.XORKeyStream(part, part); err != nil {
					t.Fatal(err)
				}
			}
			if !bytes.Equal(got, want) {
				t.Fatal("rezultat po delovima se razlikuje")
			}
		})
	}
}

func TestCTRCounter(t *testing.T) {
	nonce := "a1a2a3a4a5a6a7a8"
	c, err := NewCTR(echoBlock{16}, fromHex(t, nonce+"0000000000000000"))
	if err != nil {
		t.Fatal(err)
	}

	// Nule xor keystream = keystream, tj. ovde blokovi brojača.
	for _, counter := range []string{"0000000000000000", "0000000000000001", "0000000000000002"} {
		if got := xorAll(t, c, make([]byte, 16)); !bytes.Equal(got, fromHex(t, nonce+counter)) {
			t.Fatalf("blok brojača %x, očekivano %s%s", got, nonce, counter)
		}
	}
}

func TestCTRCounterOverflow(t *testing.T) {
	iv := fromHex(t, "a1a2a3a4a5a6a7a8fffffffffffffffe") // ostala su još 2 bloka
	c, err := NewCTR(echoBlock{16}, iv)
	if err != nil {
		t.Fatal(err)
	}

	big := make([]byte, 33)
	if err := c.XORKeyStream(big, big); !errors.Is(err, errCTRExhausted) {
		t.Fatalf("33 B: očekivana greška brojača, dobijeno: %v", err)
	}
	if !bytes.Equal(big, make([]byte, 33)) {
		t.Fatal("podaci su izmenjeni uprkos grešci")
	}

	xorAll(t, c, make([]byte, 32)) // tačno preostala 2 bloka
	xorAll(t, c, nil)              // prazan ulaz ne traži nov blok
	if err := c.XORKeyStream(make([]byte, 1), make([]byte, 1)); !errors.Is(err, errCTRExhausted) {
		t.Fatalf("posle poslednjeg bloka: očekivana greška brojača, dobijeno: %v", err)
	}
}

func TestCTRDifferentIV(t *testing.T) {
	plain := []byte("ista poruka, dva puta")
	a := xorAll(t, newLEACTR(t, ctrTestKey, newIV(t)), plain)
	b := xorAll(t, newLEACTR(t, ctrTestKey, newIV(t)), plain)
	if bytes.Equal(a, b) {
		t.Fatal("različiti IV daju isti šifrat")
	}
}

func TestNewCTRIV(t *testing.T) {
	a, b := newIV(t), newIV(t)
	if len(a) != 16 || !bytes.Equal(a[8:], make([]byte, 8)) {
		t.Fatalf("neispravan IV: %x", a)
	}
	if bytes.Equal(a, b) {
		t.Fatal("dva ista nonce-a")
	}
}

func TestCTRInvalidParameters(t *testing.T) {
	for _, n := range []int{0, 8, 15, 17} {
		if _, err := NewCTR(echoBlock{16}, make([]byte, n)); err == nil {
			t.Errorf("IV od %d B je prihvaćen", n)
		}
	}
	if _, err := NewCTR(echoBlock{8}, make([]byte, 16)); err == nil {
		t.Error("blok od 8 B je prihvaćen")
	}
	if _, err := NewCTR(nil, make([]byte, 16)); err == nil {
		t.Error("nil koder je prihvaćen")
	}

	c := newLEACTR(t, ctrTestKey, newIV(t))
	if err := c.XORKeyStream(make([]byte, 1), make([]byte, 2)); err == nil {
		t.Error("prekratak izlaz je prihvaćen")
	}
}
