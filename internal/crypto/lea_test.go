package crypto

import (
	"bytes"
	"testing"
)

func TestLEAVectors(t *testing.T) {
	tests := []struct{ key, plain, cipher string }{
		// Izvor: standard KS X 3246 (isti vektor je i u LEA patch-u za Linux, testmgr.h)
		{"0f1e2d3c4b5a69788796a5b4c3d2e1f0", "101112131415161718191a1b1c1d1e1f", "9fc84e3528c6c6185532c7a704648bfd"},
		// Izvor: LEA referentni test vektori (lea_vs.c), objavljeni i u
		// Crypto++ biblioteci, TestVectors/lea.txt
		{"07ab6305b025d83f79addaa63ac8ad00", "f28ae3256aad23b415e028063b610c60", "64d908fcb7ebfef90fd670106de7c7c5"},
		{"56cec76dbd39f3eb7f7ad2a492c991a0", "2d8cce99726d59af50b0375da8c3edac", "381d0bdbc808c408d1bd0c791fb08469"},
	}

	for _, tt := range tests {
		t.Run(tt.key, func(t *testing.T) {
			lea, err := NewLEA(fromHex(t, tt.key))
			if err != nil {
				t.Fatal(err)
			}
			want := fromHex(t, tt.cipher)

			got := make([]byte, lea.BlockSize())
			lea.Encrypt(got, fromHex(t, tt.plain))
			if !bytes.Equal(got, want) {
				t.Fatalf("dobijeno %x, očekivano %x", got, want)
			}

			// Isti niz kao ulaz i izlaz
			buf := fromHex(t, tt.plain)
			lea.Encrypt(buf, buf)
			if !bytes.Equal(buf, want) {
				t.Fatalf("u istom nizu: dobijeno %x, očekivano %x", buf, want)
			}
		})
	}
}

func TestLEAInvalidKey(t *testing.T) {
	for _, n := range []int{0, 15, 17, 24, 32} {
		if _, err := NewLEA(make([]byte, n)); err == nil {
			t.Errorf("ključ od %d B je prihvaćen", n)
		}
	}
}
