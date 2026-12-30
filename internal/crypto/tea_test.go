package crypto

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
)

var (
	teaTestKey = []byte("0123456789abcdef")
	teaTestIV  = []byte("initvect")
	teaModes   = map[string]TEAMode{"ECB": TEAModeECB, "CBC": TEAModeCBC}
)

func fromHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// encryptRaw šifruje pune blokove bez paddinga (ECB), da test sam zada padding.
func encryptRaw(t *testing.T, raw []byte) []byte {
	t.Helper()
	k, _, err := teaSetup(teaTestKey, TEAModeECB, nil)
	if err != nil {
		t.Fatal(err)
	}
	return teaMapBlocks(raw, func(v [2]uint32) [2]uint32 { return teaEncryptBlock(v, k) })
}

func TestTEABlockVectors(t *testing.T) {
	tests := []struct{ name, key, plain, cipher string }{
		// Izvor: golang.org/x/crypto/tea, tea_test.go (preuzeto iz biblioteke ironclad)
		{"sve nule", "00000000000000000000000000000000", "0000000000000000", "41ea3a0a94baa940"},
		{"sve FF", "ffffffffffffffffffffffffffffffff", "ffffffffffffffff", "319bbefb016abdb2"},
		// Izvor: ironclad, testing/test-vectors/tea.testvec
		{"jedan bit ključa", "00000001000000000000000000000000", "0000000000000000", "64baca9d167905e3"},
		// Izvor: Linux v6.1, crypto/testmgr.h, tea_tv_template[1]. Linux čita reči
		// little-endian, pa su ovde bajtovi svake reči okrenuti.
		// Otkriva zamenjene reči ključa i pogrešan redosled bajtova.
		{"različite reči", "6805022b76491406260e5d774378286c", "747365742e656d20", "6a2a5d770992cef6"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			k, _, err := teaSetup(fromHex(t, tt.key), TEAModeECB, nil)
			if err != nil {
				t.Fatal(err)
			}
			plain, cipher := loadBlock(fromHex(t, tt.plain)), loadBlock(fromHex(t, tt.cipher))

			if got := teaEncryptBlock(plain, k); got != cipher {
				t.Errorf("šifrovanje: dobijeno %08x, očekivano %08x", got, cipher)
			}
			if got := teaDecryptBlock(cipher, k); got != plain {
				t.Errorf("dešifrovanje: dobijeno %08x, očekivano %08x", got, plain)
			}
		})
	}
}

func TestTEARoundTrip(t *testing.T) {
	inputs := []struct {
		name string
		data []byte
	}{
		{"prazan ulaz", nil},
		{"1 B", []byte("a")},
		{"8 B", []byte("12345678")},
		{"15 B", []byte("123456789012345")},
		{"ćirilica", []byte("Здраво, свете! Ђурђевдан")},
		{"1 MB", randomBytes(t, 1<<20)},
	}

	for modeName, mode := range teaModes {
		for _, in := range inputs {
			t.Run(modeName+"/"+in.name, func(t *testing.T) {
				original := bytes.Clone(in.data)

				enc, err := TEAEncrypt(teaTestKey, mode, teaTestIV, in.data)
				if err != nil {
					t.Fatal(err)
				}
				// Padding se uvek dodaje, pa je šifrat za 1-8 B duži.
				if want := (len(in.data)/8 + 1) * 8; len(enc) != want {
					t.Fatalf("dužina šifrata %d, očekivano %d", len(enc), want)
				}

				encCopy := bytes.Clone(enc)
				dec, err := TEADecrypt(teaTestKey, mode, teaTestIV, enc)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(dec, original) {
					t.Fatal("dešifrovani podaci nisu isti kao original")
				}
				if !bytes.Equal(in.data, original) || !bytes.Equal(enc, encCopy) {
					t.Fatal("funkcija je izmenila ulazne podatke")
				}
			})
		}
	}
}

// ECB otkriva ponovljene blokove, CBC ih skriva.
func TestTEARepeatedBlocks(t *testing.T) {
	plain := []byte("ISTIBLOKISTIBLOK")

	for name, mode := range teaModes {
		t.Run(name, func(t *testing.T) {
			enc, err := TEAEncrypt(teaTestKey, mode, teaTestIV, plain)
			if err != nil {
				t.Fatal(err)
			}
			same := bytes.Equal(enc[0:8], enc[8:16])
			if want := mode == TEAModeECB; same != want {
				t.Fatalf("isti blokovi šifrata: %v, očekivano: %v", same, want)
			}
		})
	}
}

// Proverava CBC formulu iz knjige (str. 47-48) korak po korak.
func TestTEACBCFormula(t *testing.T) {
	plain := []byte("prvi.blk")
	enc, err := TEAEncrypt(teaTestKey, TEAModeCBC, teaTestIV, plain)
	if err != nil {
		t.Fatal(err)
	}

	xor := func(a, b []byte) []byte {
		out := make([]byte, len(a))
		for i := range a {
			out[i] = a[i] ^ b[i]
		}
		return out
	}
	c0 := encryptRaw(t, xor(plain, teaTestIV))               // C0 = E(P0 xor IV)
	c1 := encryptRaw(t, xor(bytes.Repeat([]byte{8}, 8), c0)) // C1 = E(padding xor C0)
	if !bytes.Equal(enc, append(c0, c1...)) {
		t.Fatal("CBC ne odgovara formuli")
	}
}

func TestTEAWrongKey(t *testing.T) {
	plain := []byte("tajna poruka")
	wrongKey := []byte("0123456789abcdeX")

	for name, mode := range teaModes {
		t.Run(name, func(t *testing.T) {
			enc, err := TEAEncrypt(teaTestKey, mode, teaTestIV, plain)
			if err != nil {
				t.Fatal(err)
			}
			dec, err := TEADecrypt(wrongKey, mode, teaTestIV, enc)
			if err == nil && bytes.Equal(dec, plain) {
				t.Fatal("pogrešan ključ je vratio original")
			}
		})
	}
}

func TestTEABadPadding(t *testing.T) {
	tests := map[string]string{
		"poslednji bajt 0":      "4141414141414100",
		"poslednji bajt 9":      "4141414141414109",
		"poslednji bajt FF":     "41414141414141ff",
		"nejednaki bajtovi":     "4141414141410203",
		"pogrešan prvi od osam": "0708080808080808",
		"9 u dva bloka":         "41414141414141090909090909090909",
	}
	for name, raw := range tests {
		t.Run(name, func(t *testing.T) {
			enc := encryptRaw(t, fromHex(t, raw))
			if _, err := TEADecrypt(teaTestKey, TEAModeECB, nil, enc); !errors.Is(err, errTEAPadding) {
				t.Fatalf("očekivana greška paddinga, dobijeno: %v", err)
			}
		})
	}

	if _, err := pkcs7Unpad(nil); !errors.Is(err, errTEAPadding) {
		t.Fatalf("prazan ulaz: očekivana greška paddinga, dobijeno: %v", err)
	}
}

func TestTEAInvalidParameters(t *testing.T) {
	block := make([]byte, 8)
	tests := []struct {
		name string
		key  []byte
		mode TEAMode
		iv   []byte
	}{
		{"bez ključa", nil, TEAModeECB, nil},
		{"ključ 15 B", make([]byte, 15), TEAModeECB, nil},
		{"ključ 17 B", make([]byte, 17), TEAModeECB, nil},
		{"CBC bez IV", teaTestKey, TEAModeCBC, nil},
		{"IV 7 B", teaTestKey, TEAModeCBC, make([]byte, 7)},
		{"IV 16 B", teaTestKey, TEAModeCBC, make([]byte, 16)},
		{"mod nije zadat", teaTestKey, 0, teaTestIV},
		{"nepoznat mod", teaTestKey, 99, teaTestIV},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := TEAEncrypt(tt.key, tt.mode, tt.iv, block); err == nil {
				t.Error("TEAEncrypt nije vratio grešku")
			}
			// Greška mora biti zbog parametara, a ne zbog paddinga.
			if _, err := TEADecrypt(tt.key, tt.mode, tt.iv, block); err == nil || errors.Is(err, errTEAPadding) {
				t.Errorf("TEADecrypt: očekivana greška parametra, dobijeno: %v", err)
			}
		})
	}
}

// Nijedna dužina ni sadržaj šifrata ne sme da izazove panic.
func TestTEADecryptArbitraryInput(t *testing.T) {
	for name, mode := range teaModes {
		t.Run(name, func(t *testing.T) {
			for n := 0; n <= 64; n++ {
				for range 50 {
					_, err := TEADecrypt(teaTestKey, mode, teaTestIV, randomBytes(t, n))
					if (n == 0 || n%8 != 0) && err == nil {
						t.Fatalf("šifrat od %d B je prihvaćen", n)
					}
				}
			}
		})
	}
}

// Podrazumevani mod mora da radi i ako se kasnije promeni na CBC.
func TestTEADefaultMode(t *testing.T) {
	plain := []byte("podrazumevani mod")
	enc, err := TEAEncrypt(teaTestKey, DefaultTEAMode, teaTestIV, plain)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := TEADecrypt(teaTestKey, DefaultTEAMode, teaTestIV, enc)
	if err != nil || !bytes.Equal(dec, plain) {
		t.Fatalf("dobijeno %q, greška: %v", dec, err)
	}
}
