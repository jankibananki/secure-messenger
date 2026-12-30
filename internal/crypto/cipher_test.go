package crypto

import (
	"bytes"
	"crypto/sha256" // samo radi poređenja
	"errors"
	"fmt"
	"io"
	"testing"
	"testing/iotest"
)

var (
	allAlgs       = []string{AlgTEAECB, AlgTEACBC, AlgLEACTR}
	cipherTestKey = []byte("0123456789abcdef")
)

// newCipher pravi šifru sa novim IV-om i vraća i taj IV.
func newCipher(t *testing.T, alg string) (Cipher, []byte) {
	t.Helper()
	iv, err := NewIV(alg)
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(alg, cipherTestKey, iv)
	if err != nil {
		t.Fatal(err)
	}
	return c, iv
}

// run pokreće Encrypt ili Decrypt i vraća izlaz.
func run(t *testing.T, f func(io.Writer, io.Reader) error, src io.Reader) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := f(&out, src); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// forEachAlg pokreće isti test za sve algoritme.
func forEachAlg(t *testing.T, f func(t *testing.T, alg string)) {
	for _, alg := range allAlgs {
		t.Run(alg, func(t *testing.T) { f(t, alg) })
	}
}

func TestCipherRoundTrip(t *testing.T) {
	inputs := [][]byte{[]byte("Здраво, свете! Ђурђевдан"), randomBytes(t, 5<<20)}
	sizes := []int{0, 1, 7, 8, 16, 17,
		// Granice između delova pri strimovanju
		streamChunkSize - 1, streamChunkSize, streamChunkSize + 1, streamChunkSize + 8, 2 * streamChunkSize}
	for _, n := range sizes {
		inputs = append(inputs, randomBytes(t, n))
	}

	forEachAlg(t, func(t *testing.T, alg string) {
		for _, data := range inputs {
			t.Run(fmt.Sprintf("%d B", len(data)), func(t *testing.T) {
				c, _ := newCipher(t, alg)
				enc := run(t, c.Encrypt, bytes.NewReader(data))
				if dec := run(t, c.Decrypt, bytes.NewReader(enc)); !bytes.Equal(dec, data) {
					t.Fatal("dešifrovani podaci nisu isti kao original")
				}
			})
		}
	})
}

// Rezultat ne sme da zavisi od toga u kakvim delovima stižu podaci.
func TestCipherSlowReaders(t *testing.T) {
	data := randomBytes(t, streamChunkSize+13)
	readers := map[string]func(io.Reader) io.Reader{
		"OneByteReader": iotest.OneByteReader,
		"HalfReader":    iotest.HalfReader,
		"DataErrReader": iotest.DataErrReader, // EOF stiže zajedno sa podacima
	}

	forEachAlg(t, func(t *testing.T, alg string) {
		c, _ := newCipher(t, alg)
		enc := run(t, c.Encrypt, bytes.NewReader(data))
		for name, wrap := range readers {
			if got := run(t, c.Encrypt, wrap(bytes.NewReader(data))); !bytes.Equal(got, enc) {
				t.Errorf("%s: drugačiji šifrat", name)
			}
			if got := run(t, c.Decrypt, wrap(bytes.NewReader(enc))); !bytes.Equal(got, data) {
				t.Errorf("%s: drugačiji dešifrovani tekst", name)
			}
		}
	})
}

// Interfejs i direktne funkcije moraju da daju isti šifrat.
func TestCipherMatchesDirectFunctions(t *testing.T) {
	data := randomBytes(t, streamChunkSize+13)

	forEachAlg(t, func(t *testing.T, alg string) {
		c, iv := newCipher(t, alg)
		var want []byte
		var err error
		switch alg {
		case AlgTEAECB:
			want, err = TEAEncrypt(cipherTestKey, TEAModeECB, nil, data)
		case AlgTEACBC:
			want, err = TEAEncrypt(cipherTestKey, TEAModeCBC, iv, data)
		case AlgLEACTR:
			want = xorAll(t, newLEACTR(t, cipherTestKey, iv), data)
		}
		if err != nil {
			t.Fatal(err)
		}
		if got := run(t, c.Encrypt, bytes.NewReader(data)); !bytes.Equal(got, want) {
			t.Fatal("šifrat se razlikuje")
		}
	})
}

// lagChecker meri koliko je najviše bajtova pročitano, a još nije upisano.
type lagChecker struct {
	src            io.Reader
	read, written  int
	maxOutstanding int
}

func (l *lagChecker) Read(p []byte) (int, error) {
	n, err := l.src.Read(p)
	l.read += n
	l.maxOutstanding = max(l.maxOutstanding, l.read-l.written)
	return n, err
}

func (l *lagChecker) Write(p []byte) (int, error) {
	l.written += len(p)
	return len(p), nil
}

// Dokaz da se ulaz obrađuje u delovima, a ne učitava ceo.
func TestCipherStreams(t *testing.T) {
	data := make([]byte, 20*streamChunkSize) // deljivo sa 8, pa je i ispravne dužine za Decrypt

	forEachAlg(t, func(t *testing.T, alg string) {
		c, _ := newCipher(t, alg)
		enc := run(t, c.Encrypt, bytes.NewReader(data))
		for name, op := range map[string]struct {
			f  func(io.Writer, io.Reader) error
			in []byte
		}{"Encrypt": {c.Encrypt, data}, "Decrypt": {c.Decrypt, enc}} {
			l := &lagChecker{src: bytes.NewReader(op.in)}
			if err := op.f(l, l); err != nil {
				t.Fatal(err)
			}
			if limit := streamChunkSize + teaBlockSize; l.maxOutstanding > limit {
				t.Errorf("%s drži %d B, dozvoljeno %d", name, l.maxOutstanding, limit)
			}
		}
	})
}

func TestCipherWrongKey(t *testing.T) {
	data := []byte("tajna poruka za test")
	wrongKey := []byte("0123456789abcdeX")

	forEachAlg(t, func(t *testing.T, alg string) {
		c, iv := newCipher(t, alg)
		enc := run(t, c.Encrypt, bytes.NewReader(data))

		wrong, err := New(alg, wrongKey, iv)
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		err = wrong.Decrypt(&out, bytes.NewReader(enc))

		// CTR samo XOR-uje sa drugim keystream-om: nema šta da proveri,
		// pa ne može da primeti grešku. TEA obično padne na paddingu.
		if alg == AlgLEACTR && err != nil {
			t.Fatalf("CTR ne bi trebalo da vrati grešku: %v", err)
		}
		if err == nil && bytes.Equal(out.Bytes(), data) {
			t.Fatal("pogrešan ključ je vratio original")
		}
	})
}

func TestCipherTruncatedTEA(t *testing.T) {
	for _, alg := range []string{AlgTEAECB, AlgTEACBC} {
		t.Run(alg, func(t *testing.T) {
			c, _ := newCipher(t, alg)
			enc := run(t, c.Encrypt, bytes.NewReader(randomBytes(t, streamChunkSize+20)))
			for _, n := range []int{0, 1, 7, 9, streamChunkSize - 1, streamChunkSize + 1, len(enc) - 1} {
				if err := c.Decrypt(io.Discard, bytes.NewReader(enc[:n])); !errors.Is(err, errTEALength) {
					t.Errorf("%d B: očekivana greška dužine, dobijeno: %v", n, err)
				}
			}
		})
	}
}

// failWriter uvek vraća grešku.
type failWriter struct{ err error }

func (w failWriter) Write([]byte) (int, error) { return 0, w.err }

// Greška čitanja ne sme da se protumači kao kraj podataka.
func TestCipherIOErrors(t *testing.T) {
	forEachAlg(t, func(t *testing.T, alg string) {
		c, _ := newCipher(t, alg)
		for _, f := range []func(io.Writer, io.Reader) error{c.Encrypt, c.Decrypt} {
			src := io.MultiReader(bytes.NewReader(make([]byte, 16)), iotest.ErrReader(io.ErrUnexpectedEOF))
			if err := f(io.Discard, src); !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Errorf("greška čitanja je izgubljena: %v", err)
			}
			if err := f(failWriter{io.ErrClosedPipe}, bytes.NewReader(make([]byte, 16))); !errors.Is(err, io.ErrClosedPipe) {
				t.Errorf("greška upisa je izgubljena: %v", err)
			}
		}
	})
}

func TestCipherInvalidParameters(t *testing.T) {
	for _, alg := range []string{"", "AES", "tea-ecb"} {
		if _, err := New(alg, cipherTestKey, nil); !errors.Is(err, ErrUnknownAlgorithm) {
			t.Errorf("New(%q): %v", alg, err)
		}
		if _, err := NewIV(alg); !errors.Is(err, ErrUnknownAlgorithm) {
			t.Errorf("NewIV(%q): %v", alg, err)
		}
	}

	forEachAlg(t, func(t *testing.T, alg string) {
		_, iv := newCipher(t, alg)
		for _, n := range []int{0, 15, 17} {
			if c, err := New(alg, make([]byte, n), iv); err == nil || c != nil {
				t.Errorf("ključ od %d B je prihvaćen", n)
			}
		}
		if alg == AlgTEAECB {
			return // ECB ne koristi IV
		}
		for _, n := range []int{0, len(iv) - 1, len(iv) + 1} {
			if c, err := New(alg, cipherTestKey, make([]byte, n)); err == nil || c != nil {
				t.Errorf("IV od %d B je prihvaćen", n)
			}
		}
	})
}

func TestNewIV(t *testing.T) {
	wantLen := map[string]int{AlgTEAECB: 0, AlgTEACBC: 8, AlgLEACTR: 16}

	forEachAlg(t, func(t *testing.T, alg string) {
		_, a := newCipher(t, alg)
		_, b := newCipher(t, alg)
		if len(a) != wantLen[alg] {
			t.Fatalf("IV ima %d B, očekivano %d", len(a), wantLen[alg])
		}
		if alg == AlgTEAECB {
			if a != nil {
				t.Fatal("za ECB se očekuje nil")
			}
			return
		}
		if bytes.Equal(a, b) {
			t.Fatal("dva poziva su dala isti IV")
		}
	})
}

func TestDeriveKey(t *testing.T) {
	for _, password := range []string{"lozinka", "Шифра123", "a"} {
		key, err := DeriveKey(password)
		if err != nil {
			t.Fatal(err)
		}
		again, err := DeriveKey(password)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(key, again) {
			t.Error("ista lozinka je dala različit ključ")
		}
		want := sha256.Sum256([]byte(password))
		if len(key) != 16 || !bytes.Equal(key, want[:16]) {
			t.Errorf("dobijeno %x, očekivano %x", key, want[:16])
		}
	}

	if key, err := DeriveKey(""); !errors.Is(err, ErrEmptyPassword) || key != nil {
		t.Errorf("prazna lozinka: ključ %x, greška %v", key, err)
	}
}

// Podrazumevani TEA algoritam mora da radi i ako se kasnije promeni na CBC.
func TestDefaultTEAAlg(t *testing.T) {
	data := []byte("podrazumevani algoritam")
	c, _ := newCipher(t, DefaultTEAAlg)
	enc := run(t, c.Encrypt, bytes.NewReader(data))
	if dec := run(t, c.Decrypt, bytes.NewReader(enc)); !bytes.Equal(dec, data) {
		t.Fatal("dešifrovani podaci nisu isti kao original")
	}
}

func TestCheckIVAndCiphertextSize(t *testing.T) {
	forEachAlg(t, func(t *testing.T, alg string) {
		_, iv := newCipher(t, alg)
		if err := CheckIV(alg, iv); err != nil {
			t.Errorf("ispravan IV je odbijen: %v", err)
		}
		if err := CheckIV(alg, append(iv, 0)); err == nil {
			t.Error("predugačak IV je prihvaćen")
		}
		for _, size := range []uint64{0, 7, 8} {
			wantOK := alg == AlgLEACTR || size == 8
			if err := CheckCiphertextSize(alg, size); (err == nil) != wantOK {
				t.Errorf("size %d: %v", size, err)
			}
		}
	})

	if err := CheckIV(AlgLEACTR, bytes.Repeat([]byte{1}, 16)); err == nil {
		t.Error("prihvaćen je brojač koji ne kreće od 0")
	}
	if err := CheckIV("AES", nil); !errors.Is(err, ErrUnknownAlgorithm) {
		t.Errorf("CheckIV: %v", err)
	}
	if err := CheckCiphertextSize("AES", 8); !errors.Is(err, ErrUnknownAlgorithm) {
		t.Errorf("CheckCiphertextSize: %v", err)
	}
}
