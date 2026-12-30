package crypto

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256" // samo radi poređenja
	"fmt"
	"testing"
)

// randomBytes vraća n nasumičnih bajtova.
func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	data := make([]byte, n)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	return data
}

// checkSum poredi dobijeni heš sa standardnom bibliotekom.
func checkSum(t *testing.T, got, data []byte) {
	t.Helper()
	want := sha256.Sum256(data)
	if !bytes.Equal(got, want[:]) {
		t.Fatalf("pogrešan heš za %d B: dobijeno %x, očekivano %x", len(data), got, want)
	}
}

func TestSHA256Sizes(t *testing.T) {
	h := NewSHA256()
	if h.Size() != 32 || h.BlockSize() != 64 {
		t.Fatalf("Size=%d, BlockSize=%d", h.Size(), h.BlockSize())
	}
}

func TestSHA256MatchesStandard(t *testing.T) {
	tests := []struct {
		name string
		data []byte
	}{
		{"prazan ulaz", nil},
		{"abc", []byte("abc")},
		// Granice paddinga
		{"55 B", randomBytes(t, 55)},
		{"56 B", randomBytes(t, 56)},
		{"63 B", randomBytes(t, 63)},
		{"64 B", randomBytes(t, 64)},
		{"65 B", randomBytes(t, 65)},
		{"1 MB", randomBytes(t, 1<<20)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sum := Sum256(tt.data)
			checkSum(t, sum[:], tt.data)

			h := NewSHA256()
			h.Write(tt.data)
			checkSum(t, h.Sum(nil), tt.data)
		})
	}
}

func TestSHA256ChunkedWrite(t *testing.T) {
	data := randomBytes(t, 10_007) // nije deljivo ni sa jednom veličinom dela

	for _, size := range []int{1, 7, 64, 1000} {
		t.Run(fmt.Sprintf("po %d B", size), func(t *testing.T) {
			h := NewSHA256()
			for rest := data; len(rest) > 0; {
				n, err := h.Write(rest[:min(size, len(rest))])
				if err != nil {
					t.Fatal(err)
				}
				rest = rest[n:]
			}
			checkSum(t, h.Sum(nil), data)
		})
	}
}

func TestSHA256SumKeepsState(t *testing.T) {
	data := randomBytes(t, 200)
	h := NewSHA256()

	h.Write(data[:100])
	checkSum(t, h.Sum(nil), data[:100])
	checkSum(t, h.Sum(nil), data[:100]) // ponovljen Sum daje isto

	h.Write(data[100:])
	checkSum(t, h.Sum(nil), data)

	// Sum dodaje heš iza postojećeg sadržaja.
	prefix := []byte("prefiks")
	out := h.Sum(prefix)
	if !bytes.HasPrefix(out, prefix) {
		t.Fatal("Sum je izgubio prefiks")
	}
	checkSum(t, out[len(prefix):], data)
}

func TestSHA256Reset(t *testing.T) {
	h := NewSHA256()
	h.Write([]byte("stari podaci"))
	h.Reset()
	h.Write([]byte("abc"))
	checkSum(t, h.Sum(nil), []byte("abc"))
}
