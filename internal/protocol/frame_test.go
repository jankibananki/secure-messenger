package protocol

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"math"
	"runtime"
	"strings"
	"testing"

	"github.com/jankibananki/secure-messenger/internal/crypto"
)

const testSender = "550e8400-e29b-41d4-a716-446655440000"

var (
	testKey    = []byte("0123456789abcdef")
	testLimits = Limits{MaxPayloadSize: 1 << 20}
	testAlgs   = []string{crypto.AlgTEAECB, crypto.AlgTEACBC, crypto.AlgLEACTR}
)

// buildFrame šifruje plaintext i vraća metapodatke i šifrat.
func buildFrame(t *testing.T, typ, alg string, plaintext []byte) (Metadata, []byte) {
	t.Helper()
	iv, err := crypto.NewIV(alg)
	if err != nil {
		t.Fatal(err)
	}
	c, err := crypto.New(alg, testKey, iv)
	if err != nil {
		t.Fatal(err)
	}
	var enc bytes.Buffer
	if err := c.Encrypt(&enc, bytes.NewReader(plaintext)); err != nil {
		t.Fatal(err)
	}

	m, err := NewMetadata(typ, testSender, "Јана", alg, iv)
	if err != nil {
		t.Fatal(err)
	}
	m.Size = uint64(enc.Len())
	m.Hash = hashHex(crypto.Sum256(enc.Bytes()))
	if typ == TypeFile {
		m.Filename = "слика са мора.png"
	}
	return m, enc.Bytes()
}

func mustWrite(t *testing.T, w io.Writer, m Metadata, payload []byte) {
	t.Helper()
	if err := WriteFrame(w, m, bytes.NewReader(payload)); err != nil {
		t.Fatal(err)
	}
}

// mustRead čita ceo okvir i poredi ga sa očekivanim.
func mustRead(t *testing.T, r io.Reader, want Metadata, wantPayload []byte) {
	t.Helper()
	got, err := ReadMetadata(r, testLimits)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("metapodaci:\ndobijeno  %+v\nočekivano %+v", got, want)
	}
	var payload bytes.Buffer
	if err := ReadPayloadVerified(r, got, &payload); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(payload.Bytes(), wantPayload) {
		t.Fatal("payload nije isti")
	}
}

// rawFrame pravi okvir od proizvoljnog JSON-a, bez validacije.
func rawFrame(t *testing.T, v any) []byte {
	t.Helper()
	data, ok := v.([]byte)
	if !ok {
		var err error
		if data, err = json.Marshal(v); err != nil {
			t.Fatal(err)
		}
	}
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(data))), data...)
}

func TestFrameRoundTrip(t *testing.T) {
	for _, typ := range []string{TypeMessage, TypeFile, TypeHandshake} {
		for _, alg := range testAlgs {
			t.Run(typ+"/"+alg, func(t *testing.T) {
				m, enc := buildFrame(t, typ, alg, []byte("Здраво, свете!"))
				var stream bytes.Buffer
				mustWrite(t, &stream, m, enc)
				mustRead(t, &stream, m, enc)

				if _, err := ReadMetadata(&stream, testLimits); err != io.EOF {
					t.Fatalf("posle okvira se očekuje tačno io.EOF, dobijeno: %v", err)
				}
			})
		}
	}

	for _, typ := range []string{TypeFSWStart, TypeFSWStop} {
		t.Run(typ, func(t *testing.T) {
			m, err := NewMetadata(typ, testSender, "Јана", "", nil)
			if err != nil {
				t.Fatal(err)
			}
			var stream bytes.Buffer
			if err := WriteFrame(&stream, m, nil); err != nil {
				t.Fatal(err)
			}
			mustRead(t, &stream, m, nil)
		})
	}
}

// Format na mreži mora biti tačno: dužina (big-endian), JSON, payload.
func TestFrameWireFormat(t *testing.T) {
	m, enc := buildFrame(t, TypeMessage, crypto.AlgTEAECB, []byte("abc"))
	var stream bytes.Buffer
	mustWrite(t, &stream, m, enc)

	raw := stream.Bytes()
	jsonEnd := 4 + int(binary.BigEndian.Uint32(raw))
	if !bytes.Equal(raw[jsonEnd:], enc) {
		t.Fatal("payload ne počinje odmah posle JSON-a")
	}
	var fields map[string]any
	if err := json.Unmarshal(raw[4:jsonEnd], &fields); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"version", "type", "senderId", "senderName", "timestamp", "algorithm", "size", "messageId", "hash"} {
		if _, ok := fields[name]; !ok {
			t.Errorf("nedostaje polje %s", name)
		}
	}
	// Prazna opciona polja se ne šalju.
	for _, name := range []string{"filename", "iv"} {
		if _, ok := fields[name]; ok {
			t.Errorf("polje %s ne bi trebalo da postoji", name)
		}
	}
}

func TestEmptyMessage(t *testing.T) {
	m, enc := buildFrame(t, TypeMessage, crypto.AlgLEACTR, nil)
	if m.Size != 0 {
		t.Fatalf("prazna LEA-CTR poruka ima size %d", m.Size)
	}
	var stream bytes.Buffer
	mustWrite(t, &stream, m, enc)
	mustRead(t, &stream, m, nil)

	for _, alg := range []string{crypto.AlgTEAECB, crypto.AlgTEACBC} {
		m, _ := buildFrame(t, TypeMessage, alg, nil)
		m.Size, m.Hash = 0, emptyHash
		if _, err := ReadMetadata(bytes.NewReader(rawFrame(t, m)), testLimits); err == nil {
			t.Errorf("%s: size 0 je prihvaćen", alg)
		}
		if err := WriteFrame(io.Discard, m, nil); err == nil {
			t.Errorf("%s: size 0 je poslat", alg)
		}
	}
}

func TestCorruptedPayload(t *testing.T) {
	m, enc := buildFrame(t, TypeMessage, crypto.AlgLEACTR, []byte("originalna poruka"))
	next, nextEnc := buildFrame(t, TypeMessage, crypto.AlgLEACTR, []byte("sledeća"))

	bad := bytes.Clone(enc)
	bad[3] ^= 1
	var stream bytes.Buffer
	mustWrite(t, &stream, m, bad)
	mustWrite(t, &stream, next, nextEnc)

	got, err := ReadMetadata(&stream, testLimits)
	if err != nil {
		t.Fatal(err)
	}
	if err := ReadPayloadVerified(&stream, got, io.Discard); !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("očekivana greška hash-a, dobijeno: %v", err)
	}
	// Oštećen payload je pročitan do kraja, pa sledeći okvir radi.
	mustRead(t, &stream, next, nextEnc)
}

func TestShortPayload(t *testing.T) {
	m, enc := buildFrame(t, TypeMessage, crypto.AlgLEACTR, []byte("poruka"))
	short := enc[:len(enc)-1]

	if err := WriteFrame(io.Discard, m, bytes.NewReader(short)); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("WriteFrame: %v", err)
	}
	if err := WriteFrame(io.Discard, m, nil); err == nil {
		t.Error("WriteFrame je prihvatio nil payload")
	}
	if err := ReadPayloadVerified(bytes.NewReader(short), m, io.Discard); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("ReadPayloadVerified: %v", err)
	}
	if err := SkipPayload(bytes.NewReader(nil), m); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("SkipPayload: %v", err)
	}
}

// Prekid na bilo kom mestu okvira je greška, ali ne uredan io.EOF.
func TestTruncatedMetadata(t *testing.T) {
	m, _ := buildFrame(t, TypeMessage, crypto.AlgLEACTR, []byte("a"))
	raw := rawFrame(t, m)
	for n := 1; n < len(raw); n++ {
		if _, err := ReadMetadata(bytes.NewReader(raw[:n]), testLimits); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("prekid posle %d B: %v", n, err)
		}
	}
}

func TestInvalidJSONLength(t *testing.T) {
	for _, length := range []uint32{0, MaxJSONSize + 1, math.MaxUint32} {
		// Iza dužine nema podataka: odbijanje mora da dođe pre čitanja i alokacije.
		r := bytes.NewReader(binary.BigEndian.AppendUint32(nil, length))

		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		_, err := ReadMetadata(r, testLimits)
		runtime.ReadMemStats(&after)

		if err == nil || errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("dužina %d: očekivana greška dužine, dobijeno: %v", length, err)
		}
		if used := after.TotalAlloc - before.TotalAlloc; used > MaxJSONSize {
			t.Errorf("dužina %d: alocirano %d B", length, used)
		}
	}
}

func TestPayloadOverLimit(t *testing.T) {
	m, _ := buildFrame(t, TypeMessage, crypto.AlgLEACTR, []byte("a"))

	m.Size = testLimits.MaxPayloadSize
	if _, err := ReadMetadata(bytes.NewReader(rawFrame(t, m)), testLimits); err != nil {
		t.Errorf("size jednak limitu je odbijen: %v", err)
	}
	for _, size := range []uint64{testLimits.MaxPayloadSize + 1, math.MaxUint64} {
		m.Size = size
		if _, err := ReadMetadata(bytes.NewReader(rawFrame(t, m)), testLimits); err == nil {
			t.Errorf("size %d je prihvaćen", size)
		}
		// Ni nepoznat tip ne sme da natera prijemnik da preskače ogroman payload.
		unknown := m
		unknown.Type = "novo"
		_, err := ReadMetadata(bytes.NewReader(rawFrame(t, unknown)), testLimits)
		if err == nil || errors.Is(err, ErrUnknownType) {
			t.Errorf("nepoznat tip, size %d: %v", size, err)
		}
	}
	// Bez limita i dalje važi granica int64.
	if err := m.Validate(Limits{MaxPayloadSize: math.MaxUint64}); err == nil {
		t.Error("size preko int64 je prihvaćen")
	}
}

func TestInvalidMetadata(t *testing.T) {
	const zeros16 = "0000000000000000"
	tests := []struct {
		name string
		typ  string
		alg  string
		edit func(m *Metadata)
	}{
		{"version 2", TypeMessage, crypto.AlgLEACTR, func(m *Metadata) { m.Version = 2 }},
		{"loš senderId", TypeMessage, crypto.AlgLEACTR, func(m *Metadata) { m.SenderID = "nije-uuid" }},
		{"loš messageId", TypeMessage, crypto.AlgLEACTR, func(m *Metadata) { m.MessageID = strings.Repeat("g", 36) }},
		{"prazno ime", TypeMessage, crypto.AlgLEACTR, func(m *Metadata) { m.SenderName = "" }},
		{"ime od 65 znakova", TypeMessage, crypto.AlgLEACTR, func(m *Metadata) { m.SenderName = strings.Repeat("ж", 65) }},
		{"loš timestamp", TypeMessage, crypto.AlgLEACTR, func(m *Metadata) { m.Timestamp = "30.12.2026. 15:00" }},
		{"hash nije hex", TypeMessage, crypto.AlgLEACTR, func(m *Metadata) { m.Hash = strings.Repeat("z", 64) }},
		{"kratak hash", TypeMessage, crypto.AlgLEACTR, func(m *Metadata) { m.Hash = m.Hash[:62] }},
		{"hash velikim slovima", TypeMessage, crypto.AlgLEACTR, func(m *Metadata) { m.Hash = strings.Repeat("AB", 32) }},
		{"bez algoritma", TypeMessage, crypto.AlgLEACTR, func(m *Metadata) { m.Algorithm = "" }},
		{"nepoznat algoritam", TypeMessage, crypto.AlgLEACTR, func(m *Metadata) { m.Algorithm = "AES" }},
		{"iv nije hex", TypeMessage, crypto.AlgLEACTR, func(m *Metadata) { m.IV = strings.Repeat("z", 32) }},
		{"LEA-CTR iv od 8 B", TypeMessage, crypto.AlgLEACTR, func(m *Metadata) { m.IV = zeros16 }},
		{"LEA-CTR brojač nije 0", TypeMessage, crypto.AlgLEACTR, func(m *Metadata) { m.IV = strings.Repeat("01", 16) }},
		{"TEA-CBC iv od 16 B", TypeMessage, crypto.AlgTEACBC, func(m *Metadata) { m.IV = zeros16 + zeros16 }},
		{"TEA-CBC bez iv", TypeMessage, crypto.AlgTEACBC, func(m *Metadata) { m.IV = "" }},
		{"TEA-ECB sa iv", TypeMessage, crypto.AlgTEAECB, func(m *Metadata) { m.IV = zeros16 }},
		{"TEA size nije deljiv sa 8", TypeMessage, crypto.AlgTEAECB, func(m *Metadata) { m.Size = 9 }},
		{"poruka sa filename", TypeMessage, crypto.AlgLEACTR, func(m *Metadata) { m.Filename = "a.txt" }},
		{"handshake sa filename", TypeHandshake, crypto.AlgLEACTR, func(m *Metadata) { m.Filename = "a.txt" }},
		{"fajl bez imena", TypeFile, crypto.AlgLEACTR, func(m *Metadata) { m.Filename = "" }},
		{"filename ../", TypeFile, crypto.AlgLEACTR, func(m *Metadata) { m.Filename = "../tajna" }},
		{"filename ..", TypeFile, crypto.AlgLEACTR, func(m *Metadata) { m.Filename = ".." }},
		{"filename .", TypeFile, crypto.AlgLEACTR, func(m *Metadata) { m.Filename = "." }},
		{"filename /", TypeFile, crypto.AlgLEACTR, func(m *Metadata) { m.Filename = "/etc/passwd" }},
		{"filename \\", TypeFile, crypto.AlgLEACTR, func(m *Metadata) { m.Filename = `a\b` }},
		{"filename NUL", TypeFile, crypto.AlgLEACTR, func(m *Metadata) { m.Filename = "a\x00b" }},
		{"filename 256 B", TypeFile, crypto.AlgLEACTR, func(m *Metadata) { m.Filename = strings.Repeat("ж", 128) }},
		{"fsw sa size", TypeFSWStart, "", func(m *Metadata) { m.Size = 8 }},
		{"fsw sa algoritmom", TypeFSWStart, "", func(m *Metadata) { m.Algorithm = crypto.AlgTEAECB }},
		{"fsw sa iv", TypeFSWStop, "", func(m *Metadata) { m.IV = zeros16 }},
		{"fsw sa filename", TypeFSWStop, "", func(m *Metadata) { m.Filename = "a.txt" }},
		{"fsw sa drugim hash-om", TypeFSWStop, "", func(m *Metadata) { m.Hash = strings.Repeat("ab", 32) }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var m Metadata
			if tt.alg == "" {
				var err error
				if m, err = NewMetadata(tt.typ, testSender, "Јана", "", nil); err != nil {
					t.Fatal(err)
				}
			} else {
				m, _ = buildFrame(t, tt.typ, tt.alg, []byte("poruka"))
			}
			// Bez izmene je ispravno, pa grešku pravi baš izmenjeno polje.
			if err := m.Validate(testLimits); err != nil {
				t.Fatalf("polazni metapodaci nisu ispravni: %v", err)
			}
			tt.edit(&m)

			_, err := ReadMetadata(bytes.NewReader(rawFrame(t, m)), testLimits)
			if err == nil || errors.Is(err, ErrUnknownType) {
				t.Errorf("ReadMetadata: %v", err)
			}
			if err := WriteFrame(io.Discard, m, bytes.NewReader(make([]byte, 64))); err == nil {
				t.Error("WriteFrame je poslao neispravne metapodatke")
			}
		})
	}
}

func TestInvalidJSON(t *testing.T) {
	m, _ := buildFrame(t, TypeMessage, crypto.AlgLEACTR, []byte("a"))
	good, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	tests := map[string][]byte{
		"nije JSON":        []byte("zdravo"),
		"null":             []byte("null"),
		"negativan size":   bytes.Replace(good, []byte(`"size":1`), []byte(`"size":-1`), 1),
		"neispravan UTF-8": bytes.Replace(good, []byte("Јана"), []byte("\xff\xfe"), 1),
	}
	for name, data := range tests {
		t.Run(name, func(t *testing.T) {
			if bytes.Equal(data, good) {
				t.Fatal("test nije izmenio JSON")
			}
			if _, err := ReadMetadata(bytes.NewReader(rawFrame(t, data)), testLimits); err == nil {
				t.Fatal("neispravan JSON je prihvaćen")
			}
		})
	}
}

func TestMaxLengthNames(t *testing.T) {
	m, enc := buildFrame(t, TypeFile, crypto.AlgLEACTR, []byte("a"))
	m.SenderName = strings.Repeat("ж", 64)      // 64 znaka, 128 B
	m.Filename = strings.Repeat("ж", 127) + "a" // tačno 255 B
	var stream bytes.Buffer
	mustWrite(t, &stream, m, enc)
	mustRead(t, &stream, m, enc)
}

func TestUnknownFieldIgnored(t *testing.T) {
	m, _ := buildFrame(t, TypeMessage, crypto.AlgLEACTR, []byte("a"))
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	data = append([]byte(`{"novoPolje":{"a":[1,2]},`), data[1:]...)

	got, err := ReadMetadata(bytes.NewReader(rawFrame(t, data)), testLimits)
	if err != nil {
		t.Fatal(err)
	}
	if got != m {
		t.Fatal("nepoznato polje je promenilo metapodatke")
	}
}

func TestTwoFrames(t *testing.T) {
	m1, enc1 := buildFrame(t, TypeMessage, crypto.AlgTEACBC, []byte("prva"))
	m2, enc2 := buildFrame(t, TypeFile, crypto.AlgLEACTR, []byte("drugi okvir"))
	var stream bytes.Buffer
	mustWrite(t, &stream, m1, enc1)
	mustWrite(t, &stream, m2, enc2)

	mustRead(t, &stream, m1, enc1)
	mustRead(t, &stream, m2, enc2)
}

func TestSkipUnknownType(t *testing.T) {
	unknown, enc := buildFrame(t, TypeMessage, crypto.AlgLEACTR, []byte("iz nove verzije"))
	unknown.Type = "reakcija"
	next, nextEnc := buildFrame(t, TypeMessage, crypto.AlgLEACTR, []byte("obična poruka"))

	if err := WriteFrame(io.Discard, unknown, bytes.NewReader(enc)); !errors.Is(err, ErrUnknownType) {
		t.Fatalf("WriteFrame: %v", err)
	}

	stream := bytes.NewBuffer(append(rawFrame(t, unknown), enc...))
	mustWrite(t, stream, next, nextEnc)

	m, err := ReadMetadata(stream, testLimits)
	if !errors.Is(err, ErrUnknownType) {
		t.Fatalf("očekivan ErrUnknownType, dobijeno: %v", err)
	}
	if err := SkipPayload(stream, m); err != nil {
		t.Fatal(err)
	}
	mustRead(t, stream, next, nextEnc)
}

func TestNewUUID(t *testing.T) {
	a, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	b, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	if !validUUID(a) || a[14] != '4' || !strings.ContainsRune("89ab", rune(a[19])) {
		t.Errorf("nije UUID verzije 4: %s", a)
	}
	if a == b {
		t.Error("dva ista UUID-a")
	}
}
