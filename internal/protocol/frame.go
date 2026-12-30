// Package protocol opisuje okvir poruke koja se šalje preko TCP-a:
// [4 B dužina JSON-a, big-endian][JSON metapodaci][payload, tačno size B]
package protocol

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jankibananki/secure-messenger/internal/crypto"
)

// Vrednosti iz dogovora sa timom. Ako se dogovor promeni, menja se samo ovde.
// Nazivi algoritama su u paketu crypto.
const (
	Version = 1

	TypeMessage   = "msg"
	TypeFile      = "file"
	TypeHandshake = "hsh"
	TypeFSWStart  = "fsw_start"
	TypeFSWStop   = "fsw_stop"

	TimestampFormat = time.RFC3339

	MaxJSONSize      = 64 * 1024 // bajtova
	MaxSenderName    = 64        // znakova
	MaxFilenameBytes = 255

	lengthPrefixSize = 4
)

var (
	// ErrUnknownType: sesija može da pozove SkipPayload i nastavi rad.
	ErrUnknownType = errors.New("nepoznat tip poruke")
	// ErrHashMismatch: payload je pročitan do kraja, ali je oštećen.
	ErrHashMismatch = errors.New("hash šifrata nije ispravan")
)

// emptyHash je SHA-256 praznog ulaza.
var emptyHash = hashHex(crypto.Sum256(nil))

// Metadata je JSON deo okvira.
type Metadata struct {
	Version    int    `json:"version"`
	Type       string `json:"type"`
	SenderID   string `json:"senderId"`
	SenderName string `json:"senderName"`
	Timestamp  string `json:"timestamp"`
	Algorithm  string `json:"algorithm,omitempty"`
	Size       uint64 `json:"size"` // bajtovi šifrata
	MessageID  string `json:"messageId"`
	Filename   string `json:"filename,omitempty"`
	IV         string `json:"iv,omitempty"` // hex
	Hash       string `json:"hash"`         // SHA-256 šifrata, hex
}

// Limits su ograničenja koja dolaze spolja, iz podešavanja.
type Limits struct {
	MaxPayloadSize uint64
}

// NewMetadata popunjava zajednička polja. Size i Hash su na početku za prazan
// payload; posle šifrovanja ih postavlja pozivalac, kao i Filename za fajl.
func NewMetadata(typ, senderID, senderName, alg string, iv []byte) (Metadata, error) {
	messageID, err := newUUID()
	if err != nil {
		return Metadata{}, err
	}
	return Metadata{
		Version:    Version,
		Type:       typ,
		SenderID:   senderID,
		SenderName: senderName,
		Timestamp:  time.Now().UTC().Format(TimestampFormat),
		Algorithm:  alg,
		MessageID:  messageID,
		IV:         hex.EncodeToString(iv),
		Hash:       emptyHash,
	}, nil
}

// Validate proverava sva polja. Za nepoznat tip vraća ErrUnknownType, ali tek
// kad su verzija i size ispravni, da bi payload mogao da se preskoči.
func (m Metadata) Validate(limits Limits) error {
	if m.Version != Version {
		return fmt.Errorf("nepodržana verzija protokola: %d", m.Version)
	}
	// io.CopyN prima int64, pa je to gornja granica i bez limita.
	if m.Size > limits.MaxPayloadSize || m.Size > math.MaxInt64 {
		return fmt.Errorf("payload od %d B je preko dozvoljenih %d B", m.Size, limits.MaxPayloadSize)
	}

	switch m.Type {
	case TypeMessage, TypeFile, TypeHandshake, TypeFSWStart, TypeFSWStop:
	default:
		return fmt.Errorf("%w: %q", ErrUnknownType, m.Type)
	}

	if err := m.validateCommon(); err != nil {
		return err
	}
	if m.Type == TypeFSWStart || m.Type == TypeFSWStop {
		return m.validateControl()
	}
	return m.validateEncrypted()
}

// validateCommon proverava polja koja imaju svi tipovi.
func (m Metadata) validateCommon() error {
	if !validUUID(m.SenderID) {
		return errors.New("senderId nije ispravan UUID")
	}
	if !validUUID(m.MessageID) {
		return errors.New("messageId nije ispravan UUID")
	}
	if n := utf8.RuneCountInString(m.SenderName); n < 1 || n > MaxSenderName || !utf8.ValidString(m.SenderName) {
		return fmt.Errorf("senderName mora imati od 1 do %d znakova u UTF-8", MaxSenderName)
	}
	if _, err := time.Parse(TimestampFormat, m.Timestamp); err != nil {
		return fmt.Errorf("neispravan timestamp: %w", err)
	}
	if !validHash(m.Hash) {
		return errors.New("hash mora imati 64 hex znaka (mala slova)")
	}
	return nil
}

// validateControl proverava FSW komande, koje nemaju payload.
func (m Metadata) validateControl() error {
	if m.Size != 0 || m.Algorithm != "" || m.IV != "" || m.Filename != "" {
		return fmt.Errorf("%s ne sme da ima payload, algorithm, iv ni filename", m.Type)
	}
	if m.Hash != emptyHash {
		return fmt.Errorf("%s mora da ima hash praznog ulaza", m.Type)
	}
	return nil
}

// validateEncrypted proverava tipove sa šifrovanim payload-om.
func (m Metadata) validateEncrypted() error {
	iv, err := hex.DecodeString(m.IV)
	if err != nil {
		return fmt.Errorf("iv nije ispravan hex: %w", err)
	}
	if err := crypto.CheckIV(m.Algorithm, iv); err != nil {
		return err
	}
	if err := crypto.CheckCiphertextSize(m.Algorithm, m.Size); err != nil {
		return err
	}

	if m.Type == TypeFile {
		return validateFilename(m.Filename)
	}
	if m.Filename != "" {
		return fmt.Errorf("%s ne sme da ima filename", m.Type)
	}
	return nil
}

// validateFilename dozvoljava samo ime, bez putanje, da pošiljalac ne bi
// mogao da upiše fajl van foldera za prijem.
func validateFilename(name string) error {
	if name == "" || len(name) > MaxFilenameBytes || !utf8.ValidString(name) {
		return fmt.Errorf("filename mora imati od 1 do %d bajtova u UTF-8", MaxFilenameBytes)
	}
	if name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00") {
		return errors.New("filename sadrži nedozvoljene znakove")
	}
	return nil
}

// WriteFrame proverava metapodatke i šalje ceo okvir. Maksimalan size
// proverava pozivalac, jer limit dolazi iz podešavanja.
// Ako vrati grešku, okvir je možda poslat delimično i vezu treba prekinuti.
func WriteFrame(w io.Writer, m Metadata, payload io.Reader) error {
	if err := m.Validate(Limits{MaxPayloadSize: math.MaxInt64}); err != nil {
		return err
	}
	if m.Size > 0 && payload == nil {
		return errors.New("nedostaje payload")
	}

	data, err := json.Marshal(m)
	if err != nil {
		return fmt.Errorf("pravljenje JSON-a: %w", err)
	}
	if len(data) > MaxJSONSize {
		return fmt.Errorf("JSON od %d B je preko dozvoljenih %d B", len(data), MaxJSONSize)
	}

	head := binary.BigEndian.AppendUint32(nil, uint32(len(data)))
	if _, err := w.Write(append(head, data...)); err != nil {
		return fmt.Errorf("slanje metapodataka: %w", err)
	}
	if m.Size == 0 {
		return nil
	}
	if err := copyExactly(w, payload, m.Size); err != nil {
		return fmt.Errorf("slanje payload-a: %w", err)
	}
	return nil
}

// ReadMetadata čita i proverava JSON deo okvira. Vraća tačno io.EOF ako je
// veza uredno zatvorena između dva okvira. Uz ErrUnknownType vraća i
// metapodatke, da bi mogao da se pozove SkipPayload.
func ReadMetadata(r io.Reader, limits Limits) (Metadata, error) {
	var m Metadata

	var prefix [lengthPrefixSize]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		if err == io.EOF {
			return m, io.EOF
		}
		return m, fmt.Errorf("čitanje dužine JSON-a: %w", err)
	}

	// Dužinu šalje druga strana, pa je proveravamo pre alokacije.
	length := binary.BigEndian.Uint32(prefix[:])
	if length == 0 || length > MaxJSONSize {
		return m, fmt.Errorf("neispravna dužina JSON-a: %d", length)
	}

	data := make([]byte, length)
	if _, err := io.ReadFull(r, data); err != nil {
		return m, fmt.Errorf("čitanje JSON-a: %w", unexpectedEOF(err))
	}
	// json paket bi neispravan UTF-8 prećutno zamenio, pa ga odbijamo ovde.
	if !utf8.Valid(data) {
		return m, errors.New("JSON nije ispravan UTF-8")
	}
	// Nepoznata polja se ignorišu, zbog kompatibilnosti.
	if err := json.Unmarshal(data, &m); err != nil {
		return Metadata{}, fmt.Errorf("neispravan JSON: %w", err)
	}
	return m, m.Validate(limits)
}

// ReadPayloadVerified upisuje payload u dst i proverava SHA-256 šifrata.
// Podaci iz dst smeju da se dešifruju tek ako funkcija ne vrati grešku.
func ReadPayloadVerified(r io.Reader, m Metadata, dst io.Writer) error {
	hasher := crypto.NewSHA256()
	if err := copyExactly(io.MultiWriter(dst, hasher), r, m.Size); err != nil {
		return fmt.Errorf("prijem payload-a: %w", err)
	}

	got := hex.EncodeToString(hasher.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(got), []byte(m.Hash)) != 1 {
		return ErrHashMismatch
	}
	return nil
}

// SkipPayload čita i odbacuje payload, da bi sledeći okvir mogao da se pročita.
func SkipPayload(r io.Reader, m Metadata) error {
	if err := copyExactly(io.Discard, r, m.Size); err != nil {
		return fmt.Errorf("preskakanje payload-a: %w", err)
	}
	return nil
}

// copyExactly kopira tačno n bajtova; ako ih ima manje, vraća grešku.
func copyExactly(dst io.Writer, src io.Reader, n uint64) error {
	if n > math.MaxInt64 {
		return fmt.Errorf("prevelika dužina: %d", n)
	}
	_, err := io.CopyN(dst, src, int64(n))
	return unexpectedEOF(err)
}

// unexpectedEOF: kraj toka usred okvira nije uredan kraj veze.
func unexpectedEOF(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

func hashHex(sum [32]byte) string {
	return hex.EncodeToString(sum[:])
}

// validHash proverava da je s SHA-256 heš zapisan malim hex slovima.
func validHash(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == len([32]byte{}) && s == strings.ToLower(s)
}

// newUUID pravi nasumičan UUID verzije 4.
func newUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("pravljenje UUID-a: %w", err)
	}
	b[6] = b[6]&0x0f | 0x40 // verzija 4
	b[8] = b[8]&0x3f | 0x80 // varijanta iz RFC 9562
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// validUUID proverava format UUID-a sa crticama.
func validUUID(s string) bool {
	if len(s) != 36 {
		return false
	}

	for i := 0; i < len(s); i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if s[i] != '-' {
				return false
			}
			continue
		}

		c := s[i]

		if !((c >= '0' && c <= '9') ||
			(c >= 'a' && c <= 'f') ||
			(c >= 'A' && c <= 'F')) {
			return false
		}
	}

	return true
}
