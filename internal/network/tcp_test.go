package network

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/jankibananki/secure-messenger/internal/crypto"
	"github.com/jankibananki/secure-messenger/internal/protocol"
)

const testTimeout = 5 * time.Second

// Ceo put poruke: šifrovanje, slanje preko TCP-a, provera hash-a, dešifrovanje.
func TestTCPFrame(t *testing.T) {
	plaintext := []byte("Здраво преко TCP-а!")
	key, err := crypto.DeriveKey("test lozinka")
	if err != nil {
		t.Fatal(err)
	}

	// port 0: operativni sistem bira slobodan port
	listener, err := Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	// Primalac
	received := make(chan []byte, 1)
	failed := make(chan error, 1)
	go func() {
		data, err := receiveOne(listener.Accept, key)
		if err != nil {
			failed <- err
			return
		}
		received <- data
	}()

	// Pošiljalac
	iv, err := crypto.NewIV(crypto.AlgLEACTR)
	if err != nil {
		t.Fatal(err)
	}
	c, err := crypto.New(crypto.AlgLEACTR, key, iv)
	if err != nil {
		t.Fatal(err)
	}
	var enc bytes.Buffer
	if err := c.Encrypt(&enc, bytes.NewReader(plaintext)); err != nil {
		t.Fatal(err)
	}
	m, err := protocol.NewMetadata(protocol.TypeMessage, "550e8400-e29b-41d4-a716-446655440000", "Јана", crypto.AlgLEACTR, iv)
	if err != nil {
		t.Fatal(err)
	}
	sum := crypto.Sum256(enc.Bytes())
	m.Size, m.Hash = uint64(enc.Len()), hex.EncodeToString(sum[:])

	conn, err := Connect(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(testTimeout)); err != nil {
		t.Fatal(err)
	}
	if err := protocol.WriteFrame(conn, m, &enc); err != nil {
		t.Fatal(err)
	}

	select {
	case data := <-received:
		if !bytes.Equal(data, plaintext) {
			t.Fatalf("primljeno %q", data)
		}
	case err := <-failed:
		t.Fatal(err)
	case <-time.After(testTimeout):
		t.Fatal("primalac nije završio na vreme")
	}
}

// receiveOne prihvata vezu, prima jednu poruku i dešifruje je.
func receiveOne(accept func() (net.Conn, error), key []byte) ([]byte, error) {
	conn, err := accept()
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(testTimeout)); err != nil {
		return nil, err
	}

	m, err := protocol.ReadMetadata(conn, protocol.Limits{MaxPayloadSize: 1024})
	if err != nil {
		return nil, err
	}
	if m.Type != protocol.TypeMessage {
		return nil, fmt.Errorf("neočekivan tip: %s", m.Type)
	}
	var enc, plain bytes.Buffer
	if err := protocol.ReadPayloadVerified(conn, m, &enc); err != nil {
		return nil, err
	}

	iv, err := hex.DecodeString(m.IV)
	if err != nil {
		return nil, err
	}
	c, err := crypto.New(m.Algorithm, key, iv)
	if err != nil {
		return nil, err
	}
	if err := c.Decrypt(&plain, &enc); err != nil {
		return nil, err
	}
	return plain.Bytes(), nil
}
