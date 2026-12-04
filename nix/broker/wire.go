package main

import (
	"bytes"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"

	"filippo.io/age"
)

// The broker accepts one frame per connection. The only encrypted input it
// handles is a single age file-key stanza; the file body stays in the client.
const maxFrame = 8192
const maxTicket = 3072
const stanzaType = "p256tagv2"

type request struct {
	Op     string      `json:"op"`
	PIN    []byte      `json:"pin"`
	Ticket []byte      `json:"ticket,omitempty"`
	Stanza *age.Stanza `json:"stanza,omitempty"`
}

type response struct {
	Ticket    []byte `json:"ticket,omitempty"`
	Recipient string `json:"recipient,omitempty"`
	FileKey   []byte `json:"fileKey,omitempty"`
	Error     string `json:"error,omitempty"`
}

var errFrame = errors.New("invalid Fob TPM broker frame")

func readFrame(r io.Reader, v any) error {
	var size [4]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n == 0 || n > maxFrame {
		return errFrame
	}
	buf := make([]byte, int(n))
	defer clear(buf)
	if _, err := io.ReadFull(r, buf); err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(buf))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return errFrame
	}
	if d.Decode(new(any)) != io.EOF {
		return errFrame
	}
	return nil
}

func writeFrame(w io.Writer, v any) error {
	buf, err := json.Marshal(v)
	if err != nil {
		return errFrame
	}
	defer clear(buf)
	if len(buf) > maxFrame {
		return errFrame
	}
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(len(buf)))
	if _, err := w.Write(size[:]); err != nil {
		return err
	}
	_, err = w.Write(buf)
	return err
}

func validPIN(pin []byte) bool {
	// Fob encodes 24 independent random bytes with unpadded base64url.
	if len(pin) != 32 {
		return false
	}
	for _, c := range pin {
		if !(c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func validStanza(s *age.Stanza) bool {
	if s == nil || s.Type != stanzaType || len(s.Args) != 2 || len(s.Body) != 32 {
		return false
	}
	b64 := base64.RawStdEncoding.Strict()
	if len(s.Args[0]) != b64.EncodedLen(4) || len(s.Args[1]) != b64.EncodedLen(65) {
		return false
	}
	tag, err := b64.DecodeString(s.Args[0])
	if err != nil || len(tag) != 4 {
		return false
	}
	enc, err := b64.DecodeString(s.Args[1])
	if err != nil || len(enc) != 65 {
		return false
	}
	_, err = ecdh.P256().NewPublicKey(enc)
	return err == nil
}
