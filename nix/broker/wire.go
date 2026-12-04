package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
)

// The broker accepts one bounded HPKE operation per connection.
const maxFrame = 8192
const maxTicket = 3072
const maxInfo = 128

type request struct {
	Op         string `json:"op"`
	PIN        []byte `json:"pin"`
	Info       []byte `json:"info"`
	Ticket     []byte `json:"ticket,omitempty"`
	Enc        []byte `json:"enc,omitempty"`
	Ciphertext []byte `json:"ciphertext,omitempty"`
}

type response struct {
	Ticket    []byte `json:"ticket,omitempty"`
	PublicKey []byte `json:"publicKey,omitempty"`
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
