package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"filippo.io/age"
	"filippo.io/age/tag"
	"filippo.io/nistec"
)

// Executable exit codes give Fob a bounded diagnostic without forwarding
// arbitrary stderr from any subprocess that receives private data.
type brokerFailure int

const (
	unavailable brokerFailure = 20 + iota
	unauthorized
	brokerDevice
	brokerState
	brokerUnwrap
)

func (b brokerFailure) Error() string {
	switch b {
	case unauthorized:
		return "Fob TPM broker denied authorization"
	case brokerDevice:
		return "Fob TPM broker cannot use its TPM device"
	case brokerState:
		return "Fob TPM broker cannot use its private state"
	case brokerUnwrap:
		return "Fob TPM broker could not unwrap the file key"
	default:
		return "Fob TPM broker is unavailable"
	}
}

const socketPath = "/run/fob-tpm/broker.sock"
const identityPrefix = "FOB-BROKER-KEY-1-"
const stanzaType = "p256tagv2"
const fileKeyInfo = "age-encryption.org/" + stanzaType

// brokerRequest authenticates the root-created systemd listener before
// transmitting authorization. Socket directory entries are managed by root.
func brokerRequest(req request) (response, error) {
	var reply response
	dir, err := os.Lstat(filepath.Dir(socketPath))
	if err != nil {
		return reply, unavailable
	}
	if !dir.IsDir() || dir.Mode().Perm()&0o022 != 0 || dir.Sys().(*syscall.Stat_t).Uid != 0 {
		return reply, errors.New("untrusted Fob broker socket directory")
	}
	conn, err := net.DialTimeout("unix", socketPath, 5*time.Second)
	if errors.Is(err, os.ErrPermission) {
		return reply, unauthorized
	}
	if err != nil {
		return reply, unavailable
	}
	defer conn.Close()
	uid, err := peerUID(conn.(*net.UnixConn))
	if err != nil || uid != 0 {
		return reply, errors.New("untrusted Fob broker listener")
	}
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return reply, err
	}
	if err := writeFrame(conn, req); err != nil {
		return reply, err
	}
	if err := readFrame(conn, &reply); err != nil {
		return response{}, err
	}
	switch reply.Error {
	case "":
		return reply, nil
	case "denied":
		return response{}, unauthorized
	case "state":
		return response{}, brokerState
	case "device":
		return response{}, brokerDevice
	case "unwrap":
		return response{}, brokerUnwrap
	default:
		return response{}, errors.New("invalid Fob TPM broker response")
	}
}

type exchange func(request) (response, error)

func runClient(mode string, auth, input io.Reader, output io.Writer, rpc exchange) error {
	// The parent supplies the PIN and, on decryption, the public recipient and ticket.
	frame, err := io.ReadAll(io.LimitReader(auth, maxFrame+1))
	if err != nil {
		return err
	}
	defer clear(frame)
	pin, identity, ok := bytes.Cut(frame, []byte{'\n'})
	if len(frame) > maxFrame || !ok || !validPIN(pin) {
		return errors.New("invalid Fob authorization frame")
	}
	switch mode {
	case "--fob-generate":
		if len(identity) != 0 {
			return errors.New("unexpected identity in generation request")
		}
		res, err := rpc(request{Op: "generate", PIN: pin, Info: []byte(fileKeyInfo)})
		if err != nil {
			return err
		}
		defer clear(res.Ticket)
		defer clear(res.FileKey)
		if res.FileKey != nil || len(res.Ticket) == 0 || len(res.Ticket) > maxTicket || len(res.PublicKey) != 65 {
			return errors.New("invalid Fob broker enrollment response")
		}
		p, err := nistec.NewP256Point().SetBytes(res.PublicKey)
		if err != nil {
			return errors.New("invalid public key from Fob broker")
		}
		recipient, err := tag.NewClassicRecipient(p.BytesCompressed())
		if err != nil {
			return errors.New("invalid recipient for Fob broker key")
		}
		_, err = fmt.Fprintf(output, "# Recipient: %s\n%s%s\n", recipient.String(), identityPrefix, base64.RawURLEncoding.EncodeToString(res.Ticket))
		return err
	case "--fob-decrypt":
		public, ticketLine, ok := bytes.Cut(identity, []byte{'\n'})
		if !ok {
			return errors.New("missing Fob broker recipient")
		}
		recipient, err := tag.ParseRecipient(string(public))
		if err != nil || recipient.Hybrid() {
			return errors.New("invalid Fob broker recipient")
		}
		encoded, ok := bytes.CutPrefix(ticketLine, []byte(identityPrefix))
		if !ok {
			return errors.New("expected a Fob broker ticket")
		}
		encoded = bytes.TrimSuffix(encoded, []byte{'\n'})
		if len(encoded) == 0 || bytes.ContainsAny(encoded, "\r\n") {
			return errors.New("invalid Fob broker ticket")
		}
		ticket := make([]byte, base64.RawURLEncoding.DecodedLen(len(encoded)))
		defer clear(ticket)
		n, err := base64.RawURLEncoding.Strict().Decode(ticket, encoded)
		if err != nil || n == 0 || n > maxTicket {
			return errors.New("invalid Fob broker ticket")
		}
		plain, err := age.Decrypt(input, &brokerIdentity{rpc: rpc, ticket: ticket[:n], pin: pin, recipient: recipient})
		if err != nil {
			return err
		}
		_, err = io.Copy(output, plain)
		return err
	default:
		return errors.New("unsupported Fob broker operation")
	}
}

type brokerIdentity struct {
	rpc       exchange
	ticket    []byte
	pin       []byte
	recipient *tag.Recipient
}

func (i *brokerIdentity) Unwrap(stanzas []*age.Stanza) ([]byte, error) {
	// Fob writes one p256tagv2 recipient. age may add unrelated grease stanzas.
	var matched *age.Stanza
	for _, s := range stanzas {
		if s.Type != stanzaType {
			continue
		}
		if matched != nil {
			return nil, errors.New("invalid Fob age recipient stanza")
		}
		matched = s
	}
	if matched == nil {
		return nil, age.ErrIncorrectIdentity
	}
	b64 := base64.RawStdEncoding.Strict()
	if len(matched.Args) != 2 || len(matched.Body) != 32 ||
		len(matched.Args[0]) != b64.EncodedLen(4) || len(matched.Args[1]) != b64.EncodedLen(65) {
		return nil, errors.New("invalid Fob age recipient stanza")
	}
	tagValue, err := b64.DecodeString(matched.Args[0])
	if err != nil || len(tagValue) != 4 {
		return nil, errors.New("invalid Fob age recipient tag")
	}
	enc, err := b64.DecodeString(matched.Args[1])
	if err != nil || len(enc) != 65 {
		return nil, errors.New("invalid Fob age encapsulated key")
	}
	if _, err := ecdh.P256().NewPublicKey(enc); err != nil {
		return nil, errors.New("invalid Fob age encapsulated point")
	}
	want, err := i.recipient.TagV2(enc)
	if err != nil || subtle.ConstantTimeCompare(want, tagValue) != 1 {
		return nil, age.ErrIncorrectIdentity
	}
	res, err := i.rpc(request{Op: "open", PIN: i.pin, Ticket: i.ticket, Info: []byte(fileKeyInfo), Enc: enc, Ciphertext: matched.Body})
	if err != nil {
		return nil, err
	}
	if len(res.FileKey) != 16 || res.PublicKey != nil || res.Ticket != nil {
		clear(res.FileKey)
		clear(res.Ticket)
		return nil, errors.New("invalid file key from Fob broker")
	}
	return res.FileKey, nil
}
