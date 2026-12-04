package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"filippo.io/hpke"
	"github.com/foxboron/age-plugin-tpm/plugin"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
)

const stateDirectory = "/var/lib/fob-tpm"

type worker struct {
	stateDir   string
	openTPM    func() (transport.TPMCloser, error)
	legacyInfo []byte
}

func serve(username string, legacyInfo []byte) error {
	if len(legacyInfo) > maxInfo {
		return errors.New("invalid legacy broker context")
	}
	u, err := user.Lookup(username)
	if err != nil {
		return errors.New("cannot resolve the broker client account")
	}
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return errors.New("invalid broker client UID")
	}
	c, err := net.FileConn(os.Stdin)
	if err != nil {
		return errors.New("broker requires a connected Unix socket on fd 0")
	}
	defer c.Close()
	conn, ok := c.(*net.UnixConn)
	if !ok {
		return errors.New("broker requires a Unix peer")
	}
	plugin.SetLogger(io.Discard)
	w := worker{
		stateDir:   stateDirectory,
		openTPM:    func() (transport.TPMCloser, error) { return linuxtpm.Open("/dev/tpmrm0") },
		legacyInfo: legacyInfo,
	}
	return w.serveConn(conn, uint32(uid))
}

func (w worker) serveConn(c *net.UnixConn, allowed uint32) error {
	if err := c.SetDeadline(time.Now().Add(25 * time.Second)); err != nil {
		return err
	}
	uid, err := peerUID(c)
	if err != nil || uid != allowed {
		return writeFrame(c, response{Error: "denied"})
	}
	var req request
	defer func() { clear(req.PIN) }()
	if err := readFrame(c, &req); err != nil {
		return writeFrame(c, response{Error: "invalid"})
	}
	rep := w.handle(uid, req)
	defer clear(rep.FileKey)
	return writeFrame(c, rep)
}

func (w worker) handle(uid uint32, r request) response {
	if !validPIN(r.PIN) || len(r.Info) == 0 || len(r.Info) > maxInfo {
		return response{Error: "invalid"}
	}
	switch r.Op {
	case "generate":
		if r.Ticket != nil || r.Enc != nil || r.Ciphertext != nil {
			return response{Error: "invalid"}
		}
	case "open":
		if len(r.Ticket) <= sha256.Size || len(r.Ticket) > maxTicket || len(r.Enc) != 65 || len(r.Ciphertext) != 32 {
			return response{Error: "invalid"}
		}
		if _, err := ecdh.P256().NewPublicKey(r.Enc); err != nil {
			return response{Error: "invalid"}
		}
	default:
		return response{Error: "invalid"}
	}
	key, err := loadKey(w.stateDir, r.Op == "generate")
	if err != nil {
		return response{Error: "state"}
	}
	defer clear(key)

	var id *plugin.Identity
	if r.Op == "open" {
		// Only objects actually created by this broker for this UID and PIN
		// reach the TPM. The caller never selects a device, parent or handle.
		tag, native := r.Ticket[:sha256.Size], r.Ticket[sha256.Size:]
		valid := hmac.Equal(tag, ticketMAC(key, uid, r.PIN, native, r.Info))
		if !valid && bytes.Equal(w.legacyInfo, r.Info) {
			valid = hmac.Equal(tag, ticketMAC(key, uid, r.PIN, native, nil))
		}
		if !valid {
			return response{Error: "denied"}
		}
		id, err = plugin.DecodeIdentity(string(native))
		if err != nil || !brokerKey(id) {
			return response{Error: "denied"}
		}
	}

	tpm, err := w.openTPM()
	if err != nil {
		return response{Error: "device"}
	}
	defer tpm.Close()
	if r.Op == "generate" {
		id, _, err := plugin.CreateIdentity(tpm, r.PIN)
		if err != nil || !brokerKey(id) {
			return response{Error: "device"}
		}
		native := []byte(id.String())
		ticket := append(ticketMAC(key, uid, r.PIN, native, r.Info), native...)
		if len(ticket) > maxTicket {
			return response{Error: "device"}
		}
		return response{Ticket: ticket, PublicKey: id.Publickey().Bytes()}
	}
	// A fresh base-mode HPKE context authenticates exactly one 16-byte key.
	// The raw key agreement result stays inside the worker.
	k, err := hpke.NewDHKEMPrivateKey(plugin.NewTPMKeyExchange(tpm, r.PIN, id))
	if err != nil {
		return response{Error: "unwrap"}
	}
	recipient, err := hpke.NewRecipient(r.Enc, k, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), r.Info)
	if err != nil {
		return response{Error: "unwrap"}
	}
	fileKey, err := recipient.Open(nil, r.Ciphertext)
	if err != nil || len(fileKey) != 16 {
		clear(fileKey)
		return response{Error: "unwrap"}
	}
	return response{FileKey: fileKey}
}

func brokerKey(id *plugin.Identity) bool {
	if id == nil || id.Version != 2 || !id.HasPIN() {
		return false
	}
	pub, err := id.Public.Contents()
	if err != nil {
		return false
	}
	a := pub.ObjectAttributes
	return a.FixedTPM && a.FixedParent && a.SensitiveDataOrigin && a.UserWithAuth && a.Decrypt && !a.SignEncrypt
}

// Legacy tickets have no embedded context binding. The administrator supplies
// their one authorized context when enabling them. New tickets bind the HPKE
// context at enrollment, under a separate MAC domain, with its length encoded.
func ticketMAC(key []byte, uid uint32, pin, native, info []byte) []byte {
	h := hmac.New(sha256.New, key)
	if info == nil {
		h.Write([]byte("fob-tpm/broker-ticket/v1\x00"))
	} else {
		h.Write([]byte("fob-tpm/broker-ticket/v2\x00"))
		h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(info))))
		h.Write(info)
	}
	h.Write(binary.BigEndian.AppendUint32(nil, uid))
	h.Write(pin)
	h.Write(native)
	return h.Sum(nil)
}

var errKeyState = errors.New("invalid private broker state")

// The service account exclusively owns StateDirectory. Linking a fully written
// temporary key publishes it once across concurrent Accept=yes instances.
func loadKey(dir string, create bool) ([]byte, error) {
	st, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() || st.Mode().Perm() != 0700 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, errKeyState
	}
	path := filepath.Join(dir, "broker.key")
	key, err := readKey(path)
	if !create || !errors.Is(err, os.ErrNotExist) {
		return key, err
	}
	f, err := os.CreateTemp(dir, ".key-")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	var seed [2 * sha256.Size]byte
	defer clear(seed[:])
	rand.Read(seed[:sha256.Size])
	checksum := sha256.Sum256(seed[:sha256.Size])
	copy(seed[sha256.Size:], checksum[:])
	_, err = f.Write(seed[:])
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if err := os.Link(f.Name(), path); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	d, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		return nil, err
	}
	return readKey(path)
}

func readKey(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, errKeyState
	}
	key, err := io.ReadAll(io.LimitReader(f, 2*sha256.Size+1))
	if err != nil || len(key) != 2*sha256.Size {
		clear(key)
		return nil, errKeyState
	}
	checksum := sha256.Sum256(key[:sha256.Size])
	if !hmac.Equal(checksum[:], key[sha256.Size:]) {
		clear(key)
		return nil, errKeyState
	}
	return key[:sha256.Size:sha256.Size], nil
}
