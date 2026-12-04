package main

import (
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

	"filippo.io/age"
	"github.com/foxboron/age-plugin-tpm/plugin"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
)

const stateDirectory = "/var/lib/fob-tpm"

type worker struct {
	stateDir string
	openTPM  func() (transport.TPMCloser, error)
}

func serve(username string) error {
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
	w := worker{stateDirectory, func() (transport.TPMCloser, error) { return linuxtpm.Open("/dev/tpmrm0") }}
	return w.serveConn(conn, uint32(uid))
}

func peerUID(conn *net.UnixConn) (uint32, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *syscall.Ucred
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		cred, sockErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if sockErr != nil {
		return 0, sockErr
	}
	return cred.Uid, nil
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
	if !validPIN(r.PIN) {
		return response{Error: "invalid"}
	}
	switch r.Op {
	case "generate":
		if r.Ticket != nil || r.Stanza != nil {
			return response{Error: "invalid"}
		}
	case "unwrap":
		if len(r.Ticket) <= sha256.Size || len(r.Ticket) > maxTicket || !validStanza(r.Stanza) {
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
	if r.Op == "unwrap" {
		// Only objects actually created by this broker for this UID and PIN
		// reach the TPM. The caller never selects a device, parent or handle.
		tag, native := r.Ticket[:sha256.Size], r.Ticket[sha256.Size:]
		if !hmac.Equal(tag, ticketMAC(key, uid, r.PIN, native)) {
			return response{Error: "denied"}
		}
		id, err = plugin.DecodeIdentity(string(native))
		if err != nil || !fobKey(id) {
			return response{Error: "denied"}
		}
	}

	tpm, err := w.openTPM()
	if err != nil {
		return response{Error: "device"}
	}
	defer tpm.Close()
	if r.Op == "generate" {
		id, recipient, err := plugin.CreateIdentity(tpm, r.PIN)
		if err != nil || !fobKey(id) {
			return response{Error: "device"}
		}
		native := []byte(id.String())
		ticket := append(ticketMAC(key, uid, r.PIN, native), native...)
		if len(ticket) > maxTicket {
			return response{Error: "device"}
		}
		return response{Ticket: ticket, Recipient: recipient.String()}
	}
	// This specific recipient implementation supports only the classic P-256
	// tagged age stanza. It authenticates the file key before returning it.
	identity := plugin.NewTPMTagIdentity(tpm, func() ([]byte, error) { return r.PIN, nil }, id)
	fileKey, err := identity.Unwrap([]*age.Stanza{r.Stanza})
	if err != nil || len(fileKey) != 16 {
		clear(fileKey)
		return response{Error: "unwrap"}
	}
	return response{FileKey: fileKey}
}

func fobKey(id *plugin.Identity) bool {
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

// UID is four bytes and the authorization is always 32 bytes. Both the
// protocol domain and the complete wrapped native identity are authenticated.
func ticketMAC(key []byte, uid uint32, pin, native []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte("fob-tpm/broker-ticket/v1\x00"))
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
