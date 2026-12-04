package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"filippo.io/hpke"
	"filippo.io/hpke/crypto/ecdh"
	"github.com/foxboron/age-plugin-tpm/plugin"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/simulator"
)

type borrowedTPM struct{ transport.TPMCloser }

func (borrowedTPM) Close() error { return nil }

func privateStateForTest(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestIssuedKeysAndTickets(t *testing.T) {
	plugin.SetLogger(io.Discard)
	sim, err := simulator.OpenSimulator()
	if err != nil {
		t.Fatal(err)
	}
	defer sim.Close()
	w := worker{stateDir: privateStateForTest(t), openTPM: func() (transport.TPMCloser, error) { return borrowedTPM{sim}, nil }}
	pin := bytes.Repeat([]byte("a"), 32)
	const uid = 1200
	fileKey := bytes.Repeat([]byte("z"), 16)
	var req request
	for _, info := range [][]byte{[]byte("one application's key"), {0, 1, 255}} {
		issued := w.handle(uid, request{Op: "generate", PIN: pin, Info: info})
		if issued.Error != "" {
			t.Fatalf("generation: %s", issued.Error)
		}
		pub, err := hpke.DHKEM(ecdh.P256()).NewPublicKey(issued.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		enc, sender, err := hpke.NewSender(pub, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info)
		if err != nil {
			t.Fatal(err)
		}
		body, err := sender.Seal(nil, fileKey)
		if err != nil {
			t.Fatal(err)
		}
		req = request{Op: "open", Info: info, Enc: enc, Ciphertext: body, PIN: pin, Ticket: issued.Ticket}
		if rep := w.handle(uid, req); rep.Error != "" || !bytes.Equal(rep.FileKey, fileKey) {
			t.Fatalf("HPKE open: %s", rep.Error)
		}
	}

	badBody := req
	badBody.Ciphertext = bytes.Clone(req.Ciphertext)
	badBody.Ciphertext[0] ^= 1
	if rep := w.handle(uid, badBody); rep.Error != "unwrap" || len(rep.FileKey) != 0 {
		t.Fatal("returned an unauthenticated result")
	}

	// Reproduce the previous release's ticket using its exact MAC inputs.
	// The trusted host setting supplies the single context that ticket lacked.
	signingKey, err := loadKey(w.stateDir, false)
	if err != nil {
		t.Fatal(err)
	}
	native := req.Ticket[sha256.Size:]
	h := hmac.New(sha256.New, signingKey)
	h.Write([]byte("fob-tpm/broker-ticket/v1\x00"))
	h.Write(binary.BigEndian.AppendUint32(nil, uid))
	h.Write(pin)
	h.Write(native)
	legacy := req
	legacy.Ticket = append(h.Sum(nil), native...)
	if rep := w.handle(uid, legacy); rep.Error != "denied" {
		t.Fatal("accepted old ticket without a policy")
	}
	w.legacyInfo = legacy.Info
	if rep := w.handle(uid, legacy); rep.Error != "" || !bytes.Equal(rep.FileKey, fileKey) {
		t.Fatalf("old ticket: %s", rep.Error)
	}

	// All caller-controlled authorization and input checks precede the device.
	w.openTPM = func() (transport.TPMCloser, error) {
		t.Fatal("rejected request attempted to open TPM")
		return nil, errors.New("unreachable")
	}
	for _, tc := range []struct {
		name   string
		uid    uint32
		modify func(*request)
	}{
		{"different kernel UID", uid + 1, func(r *request) {}},
		{"different PIN", uid, func(r *request) { r.PIN = bytes.Repeat([]byte("b"), 32) }},
		{"different context", uid, func(r *request) { r.Info = []byte("some other context") }},
		{"legacy ticket under another context", uid, func(r *request) { *r = legacy; r.Info = []byte("other") }},
		{"edited object", uid, func(r *request) { r.Ticket = bytes.Clone(r.Ticket); r.Ticket[len(r.Ticket)-1] ^= 1 }},
		{"unsigned TPM object", uid, func(r *request) { r.Ticket = native }},
		{"arbitrary operation", uid, func(r *request) { r.Op = "unknown" }},
		{"off-curve point", uid, func(r *request) { r.Enc = make([]byte, 65); r.Enc[0] = 4 }},
		{"wrong encapsulation size", uid, func(r *request) { r.Enc = r.Enc[1:] }},
		{"wrong ciphertext size", uid, func(r *request) { r.Ciphertext = make([]byte, 33) }},
		{"empty context", uid, func(r *request) { r.Info = nil }},
		{"oversized context", uid, func(r *request) { r.Info = make([]byte, maxInfo+1) }},
		{"invalid PIN", uid, func(r *request) { r.PIN = nil }},
		{"generation with caller material", uid, func(r *request) { r.Op = "generate" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := req
			tc.modify(&r)
			if rep := w.handle(tc.uid, r); rep.Error == "" || len(rep.FileKey) != 0 || len(rep.Ticket) != 0 || len(rep.PublicKey) != 0 {
				t.Error("unexpected output for rejected request")
			}
		})
	}
	if err := os.Remove(filepath.Join(w.stateDir, "broker.key")); err != nil {
		t.Fatal(err)
	}
	if rep := w.handle(uid, req); rep.Error != "state" {
		t.Fatal("open accepted missing broker state")
	}
	if _, err := os.Stat(filepath.Join(w.stateDir, "broker.key")); !os.IsNotExist(err) {
		t.Fatal("open recreated lost state")
	}
}

func TestConcurrentKeyCreationAndCorruptState(t *testing.T) {
	dir := privateStateForTest(t)
	const n = 12
	var wg sync.WaitGroup
	keys := make([][]byte, n)
	for i := range keys {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			k, err := loadKey(dir, true)
			if err != nil {
				t.Error(err)
			}
			keys[i] = k
		}(i)
	}
	wg.Wait()
	for _, k := range keys {
		if len(k) != 32 || !bytes.Equal(k, keys[0]) {
			t.Fatal("concurrent enrollment produced different keys")
		}
	}
	path := filepath.Join(dir, "broker.key")
	if err := os.WriteFile(path, make([]byte, 64), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadKey(dir, true); err == nil {
		t.Fatal("enrollment accepted a zero-filled signer state")
	}
	if err := os.WriteFile(path, []byte("incomplete"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadKey(dir, true); err == nil {
		t.Fatal("enrollment accepted a corrupt key")
	}
	got, _ := os.ReadFile(path)
	if string(got) != "incomplete" {
		t.Fatal("enrollment replaced a corrupt key")
	}
}

func TestDeniedPeerPrecedesRequestAndState(t *testing.T) {
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(t.TempDir(), "s"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	serverResult := make(chan error, 1)
	go func() {
		c, err := l.AcceptUnix()
		if err == nil {
			defer c.Close()
			err = (worker{}).serveConn(c, uint32(os.Geteuid())+1)
		}
		serverResult <- err
	}()
	c, err := net.DialUnix("unix", nil, l.Addr().(*net.UnixAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	// No request bytes have been sent. The UID comes only from the kernel.
	var rep response
	if err := readFrame(c, &rep); err != nil || rep.Error != "denied" {
		t.Fatalf("unexpected peer result: %s, %v", rep.Error, err)
	}
	if err := <-serverResult; err != nil {
		t.Fatal(err)
	}
}

func TestWireLimits(t *testing.T) {
	for _, size := range []uint32{0, maxFrame + 1, ^uint32(0)} {
		header := binary.BigEndian.AppendUint32(nil, size)
		if err := readFrame(bytes.NewReader(header), new(request)); !errors.Is(err, errFrame) {
			t.Errorf("accepted advertised length %d: %v", size, err)
		}
	}
	for _, data := range []string{`{"op":"generate","uid":1200}`, `{}{}`} {
		buf := append(binary.BigEndian.AppendUint32(nil, uint32(len(data))), data...)
		if err := readFrame(bytes.NewReader(buf), new(request)); err == nil {
			t.Error("accepted extraneous request data")
		}
	}
}
