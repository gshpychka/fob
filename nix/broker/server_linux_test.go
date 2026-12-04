package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"filippo.io/age"
	"filippo.io/age/tag"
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
	w := worker{privateStateForTest(t), func() (transport.TPMCloser, error) { return borrowedTPM{sim}, nil }}
	pin := bytes.Repeat([]byte("a"), 32)
	const uid = 1200
	newKey := w.handle(uid, request{Op: "generate", PIN: pin})
	if newKey.Error != "" {
		t.Fatalf("generation: %s", newKey.Error)
	}
	r, err := tag.ParseRecipient(newKey.Recipient)
	if err != nil {
		t.Fatal(err)
	}
	fileKey := bytes.Repeat([]byte("z"), 16)
	stanzas, err := r.Wrap(fileKey)
	if err != nil {
		t.Fatal(err)
	}
	req := request{Op: "unwrap", PIN: pin, Ticket: newKey.Ticket, Stanza: stanzas[0]}
	if rep := w.handle(uid, req); rep.Error != "" || !bytes.Equal(rep.FileKey, fileKey) {
		t.Fatalf("unwrap failed: %s", rep.Error)
	}

	// The public portion of an arbitrary native identity is not a service
	// capability. Rejections must precede even opening a TPM connection.
	w.openTPM = func() (transport.TPMCloser, error) {
		t.Fatal("rejected request attempted to open TPM")
		return nil, errors.New("unreachable")
	}
	damaged := bytes.Clone(req.Ticket)
	damaged[len(damaged)-1] ^= 1
	for _, tc := range []struct {
		name   string
		uid    uint32
		modify func(*request)
	}{
		{"different kernel UID", uid + 1, func(r *request) {}},
		{"different PIN", uid, func(r *request) { r.PIN = bytes.Repeat([]byte("b"), 32) }},
		{"edited object", uid, func(r *request) { r.Ticket = damaged }},
		{"unsigned TPM object", uid, func(r *request) { r.Ticket = r.Ticket[32:] }},
		{"unrecognized operation", uid, func(r *request) { r.Op = "unknown" }},
		{"extra stanza arg", uid, func(r *request) { s := *r.Stanza; s.Args = append(slices.Clone(s.Args), "extra"); r.Stanza = &s }},
		{"oversized stanza body", uid, func(r *request) { s := *r.Stanza; s.Body = make([]byte, 33); r.Stanza = &s }},
		{"different stanza type", uid, func(r *request) { s := *r.Stanza; s.Type = "tpm-ecc"; r.Stanza = &s }},
		{"legacy p256tag", uid, func(r *request) { s := *r.Stanza; s.Type = "p256tag"; r.Stanza = &s }},
		{"invalid PIN", uid, func(r *request) { r.PIN = nil }},
		{"generate with client handle", uid, func(r *request) { r.Op = "generate" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := req
			tc.modify(&r)
			if rep := w.handle(tc.uid, r); rep.Error == "" || len(rep.FileKey) != 0 || len(rep.Ticket) != 0 {
				t.Error("unexpected output for rejected request")
			}
		})
	}
	if err := os.Remove(filepath.Join(w.stateDir, "broker.key")); err != nil {
		t.Fatal(err)
	}
	if rep := w.handle(uid, req); rep.Error != "state" {
		t.Fatal("unwrap accepted missing broker state")
	}
	if _, err := os.Stat(filepath.Join(w.stateDir, "broker.key")); !os.IsNotExist(err) {
		t.Fatal("unwrap recreated lost state")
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
	if validStanza(&age.Stanza{Type: "p256tagv2", Args: []string{"AAAAAA", "bad"}, Body: make([]byte, 32)}) {
		t.Error("accepted malformed P-256 point")
	}
}
