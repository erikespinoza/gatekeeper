package relayv4

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestCommandRoundTripAndValidation(t *testing.T) {
	var buf bytes.Buffer
	if err := ConnectSuccess("12345678-1234-4234-8234-123456789abc").Write(&buf); err != nil {
		t.Fatalf("ConnectSuccess.Write() error = %v", err)
	}
	got, err := Unmarshal(buf.Bytes())
	if err != nil {
		t.Fatalf("Unmarshal(ConnectSuccess) error = %v", err)
	}
	if cs, ok := got.(ConnectSuccess); !ok || cs.SID() != "12345678-1234-4234-8234-123456789abc" {
		t.Fatalf("unexpected ConnectSuccess: %#v", got)
	}

	buf.Reset()
	if err := Data([]byte("hello-ssh")).Write(&buf); err != nil {
		t.Fatalf("Data.Write() error = %v", err)
	}
	got, err = Unmarshal(buf.Bytes())
	if err != nil {
		t.Fatalf("Unmarshal(Data) error = %v", err)
	}
	if d, ok := got.(Data); !ok || string(d) != "hello-ssh" {
		t.Fatalf("unexpected Data: %#v", got)
	}

	// Empty data and unknown tag must fail.
	buf.Reset()
	if err := Data(nil).Write(&buf); err == nil {
		t.Error("expected error writing empty Data")
	}
	if _, err := Unmarshal([]byte{0x00, 0x99}); err == nil {
		t.Error("expected error for unknown tag")
	}
}

func TestManager_LoopbackEcho(t *testing.T) {
	// Start a local TCP echo server standing in for sshd.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen() error = %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	mgr := NewManager(10, 5*time.Second, 2*time.Second)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = mgr.ServeConnect(w, r, host, port, func(*http.Request) bool { return true })
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/v4/connect"
	ws, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("websocket Dial() error = %v", err)
	}
	defer ws.Close()

	// 1. Server sends CONNECT_SUCCESS.
	_, raw, err := ws.ReadMessage()
	if err != nil {
		t.Fatalf("ReadMessage(CONNECT_SUCCESS) error = %v", err)
	}
	cmd, err := Unmarshal(raw)
	if err != nil {
		t.Fatalf("Unmarshal(CONNECT_SUCCESS) error = %v", err)
	}
	if _, ok := cmd.(ConnectSuccess); !ok {
		t.Fatalf("expected ConnectSuccess, got %T", cmd)
	}

	// 2. Client sends DATA -> server replies ACK and echoed DATA.
	var dataFrame bytes.Buffer
	if err := Data([]byte("ping-v4")).Write(&dataFrame); err != nil {
		t.Fatalf("Data.Write() error = %v", err)
	}
	if err := ws.WriteMessage(websocket.BinaryMessage, dataFrame.Bytes()); err != nil {
		t.Fatalf("WriteMessage() error = %v", err)
	}

	var gotAck, gotEcho bool
	for !(gotAck && gotEcho) {
		_, msg, err := ws.ReadMessage()
		if err != nil {
			t.Fatalf("ReadMessage() error = %v", err)
		}
		c, err := Unmarshal(msg)
		if err != nil {
			t.Fatalf("Unmarshal() error = %v", err)
		}
		switch v := c.(type) {
		case Ack:
			if v.Ack() == uint64(len("ping-v4")) {
				gotAck = true
			}
		case Data:
			if string(v) == "ping-v4" {
				gotEcho = true
			}
		}
	}
}

func TestReplayBuffer_WindowAndEviction(t *testing.T) {
	rb := newReplayBuffer(8)
	rb.Append([]byte("12345"))
	if got, ok := rb.SliceFrom(0); !ok || string(got) != "12345" {
		t.Fatalf("SliceFrom(0) = (%q, %v)", got, ok)
	}
	if got, ok := rb.SliceFrom(2); !ok || string(got) != "345" {
		t.Fatalf("SliceFrom(2) = (%q, %v)", got, ok)
	}
	rb.Append([]byte("67890")) // total 10, cap 8 -> retains "34567890" [2, 10]
	if _, ok := rb.SliceFrom(1); ok {
		t.Fatal("expected evicted offset 1 to fail")
	}
	if got, ok := rb.SliceFrom(2); !ok || string(got) != "34567890" {
		t.Fatalf("SliceFrom(2) = (%q, %v), want 34567890", got, ok)
	}
	if _, ok := rb.SliceFrom(11); ok {
		t.Fatal("expected future offset 11 to fail")
	}
}

func TestManager_ReconnectReplayAndOwnership(t *testing.T) {
	// Fake SSH server that echoes and lets the test push server->client bytes while detached.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	sshConnCh := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		sshConnCh <- c
		_, _ = io.Copy(c, c)
	}()
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	mgr := NewManager(10, 10*time.Second, 2*time.Second)
	mgr.ReconnectGrace = 2 * time.Second

	mux := http.NewServeMux()
	mux.HandleFunc("/v4/connect", func(w http.ResponseWriter, r *http.Request) {
		_ = mgr.ServeConnectOwned(w, r, "alice", host, port, func(*http.Request) bool { return true })
	})
	mux.HandleFunc("/v4/reconnect", func(w http.ResponseWriter, r *http.Request) {
		owner := r.URL.Query().Get("owner")
		sid := r.URL.Query().Get("sid")
		ack, _ := strconv.ParseUint(r.URL.Query().Get("ack"), 10, 64)
		_ = mgr.ServeReconnect(w, r, owner, sid, ack, func(*http.Request) bool { return true })
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	baseWS := "ws" + strings.TrimPrefix(srv.URL, "http")
	ws1, _, err := websocket.DefaultDialer.Dial(baseWS+"/v4/connect", nil)
	if err != nil {
		t.Fatalf("dial connect: %v", err)
	}
	_, raw, err := ws1.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	cs, ok := func() (ConnectSuccess, bool) {
		c, err := Unmarshal(raw)
		if err != nil {
			t.Fatal(err)
		}
		v, ok := c.(ConnectSuccess)
		return v, ok
	}()
	if !ok {
		t.Fatalf("expected ConnectSuccess, got %x", raw)
	}
	sid := cs.SID()

	// Send initial bytes and wait until echoed.
	var frame bytes.Buffer
	_ = Data([]byte("abc")).Write(&frame)
	_ = ws1.WriteMessage(websocket.BinaryMessage, frame.Bytes())
	var received int
	for received < 3 {
		_, msg, err := ws1.ReadMessage()
		if err != nil {
			t.Fatal(err)
		}
		c, err := Unmarshal(msg)
		if err != nil {
			t.Fatal(err)
		}
		if d, ok := c.(Data); ok {
			received += len(d)
		}
	}

	// Simulate dropped WebSocket.
	_ = ws1.Close()
	time.Sleep(50 * time.Millisecond)

	// Push bytes from SSH side while client is disconnected.
	sshPeer := <-sshConnCh
	defer sshPeer.Close()
	if _, err := sshPeer.Write([]byte("MISSED")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)

	// Wrong owner rejected (403).
	if _, resp, err := websocket.DefaultDialer.Dial(baseWS+"/v4/reconnect?owner=mallory&sid="+sid+"&ack=3", nil); err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for wrong owner, got err=%v resp=%v", err, resp)
	}
	// Unknown sid rejected (404).
	if _, resp, err := websocket.DefaultDialer.Dial(baseWS+"/v4/reconnect?owner=alice&sid=nope&ack=0", nil); err == nil || resp == nil || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown sid, got err=%v resp=%v", err, resp)
	}

	// Valid reconnect receives RECONNECT_SUCCESS(3) and replays "MISSED".
	ws2, _, err := websocket.DefaultDialer.Dial(baseWS+"/v4/reconnect?owner=alice&sid="+sid+"&ack=3", nil)
	if err != nil {
		t.Fatalf("reconnect dial failed: %v", err)
	}
	defer ws2.Close()

	_, raw, err = ws2.ReadMessage()
	if err != nil {
		t.Fatalf("read RECONNECT_SUCCESS: %v", err)
	}
	rcmd, err := Unmarshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	if rs, ok := rcmd.(ReconnectSuccess); !ok || uint64(rs) != 3 {
		t.Fatalf("got %#v, want ReconnectSuccess(3)", rcmd)
	}

	_, raw, err = ws2.ReadMessage()
	if err != nil {
		t.Fatalf("read replayed DATA: %v", err)
	}
	dcmd, err := Unmarshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	if d, ok := dcmd.(Data); !ok || string(d) != "MISSED" {
		t.Fatalf("got %#v, want Data(MISSED)", dcmd)
	}
	// SessionTarget returns the original target while active.
	if gotHost, gotPort, ok := mgr.SessionTarget(sid); !ok || gotHost != host || gotPort != port {
		t.Fatalf("SessionTarget(%q) = (%q, %d, %v), want (%q, %d, true)", sid, gotHost, gotPort, ok, host, port)
	}
}

func TestSession_AttachAndReplayAfterClose(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c2.Close()
	sess, err := NewSession(c1, RoleServer)
	if err != nil {
		t.Fatal(err)
	}
	_ = sess.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		up := websocket.Upgrader{}
		ws, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		if err := sess.AttachAndReplay(ws, 0); err == nil {
			t.Errorf("expected AttachAndReplay on closed session to fail")
		}
	}))
	defer srv.Close()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	ws, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	_, _, _ = ws.ReadMessage()
}

type failingWriteStdio struct {
	r io.ReadCloser
}

func (f failingWriteStdio) Read(p []byte) (int, error) { return f.r.Read(p) }
func (f failingWriteStdio) Write([]byte) (int, error)  { return 0, io.ErrClosedPipe }
func (f failingWriteStdio) Close() error               { return f.r.Close() }

func TestRunClientWithReconnect_StopsOnStdioWriteError(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		up := websocket.Upgrader{}
		ws, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		var buf bytes.Buffer
		_ = ConnectSuccess("12345678-1234-4234-8234-123456789012").Write(&buf)
		_ = ws.WriteMessage(websocket.BinaryMessage, buf.Bytes())
		buf.Reset()
		_ = Data([]byte("boom")).Write(&buf)
		_ = ws.WriteMessage(websocket.BinaryMessage, buf.Bytes())
		time.Sleep(100 * time.Millisecond)
	}))
	defer srv.Close()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	ws, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}

	reconnectCalled := false
	err = RunClientWithReconnect(context.Background(), failingWriteStdio{r: pr}, ws, func(context.Context, string, uint64) (*websocket.Conn, error) {
		reconnectCalled = true
		return nil, errors.New("should not be called")
	})
	if !errors.Is(err, errStdioWrite) {
		t.Fatalf("got err=%v, want errStdioWrite", err)
	}
	if reconnectCalled {
		t.Fatal("reconnect must not be called on stdio write failure")
	}
}
