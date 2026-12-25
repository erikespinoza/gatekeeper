package relayv4

import (
	"bytes"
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
