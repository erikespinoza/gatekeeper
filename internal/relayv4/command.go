// Package relayv4 implements the corp-relay-v4@google.com WebSocket-to-SSH
// wire protocol exclusively (pre-v4 protocols are intentionally omitted).
package relayv4

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Tag represents an in-band corp-relay-v4@google.com command tag.
type Tag uint16

const (
	TagConnectSuccess   Tag = 1
	TagReconnectSuccess Tag = 2
	TagData             Tag = 4
	TagAck              Tag = 7

	MaxArrayLen = 16 * 1024
	MaxFrameLen = MaxArrayLen + 16
	TagLen      = 2
	AckLen      = 8
	SIDLen      = 4
	MaxSIDLen   = 36
	DataLen     = 4
)

var (
	ErrBadCommand = errors.New("bad command")
	ErrBadLen     = errors.New("bad length")
)

// Command is a corp-relay-v4@google.com wire command.
type Command interface {
	Tag() Tag
	Write(w io.Writer) error
}

// ConnectSuccess carries the ASCII session ID sent by the server on /v4/connect.
type ConnectSuccess []byte

func (c ConnectSuccess) Tag() Tag     { return TagConnectSuccess }
func (c ConnectSuccess) SID() string  { return string(c) }
func (c ConnectSuccess) Write(w io.Writer) error {
	if len(c) < SIDLen || len(c) > MaxSIDLen {
		return fmt.Errorf("%w: SID len %d", ErrBadLen, len(c))
	}
	var hdr [TagLen + SIDLen]byte
	binary.BigEndian.PutUint16(hdr[0:2], uint16(TagConnectSuccess))
	binary.BigEndian.PutUint32(hdr[2:6], uint32(len(c)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(c)
	return err
}

// ReconnectSuccess carries the last acknowledged byte count.
type ReconnectSuccess uint64

func (c ReconnectSuccess) Tag() Tag { return TagReconnectSuccess }
func (c ReconnectSuccess) Write(w io.Writer) error {
	var buf [TagLen + AckLen]byte
	binary.BigEndian.PutUint16(buf[0:2], uint16(TagReconnectSuccess))
	binary.BigEndian.PutUint64(buf[2:10], uint64(c))
	_, err := w.Write(buf[:])
	return err
}

// Data carries raw SSH stream bytes (1..MaxArrayLen).
type Data []byte

func (d Data) Tag() Tag     { return TagData }
func (d Data) Data() []byte { return d }
func (d Data) Write(w io.Writer) error {
	if len(d) == 0 || len(d) > MaxArrayLen {
		return fmt.Errorf("%w: data len %d", ErrBadLen, len(d))
	}
	var hdr [TagLen + DataLen]byte
	binary.BigEndian.PutUint16(hdr[0:2], uint16(TagData))
	binary.BigEndian.PutUint32(hdr[2:6], uint32(len(d)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(d)
	return err
}

// Ack acknowledges total received bytes.
type Ack uint64

func (a Ack) Tag() Tag   { return TagAck }
func (a Ack) Ack() uint64 { return uint64(a) }
func (a Ack) Write(w io.Writer) error {
	var buf [TagLen + AckLen]byte
	binary.BigEndian.PutUint16(buf[0:2], uint16(TagAck))
	binary.BigEndian.PutUint64(buf[2:10], uint64(a))
	_, err := w.Write(buf[:])
	return err
}

// Unmarshal decodes a single binary corp-relay-v4 command.
func Unmarshal(b []byte) (Command, error) {
	if len(b) < TagLen {
		return nil, ErrBadCommand
	}
	tag := Tag(binary.BigEndian.Uint16(b[0:TagLen]))
	body := b[TagLen:]
	switch tag {
	case TagConnectSuccess:
		sid, err := unmarshalLen32(body)
		if err != nil {
			return nil, err
		}
		if len(sid) < SIDLen || len(sid) > MaxSIDLen {
			return nil, fmt.Errorf("%w: SID len %d", ErrBadLen, len(sid))
		}
		return ConnectSuccess(sid), nil
	case TagReconnectSuccess:
		if len(body) != AckLen {
			return nil, fmt.Errorf("%w: ack len %d", ErrBadLen, len(body))
		}
		return ReconnectSuccess(binary.BigEndian.Uint64(body)), nil
	case TagData:
		data, err := unmarshalLen32(body)
		if err != nil {
			return nil, err
		}
		if len(data) == 0 || len(data) > MaxArrayLen {
			return nil, fmt.Errorf("%w: data len %d", ErrBadLen, len(data))
		}
		return Data(data), nil
	case TagAck:
		if len(body) != AckLen {
			return nil, fmt.Errorf("%w: ack len %d", ErrBadLen, len(body))
		}
		return Ack(binary.BigEndian.Uint64(body)), nil
	default:
		return nil, fmt.Errorf("%w: tag %d", ErrBadCommand, tag)
	}
}

func unmarshalLen32(b []byte) ([]byte, error) {
	if len(b) < DataLen {
		return nil, fmt.Errorf("%w: truncated length", ErrBadLen)
	}
	n := binary.BigEndian.Uint32(b[0:DataLen])
	if n > MaxArrayLen {
		return nil, fmt.Errorf("%w: payload %d exceeds max %d", ErrBadLen, n, MaxArrayLen)
	}
	data := b[DataLen:]
	if uint32(len(data)) != n {
		return nil, fmt.Errorf("%w: got %d, want %d", ErrBadLen, len(data), n)
	}
	return data, nil
}
