// Package tlsinfo reads what a filter needs from a TLS ClientHello: the
// server name and the JA4 fingerprint.
//
// Record reassembly, validation and JA4 come from Pasadizo's own ClientHello
// parser (common/tlshello). That parser reduces the server name to a count, so
// the name itself is read here with cryptobyte.
package tlsinfo

import (
	"bytes"
	"errors"
	"io"

	"github.com/pasadizo-net/pasadizo/common/tlshello"
	"golang.org/x/crypto/cryptobyte"
)

const (
	recordHandshake  = 0x16
	recordMajor      = 0x03
	handshakeHello   = 0x01
	extServerName    = 0x0000
	nameTypeHost     = 0x00
	helloRandomBytes = 32
)

// Errors returned by this package.
var (
	// ErrIncomplete means the bytes seen so far hold only part of a hello.
	ErrIncomplete = errors.New("tlsinfo: incomplete ClientHello")
	// ErrNotTLS means the stream does not start with a TLS handshake record.
	ErrNotTLS = errors.New("tlsinfo: not a TLS handshake")
	// ErrMalformed means the hello could not be read.
	ErrMalformed = errors.New("tlsinfo: malformed ClientHello")
)

// Hello is what the filter keeps of a ClientHello.
type Hello struct {
	// ServerName is the first host name of the server_name extension, or
	// empty when the hello carries none. With ECH it is the outer, public
	// name, which is what a filter on the path sees.
	ServerName string
	// JA4 is the JA4 fingerprint, computed by tlshello. It is empty when
	// tlshello rejects the hello.
	JA4 string
}

// LooksLikeTLS reports whether b starts like a TLS handshake record. It needs
// three bytes.
func LooksLikeTLS(b []byte) bool {
	return len(b) >= 3 && b[0] == recordHandshake && b[1] == recordMajor
}

// FromStream reads a ClientHello from the first bytes a client sent on a TCP
// connection. The hello may span several TLS records and any number of TCP
// segments; ErrIncomplete asks for more bytes.
func FromStream(stream []byte) (Hello, error) {
	if len(stream) < 3 { //nolint:mnd // a record header is identified by its first three bytes
		return Hello{}, ErrIncomplete
	}

	if !LooksLikeTLS(stream) {
		return Hello{}, ErrNotTLS
	}

	_, message, err := tlshello.ReadRecords(bytes.NewReader(stream))
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return Hello{}, ErrIncomplete
	}

	if err != nil {
		return Hello{}, errors.Join(ErrMalformed, err)
	}

	return FromMessage(message)
}

// FromMessage reads a complete ClientHello handshake message, as a QUIC
// CRYPTO stream carries it (no record layer).
func FromMessage(message []byte) (Hello, error) {
	name, err := ServerName(message)
	if err != nil {
		return Hello{}, err
	}

	hello := Hello{ServerName: name, JA4: ""}

	parsed, perr := tlshello.Parse(message)
	if perr == nil {
		hello.JA4 = parsed.JA4
	}

	return hello, nil
}

// MessageLength returns the full length of the handshake message that starts
// msg, or false when fewer than four bytes are known.
func MessageLength(msg []byte) (int, bool) {
	if len(msg) < 4 { //nolint:mnd // type and 24-bit length
		return 0, false
	}

	return 4 + (int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3])), true //nolint:mnd // 24-bit big-endian length
}

// ServerName returns the host name of the server_name extension of a
// ClientHello handshake message, or "" when there is none.
func ServerName(message []byte) (string, error) {
	s := cryptobyte.String(message)

	var (
		typ               uint8
		body              cryptobyte.String
		legacyVersion     uint16
		sessionID, comp   cryptobyte.String
		ciphers, extBlock cryptobyte.String
	)

	if !s.ReadUint8(&typ) || typ != handshakeHello || !s.ReadUint24LengthPrefixed(&body) {
		return "", ErrMalformed
	}

	if !body.ReadUint16(&legacyVersion) || !body.Skip(helloRandomBytes) ||
		!body.ReadUint8LengthPrefixed(&sessionID) || !body.ReadUint16LengthPrefixed(&ciphers) ||
		!body.ReadUint8LengthPrefixed(&comp) {
		return "", ErrMalformed
	}

	if body.Empty() {
		return "", nil
	}

	if !body.ReadUint16LengthPrefixed(&extBlock) {
		return "", ErrMalformed
	}

	for !extBlock.Empty() {
		var (
			extType uint16
			ext     cryptobyte.String
		)

		if !extBlock.ReadUint16(&extType) || !extBlock.ReadUint16LengthPrefixed(&ext) {
			return "", ErrMalformed
		}

		if extType != extServerName {
			continue
		}

		return hostName(ext)
	}

	return "", nil
}

func hostName(ext cryptobyte.String) (string, error) {
	var list cryptobyte.String
	if !ext.ReadUint16LengthPrefixed(&list) {
		return "", ErrMalformed
	}

	for !list.Empty() {
		var (
			nameType uint8
			name     cryptobyte.String
		)

		if !list.ReadUint8(&nameType) || !list.ReadUint16LengthPrefixed(&name) {
			return "", ErrMalformed
		}

		if nameType == nameTypeHost {
			return string(name), nil
		}
	}

	return "", nil
}
