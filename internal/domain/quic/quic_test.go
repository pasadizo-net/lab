package quic_test

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"testing"

	"github.com/pasadizo-net/lab/internal/domain/quic"
	"github.com/pasadizo-net/lab/internal/domain/tlsinfo"
)

// TestClientKeysRFC9001 checks the key schedule against RFC 9001 appendix A.1.
func TestClientKeysRFC9001(t *testing.T) {
	t.Parallel()

	dcid, _ := hex.DecodeString("8394c8f03e515708")

	keys, err := quic.ClientKeys(quic.Version1, dcid)
	if err != nil {
		t.Fatal(err)
	}

	want := map[string]string{
		"key": "1f369613dd76d5467730efcbe3b1a22d",
		"iv":  "fa044b2f42a3fd3b46fb255c",
		"hp":  "9f50449e04a0e810283a1e9933adedd2",
	}
	got := map[string]string{
		"key": hex.EncodeToString(keys.Key),
		"iv":  hex.EncodeToString(keys.IV),
		"hp":  hex.EncodeToString(keys.HP),
	}

	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %s, want %s", k, got[k], v)
		}
	}
}

// TestClientKeysRFC9369 checks the version 2 key schedule against RFC 9369
// appendix A.1.
func TestClientKeysRFC9369(t *testing.T) {
	t.Parallel()

	dcid, _ := hex.DecodeString("8394c8f03e515708")

	keys, err := quic.ClientKeys(quic.Version2, dcid)
	if err != nil {
		t.Fatal(err)
	}

	if got := hex.EncodeToString(keys.Key); got != "8b1a0bc121284290a29e0971b5cd045d" {
		t.Errorf("key = %s", got)
	}

	if got := hex.EncodeToString(keys.HP); got != "45b95e15235d6f45a6b19cbcb0294ba9" {
		t.Errorf("hp = %s", got)
	}
}

// datagrams reads the fixture: the first two datagrams curl 8.23 (ngtcp2,
// OpenSSL 4.1) sent for https://www.example.com/ over HTTP/3, each with a
// two-byte length prefix. Its ClientHello is larger than one Initial, so
// the CRYPTO stream spans both datagrams.
func datagrams(t *testing.T) [][]byte {
	t.Helper()

	b, err := os.ReadFile("testdata/curl-initial.bin")
	if err != nil {
		t.Fatal(err)
	}

	var out [][]byte

	for len(b) > 2 {
		n := int(binary.BigEndian.Uint16(b))
		out = append(out, b[2:2+n])
		b = b[2+n:]
	}

	return out
}

func TestRealInitialSpansTwoDatagrams(t *testing.T) {
	t.Parallel()

	var asm quic.Assembler

	grams := datagrams(t)
	if len(grams) != 2 {
		t.Fatalf("fixture has %d datagrams", len(grams))
	}

	for i, g := range grams {
		if !quic.IsLongHeader(g) {
			t.Fatalf("datagram %d: no long header", i)
		}

		frames, err := quic.Frames(g)
		if err != nil {
			t.Fatalf("datagram %d: %v", i, err)
		}

		asm.Add(frames)

		stream := asm.Contiguous()
		n, ok := tlsinfo.MessageLength(stream)

		complete := ok && len(stream) >= n
		if i == 0 && complete {
			t.Fatal("hello complete after the first datagram")
		}

		if i == 1 {
			if !complete {
				t.Fatalf("hello incomplete after both datagrams: %d of %d bytes", len(stream), n)
			}

			h, err := tlsinfo.FromMessage(stream[:n])
			if err != nil {
				t.Fatal(err)
			}

			if h.ServerName != "www.example.com" {
				t.Fatalf("server name %q", h.ServerName)
			}
		}
	}
}

func TestFramesRejectsTampering(t *testing.T) {
	t.Parallel()

	g := bytes.Clone(datagrams(t)[0])
	g[len(g)-1] ^= 0xff

	_, err := quic.Frames(g)
	if !errors.Is(err, quic.ErrDecrypt) {
		t.Fatalf("got %v, want ErrDecrypt", err)
	}
}

func TestNotQUIC(t *testing.T) {
	t.Parallel()

	if quic.IsLongHeader([]byte{0x16, 0x03, 0x01, 0x00, 0x10}) {
		t.Fatal("TLS taken for QUIC")
	}

	_, err := quic.Frames([]byte{0x40, 1, 2, 3})
	if !errors.Is(err, quic.ErrNotInitial) {
		t.Fatalf("short header: %v", err)
	}
}

func TestAssemblerOutOfOrder(t *testing.T) {
	t.Parallel()

	var asm quic.Assembler

	asm.Add([]quic.Frame{{Offset: 4, Data: []byte("efgh")}})

	if len(asm.Contiguous()) != 0 {
		t.Fatal("gap at offset zero not respected")
	}

	asm.Add([]quic.Frame{{Offset: 0, Data: []byte("abcdef")}})

	if got := string(asm.Contiguous()); got != "abcdefgh" {
		t.Fatalf("got %q", got)
	}
}
