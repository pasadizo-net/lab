package target //nolint:testpackage // forward is not exported

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func tunnelQuery(t *testing.T, name string) []byte {
	t.Helper()

	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x4242, RecursionDesired: true})

	err := b.StartQuestions()
	if err != nil {
		t.Fatal(err)
	}

	err = b.Question(dnsmessage.Question{
		Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET,
	})
	if err != nil {
		t.Fatal(err)
	}

	out, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}

	return out
}

// authority answers every query with a TXT record, first with a stray
// datagram of another ID that the resolver must skip.
func authority(t *testing.T) net.PacketConn {
	t.Helper()

	conn := listen(t)

	go func() {
		buf := make([]byte, maxDNS)

		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}

			var msg dnsmessage.Message
			if msg.Unpack(buf[:n]) != nil {
				continue
			}

			msg.Response, msg.Authoritative = true, true
			msg.Additionals = nil
			msg.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{
					Name: msg.Questions[0].Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: 60, Length: 0,
				},
				Body: &dnsmessage.TXTResource{TXT: []string{"payload"}},
			}}

			stray := msg
			stray.ID++

			for _, m := range []dnsmessage.Message{stray, msg} {
				out, err := m.Pack()
				if err == nil {
					_, _ = conn.WriteTo(out, from)
				}
			}
		}
	}()

	return conn
}

// listen opens a UDP socket on the loopback that the test closes.
func listen(t *testing.T) net.PacketConn {
	t.Helper()

	var lc net.ListenConfig

	conn, err := lc.ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = conn.Close() })

	return conn
}

// answer reads the resolver's answer to the client.
func answer(t *testing.T, client net.PacketConn) dnsmessage.Message {
	t.Helper()

	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))

	buf := make([]byte, maxDNS)

	n, _, err := client.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}

	var msg dnsmessage.Message

	err = msg.Unpack(buf[:n])
	if err != nil {
		t.Fatal(err)
	}

	return msg
}

func TestForward(t *testing.T) {
	t.Parallel()

	auth := authority(t)
	server, client := listen(t), listen(t)

	authAddr, ok := auth.LocalAddr().(*net.UDPAddr)
	if !ok {
		t.Fatal("not a UDP address")
	}

	cfg := Config{
		CertPath: "", KeyPath: "", Resolver: netip.Addr{}, Names: nil, Zone: "t.lab.example",
		Authority: authAddr.AddrPort(), Shuffle: true, Timeout: 2 * time.Second,
	}

	forward(t.Context(), server, client.LocalAddr(), tunnelQuery(t, "AbC0189.t.lab.example."), cfg)

	msg := answer(t, client)
	if msg.ID != 0x4242 || len(msg.Answers) != 1 || msg.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("answer %+v", msg)
	}

	if q := msg.Questions[0].Name.String(); q != "AbC0189.t.lab.example." {
		t.Errorf("question %s", q)
	}

	// Nothing answers: SERVFAIL after the timeout.
	_ = auth.Close()
	cfg.Timeout = 200 * time.Millisecond

	forward(t.Context(), server, client.LocalAddr(), tunnelQuery(t, "x.t.lab.example."), cfg)

	if msg = answer(t, client); msg.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("answer %+v", msg.Header)
	}
}
