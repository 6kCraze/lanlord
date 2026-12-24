package scanner

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"

	"github.com/6kCraze/lanlord/internal/model"
)

// answering replies once, after checking that the request is exactly ours.
func answering(t *testing.T, request, reply string) string {
	return serve(t, func(c net.Conn) {
		got := make([]byte, len(request))
		if _, err := io.ReadFull(c, got); err != nil || string(got) != request {
			t.Errorf("request %q, %v", got, err)
		}
		io.WriteString(c, reply)
		io.Copy(io.Discard, c)
	})
}

func TestAsk(t *testing.T) {
	mongoReply := make([]byte, 40)
	binary.LittleEndian.PutUint32(mongoReply[8:], mongoRequestID)
	binary.LittleEndian.PutUint32(mongoReply[12:], 2013)

	tests := []struct {
		port                                           uint16
		question, reply                                string
		wantName, wantProduct, wantVersion, wantBanner string
		guessed                                        bool
	}{
		{6379, "redis", "+PONG\r\n", "redis", "", "", "+PONG", false},
		{6379, "redis", "-NOAUTH Authentication required.\r\n", "redis", "", "", "-NOAUTH Authentication required.", false},
		{6379, "redis", "hello?\r\n", "redis", "", "", "hello?", true},
		{6379, "redis", "SSH-2.0-OpenSSH_9.6\r\n", "ssh", "OpenSSH", "9.6", "SSH-2.0-OpenSSH_9.6", false},
		{11211, "memcached", "VERSION 1.6.21\r\n", "memcached", "Memcached", "1.6.21", "VERSION 1.6.21", false},
		{5432, "postgresql", "S", "postgresql", "PostgreSQL", "", "TLS offered", false},
		{5432, "postgresql", "N", "postgresql", "PostgreSQL", "", "TLS not offered", false},
		{5432, "postgresql", "Nope\n", "postgresql", "", "", "Nope", true},
		{27017, "mongodb", string(mongoReply), "mongodb", "MongoDB", "", "", false},
		{1883, "mqtt", "\x20\x02\x00\x00", "mqtt", "", "", "Connection without a password accepted", false},
		{1883, "mqtt", "\x20\x02\x00\x05", "mqtt", "", "", "Connection without a password refused", false},
	}
	for _, tt := range tests {
		t.Run(tt.question+"/"+tt.wantBanner, func(t *testing.T) {
			got := identifyAs(t, answering(t, questions[tt.question].request, tt.reply), tt.port)
			if got.Name != tt.wantName || got.Product != tt.wantProduct || got.Version != tt.wantVersion ||
				got.Banner != tt.wantBanner || got.Guessed != tt.guessed {
				t.Errorf("got %+v", got)
			}
		})
	}
}

// Every length field in the hand-built packets must match its contents.
func TestQuestionLengths(t *testing.T) {
	if n := binary.LittleEndian.Uint32([]byte(mongoHello)); int(n) != len(mongoHello) {
		t.Errorf("mongo message says %d bytes, has %d", n, len(mongoHello))
	}
	if n := binary.LittleEndian.Uint32([]byte(mongoHello)[21:]); int(n) != len(mongoHello)-21 {
		t.Errorf("mongo document says %d bytes, has %d", n, len(mongoHello)-21)
	}
	if mqtt := questions["mqtt"].request; int(mqtt[1]) != len(mqtt)-2 {
		t.Errorf("MQTT packet says %d bytes, has %d", mqtt[1], len(mqtt)-2)
	}
}

func FuzzAnswers(f *testing.F) {
	f.Add([]byte("+PONG\r\n"))
	f.Add([]byte("\x20\x02\x00\x00"))
	f.Fuzz(func(t *testing.T, reply []byte) {
		for name, q := range questions {
			svc := model.Service{Name: name, Guessed: true}
			q.answer(&svc, reply)
			if bytes.ContainsAny([]byte(svc.Banner+svc.Version), "\x00\x07\x1b\r\n") {
				t.Errorf("%s: control characters in %+v", name, svc)
			}
		}
	})
}
