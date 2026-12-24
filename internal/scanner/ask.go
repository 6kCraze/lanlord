package scanner

import (
	"context"
	"encoding/binary"
	"net"
	"regexp"
	"time"

	"github.com/6kCraze/lanlord/internal/model"
)

// question identifies a protocol that waits for the client to speak first.
// Each request is the protocol's own hello or ping: it carries no credentials,
// reads no stored data and changes nothing.
type question struct {
	request string
	// answer reports whether the reply proves the protocol, and fills in what
	// it reveals.
	answer func(svc *model.Service, reply []byte) bool
	// goodbye ends the session politely, if the protocol has a way to.
	goodbye string
}

var questions = map[string]question{
	"redis": {request: "PING\r\n", answer: func(svc *model.Service, reply []byte) bool {
		svc.Banner = sanitize(string(reply), maxBanner)
		return redisReply.Match(reply)
	}},
	"memcached": {request: "version\r\n", answer: func(svc *model.Service, reply []byte) bool {
		m := memcachedReply.FindSubmatch(reply)
		if m == nil {
			return false
		}
		svc.Product, svc.Version = "Memcached", string(m[1])
		svc.Banner = sanitize(string(reply), maxBanner)
		return true
	}},
	// SSLRequest: "may we use TLS?" The server answers one letter, before any
	// user name is mentioned.
	"postgresql": {request: "\x00\x00\x00\x08\x04\xd2\x16\x2f", answer: func(svc *model.Service, reply []byte) bool {
		if len(reply) != 1 || reply[0] != 'S' && reply[0] != 'N' {
			return false
		}
		svc.Product, svc.Banner = "PostgreSQL", "TLS not offered"
		if reply[0] == 'S' {
			svc.Banner = "TLS offered"
		}
		return true
	}},
	"mongodb": {request: mongoHello, answer: func(svc *model.Service, reply []byte) bool {
		const headerLen, opMsg = 16, 2013
		if len(reply) < headerLen ||
			binary.LittleEndian.Uint32(reply[8:]) != mongoRequestID ||
			binary.LittleEndian.Uint32(reply[12:]) != opMsg {
			return false
		}
		svc.Product = "MongoDB"
		return true
	}},
	// CONNECT without a user name. The answer also says whether the broker
	// accepts strangers.
	"mqtt": {
		request: "\x10\x13\x00\x04MQTT\x04\x02\x00\x0a\x00\x07lanlord",
		goodbye: "\xe0\x00",
		answer: func(svc *model.Service, reply []byte) bool {
			if len(reply) != 4 || reply[0] != 0x20 || reply[1] != 2 || reply[3] > 5 {
				return false
			}
			svc.Banner = "Connection without a password refused"
			if reply[3] == 0 {
				svc.Banner = "Connection without a password accepted"
			}
			return true
		},
	},
}

var (
	redisReply     = regexp.MustCompile(`^(\+PONG|-NOAUTH|-DENIED|-NOPERM)\b`)
	memcachedReply = regexp.MustCompile(`^VERSION ([0-9][0-9A-Za-z._-]{0,30})\r\n`)
)

const mongoRequestID = 0x4c4c // any number; the reply repeats it

// mongoHello is an OP_MSG holding the BSON document {hello: 1, $db: "admin"},
// which drivers send before logging in.
var mongoHello = func() string {
	le := binary.LittleEndian
	elements := "\x10hello\x00\x01\x00\x00\x00" + "\x02$db\x00\x06\x00\x00\x00admin\x00"
	doc := string(le.AppendUint32(nil, uint32(4+len(elements)+1))) + elements + "\x00"
	body := "\x00\x00\x00\x00" + "\x00" + doc // flags, section kind
	header := le.AppendUint32(nil, uint32(16+len(body)))
	header = le.AppendUint32(header, mongoRequestID)
	header = le.AppendUint32(header, 0)
	header = le.AppendUint32(header, 2013)
	return string(header) + body
}()

// ask sends the question for the port's usual protocol. Any other reply is
// treated like a greeting, since something else may be using the port.
func (p *prober) ask(ctx context.Context, conn net.Conn, svc model.Service) model.Service {
	defer p.arm(ctx, conn)()
	q, ok := questions[svc.Name]
	if !ok {
		return svc
	}
	if _, err := conn.Write([]byte(q.request)); err != nil {
		return svc
	}
	reply := make([]byte, maxGreeting)
	n, err := conn.Read(reply)
	if n == 0 || err != nil {
		return svc
	}
	answered := svc
	if q.answer(&answered, reply[:n]) {
		answered.Guessed = false
		if q.goodbye != "" {
			_ = conn.SetWriteDeadline(time.Now().Add(p.ioTimeout))
			_, _ = conn.Write([]byte(q.goodbye)) // best effort: we are leaving anyway
		}
		return answered
	}
	return applyGreeting(svc, reply[:n])
}
