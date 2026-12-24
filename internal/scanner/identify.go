package scanner

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"html"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/6kCraze/lanlord/internal/model"
)

const (
	maxGreeting = 1024
	maxHTTPRead = 64 << 10
)

// prober works out what is listening on an open port. It never sends
// credentials, and nothing beyond GET /, a TLS handshake, or one of the fixed
// requests in questions.
type prober struct {
	dial      func(context.Context, netip.AddrPort) (net.Conn, error)
	ioTimeout time.Duration // limit for each read or handshake step
}

// identify takes ownership of conn. Some checks need a fresh connection; the
// old one is always closed first, so a worker holds at most one descriptor.
func (p *prober) identify(ctx context.Context, ap netip.AddrPort, conn net.Conn) model.Service {
	defer func() {
		if conn != nil {
			conn.Close()
		}
	}()
	port := int(ap.Port())
	info := portTable[port]
	// Until the server itself confirms it, a name from the table is a guess.
	base := model.Service{Port: port, Protocol: "tcp", State: model.StateOpen, Name: info.name, Guessed: true}
	if base.Name == "" {
		base.Name, base.Guessed = "unknown", false
	}
	redial := func() bool {
		conn.Close()
		var err error
		conn, err = p.dial(ctx, ap)
		if err != nil {
			conn = nil
		}
		return err == nil
	}

	switch info.probe {
	case probeNone:
		return base
	case probeListen:
		svc, _ := p.listen(ctx, conn, base)
		return svc
	case probeAsk:
		return p.ask(ctx, conn, base)
	case probeTLS:
		svc, _ := p.tls(ctx, conn, base, false)
		return svc
	case probeHTTPS:
		svc, ok := p.tls(ctx, conn, base, true)
		if ok || !redial() {
			return svc
		}
		svc, _, _ = p.http(ctx, conn, base)
		return svc
	case probeUnknown:
		if svc, ok := p.listen(ctx, conn, base); ok {
			return svc
		}
	}

	svc, status, ok := p.http(ctx, conn, base)
	// Many HTTPS servers answer plain HTTP with "400 Bad Request", so a 400
	// is a reason to try TLS as well.
	if ok && status != http.StatusBadRequest || !redial() {
		return svc
	}
	if secure, ok := p.tls(ctx, conn, base, true); ok {
		return secure
	}
	return svc
}

// arm limits the next step and makes cancellation interrupt it at once.
func (p *prober) arm(ctx context.Context, conn net.Conn) (disarm func() bool) {
	// An absolute deadline also defeats servers that drip a byte at a time.
	_ = conn.SetDeadline(time.Now().Add(p.ioTimeout))
	return context.AfterFunc(ctx, func() { conn.Close() })
}

// listen reads a greeting. ok is false when the server said nothing.
func (p *prober) listen(ctx context.Context, conn net.Conn, svc model.Service) (_ model.Service, ok bool) {
	defer p.arm(ctx, conn)()
	deadline := time.Now().Add(p.ioTimeout)
	raw := make([]byte, 0, maxGreeting)
	for len(raw) < maxGreeting && !bytes.ContainsRune(raw, '\n') {
		n, err := conn.Read(raw[len(raw):maxGreeting])
		raw = raw[:len(raw)+n]
		if err != nil {
			break
		}
		// Binary greetings have no newline, so stop after a short silence, but
		// never let a slow drip push back the overall deadline.
		quiet := time.Now().Add(p.ioTimeout / 5)
		if quiet.After(deadline) {
			quiet = deadline
		}
		_ = conn.SetReadDeadline(quiet)
	}
	if len(raw) == 0 {
		return svc, false
	}
	return applyGreeting(svc, raw), true
}

// http sends GET / and reads the Server header and page title. ok is false
// when the reply was not HTTP.
func (p *prober) http(ctx context.Context, conn net.Conn, svc model.Service) (_ model.Service, status int, ok bool) {
	defer p.arm(ctx, conn)()
	host, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
	request := "GET / HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: lanlord\r\nAccept: */*\r\nConnection: close\r\n\r\n"
	if _, err := io.WriteString(conn, request); err != nil {
		return svc, 0, false
	}
	r := bufio.NewReader(io.LimitReader(conn, maxHTTPRead))
	if head, _ := r.Peek(5); string(head) != "HTTP/" {
		// Something else on a web port, for example SSH moved to 443.
		raw, _ := r.Peek(min(r.Buffered(), maxGreeting))
		if len(raw) == 0 {
			return svc, 0, false
		}
		return applyGreeting(svc, raw), 0, false
	}
	statusLine, _ := r.Peek(min(r.Buffered(), maxGreeting))
	statusLine, _, _ = bytes.Cut(statusLine, []byte("\n"))
	resp, err := http.ReadResponse(r, nil)
	if err != nil {
		// A malformed reply still shows that the port speaks HTTP. Its headers
		// cannot be trusted, so keep only the status line.
		svc = confirmHTTP(svc)
		svc.Banner = sanitize(string(statusLine), 60)
		return svc, 0, true
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body) // a truncated page may still have a title

	svc = confirmHTTP(svc)
	server := sanitize(resp.Header.Get("Server"), 100)
	svc.Product, svc.Version = parseServerHeader(server)
	parts := []string{sanitize(resp.Proto+" "+resp.Status, 60)}
	if server != "" {
		parts = append(parts, "Server: "+server)
	}
	if title := pageTitle(body); title != "" {
		parts = append(parts, "Title: "+title)
	}
	if svc.Banner != "" {
		parts = append(parts, svc.Banner) // certificate name, set by tls
	}
	svc.Banner = sanitize(strings.Join(parts, " | "), maxBanner)
	return svc, resp.StatusCode, true
}

// confirmHTTP names a service that answered in HTTP. A more specific table name
// such as "docker" stays, and stays a guess: the reply proves HTTP, not which
// application is behind it.
func confirmHTTP(svc model.Service) model.Service {
	switch svc.Name {
	case "unknown", "http", "https":
		svc.Name, svc.Guessed = "http", false
		if svc.TLS {
			svc.Name = "https"
		}
	}
	return svc
}

// tls tries a handshake and records the certificate name, then continues with
// HTTP or a greeting inside the session. ok is false when it is not TLS. The
// handshake alone leaves Guessed as it was: any protocol can run inside TLS.
func (p *prober) tls(ctx context.Context, conn net.Conn, svc model.Service, tryHTTP bool) (_ model.Service, ok bool) {
	defer p.arm(ctx, conn)()
	client := tls.Client(conn, inspectTLS)
	if err := client.HandshakeContext(ctx); err != nil {
		svc.TLS = isTLSError(err)
		return svc, svc.TLS
	}
	svc.TLS = true
	if certs := client.ConnectionState().PeerCertificates; len(certs) > 0 {
		name := certs[0].Subject.CommonName
		if name == "" && len(certs[0].DNSNames) > 0 {
			name = certs[0].DNSNames[0]
		}
		if name = sanitize(name, 80); name != "" {
			svc.Banner = "Certificate: " + name
		}
	}
	if tryHTTP {
		svc, _, _ = p.http(ctx, client, svc)
		return svc, true
	}
	cert := svc.Banner
	if greeted, ok := p.listen(ctx, client, svc); ok {
		svc = greeted
		if cert != "" {
			svc.Banner = sanitize(sanitize(svc.Banner, 150)+" | "+cert, maxBanner)
		}
	}
	return svc, true
}

// inspectTLS accepts any certificate and old protocol versions on purpose. We
// want to describe what a device offers, not trust it, and nothing secret is
// ever sent over the connection.
var inspectTLS = &tls.Config{
	InsecureSkipVerify: true,
	MinVersion:         tls.VersionTLS10,
	CipherSuites:       allCipherSuites(),
}

func allCipherSuites() []uint16 {
	var ids []uint16
	for _, c := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		ids = append(ids, c.ID)
	}
	return ids
}

// isTLSError separates "speaks TLS but refused us", for example because it
// wants a client certificate, from "does not speak TLS at all".
func isTLSError(err error) bool {
	if _, notTLS := errors.AsType[tls.RecordHeaderError](err); notTLS {
		return false
	}
	if op, ok := errors.AsType[*net.OpError](err); ok {
		return op.Op == "remote error" // a TLS alert from the peer
	}
	return strings.HasPrefix(err.Error(), "tls: ")
}

var titleTag = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func pageTitle(body []byte) string {
	m := titleTag.FindSubmatch(body)
	if m == nil {
		return ""
	}
	// Unescape before sanitizing, or "&#27;" would smuggle in an escape.
	return sanitize(html.UnescapeString(string(m[1])), 80)
}

var (
	productVersion = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9_.+-]*)/v?([0-9][0-9A-Za-z_.-]*)`)
	plainProduct   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.+-]*$`)
)

// parseServerHeader understands "name/1.2 ..." and a bare "name". Anything
// else stays in the banner only: no product is better than a wrong one.
func parseServerHeader(s string) (product, version string) {
	// UPnP servers send "OS/version UPnP/1.0 product/version".
	if _, after, ok := strings.Cut(s, " UPnP/"); ok {
		_, s, _ = strings.Cut(after, " ")
	}
	if m := productVersion.FindStringSubmatch(s); m != nil {
		return m[1], m[2]
	}
	if plainProduct.MatchString(s) {
		return s, ""
	}
	return "", ""
}

// greetings are tried in order against the sanitized first line. Protocols
// announce themselves, so a match overrides the name guessed from the port.
var greetings = []struct {
	name    string
	pattern *regexp.Regexp
	product string // used when the pattern has no product group
}{
	{"ssh", regexp.MustCompile(`^SSH-[0-9.]+-(?P<product>OpenSSH)_(?:for_Windows_)?(?P<version>[0-9]+\.[0-9]+)`), ""},
	{"ssh", regexp.MustCompile(`^SSH-[0-9.]+-(?P<product>[A-Za-z]+)[_-](?P<version>[0-9][0-9.]*)`), ""},
	{"ssh", regexp.MustCompile(`^SSH-[0-9.]+-`), ""},
	{"ftp", regexp.MustCompile(`^220[ -].*\b(?P<product>vsFTPd|ProFTPD|FileZilla Server) v?(?P<version>[0-9][0-9A-Za-z.]*)`), ""},
	{"ftp", regexp.MustCompile(`^220[ -].*\b(?P<product>Pure-FTPd|Microsoft FTP Service)`), ""},
	{"smtp", regexp.MustCompile(`^220[ -].*SMTP (?P<product>Exim) (?P<version>[0-9][0-9.]*)`), ""},
	{"smtp", regexp.MustCompile(`^220[ -].*SMTP (?P<product>Postfix|Sendmail)`), ""},
	{"smtp", regexp.MustCompile(`^220[ -].*SMTP`), ""},
	{"ftp", regexp.MustCompile(`(?i)^220[ -].*FTP`), ""},
	{"imap", regexp.MustCompile(`^\* (?:OK|PREAUTH).*\b(?P<product>Dovecot)`), ""},
	{"imap", regexp.MustCompile(`^\* (?:OK|PREAUTH)`), ""},
	{"pop3", regexp.MustCompile(`^\+OK.*\b(?P<product>Dovecot)`), ""},
	{"pop3", regexp.MustCompile(`^\+OK`), ""},
	{"vnc", regexp.MustCompile(`^RFB [0-9]{3}\.[0-9]{3}`), ""},
	{"rsync", regexp.MustCompile(`^@RSYNCD: `), ""},
	{"redis", regexp.MustCompile(`^-DENIED Redis`), "Redis"},
}

// applyGreeting fills in svc from the first bytes a server sent.
func applyGreeting(svc model.Service, raw []byte) model.Service {
	if version, ok := mysqlVersion(raw); ok {
		// Keep only the version: the rest of the packet is random per
		// connection and would make every scan look like a change.
		svc.Name, svc.Product, svc.Version = "mysql", "MySQL", version
		svc.Guessed = false
		if before, _, found := strings.Cut(version, "-MariaDB"); found {
			svc.Product, svc.Version = "MariaDB", strings.TrimPrefix(before, "5.5.5-")
		}
		svc.Banner = version
		return svc
	}
	if len(raw) > 1 && raw[0] == telnetIAC && raw[1] >= 0xfb {
		svc.Name, svc.Guessed = "telnet", false
		raw = stripTelnet(raw)
	}
	svc.Banner = sanitize(string(raw), maxBanner)
	for _, g := range greetings {
		m := g.pattern.FindStringSubmatch(svc.Banner)
		if m == nil {
			continue
		}
		// Keep the more specific table name, such as "submission" or "imaps".
		if !sameProtocol(svc.Name, g.name) {
			svc.Name = g.name
		}
		svc.Guessed = false
		svc.Product = g.product
		if i := g.pattern.SubexpIndex("product"); i > 0 {
			svc.Product = m[i]
		}
		if i := g.pattern.SubexpIndex("version"); i > 0 {
			svc.Version = strings.TrimRight(m[i], ".")
		}
		break
	}
	return svc
}

func sameProtocol(tableName, detected string) bool {
	return tableName == detected+"s" || tableName == "submission" && detected == "smtp"
}

// mysqlVersion reads the handshake packet: 3-byte length, sequence number 0,
// protocol version 10, then a NUL-terminated version string.
func mysqlVersion(raw []byte) (string, bool) {
	if len(raw) < 6 || raw[3] != 0 || raw[4] != 10 {
		return "", false
	}
	v, _, found := bytes.Cut(raw[5:], []byte{0})
	if !found || len(v) == 0 || v[0] < '0' || v[0] > '9' {
		return "", false
	}
	return sanitize(string(v), 80), true
}

const telnetIAC = 0xff

// stripTelnet removes option negotiation (IAC, verb, option), leaving any
// login prompt. We never answer the negotiation.
func stripTelnet(raw []byte) []byte {
	var out []byte
	for i := 0; i < len(raw); i++ {
		if raw[i] != telnetIAC {
			out = append(out, raw[i])
			continue
		}
		i++
		if i < len(raw) && raw[i] >= 0xfb && raw[i] <= 0xfe {
			i++
		}
	}
	return out
}
