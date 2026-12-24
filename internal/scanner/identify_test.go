package scanner

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/6kCraze/lanlord/internal/model"
)

// serve runs handler for every connection to a loopback listener.
func serve(t *testing.T, handler func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				handler(c)
			}()
		}
	}()
	return ln.Addr().String()
}

func greet(s string) func(net.Conn) {
	return func(c net.Conn) {
		io.WriteString(c, s)
		io.Copy(io.Discard, c)
	}
}

// identifyAs identifies the listener at address as if it were on port.
func identifyAs(t *testing.T, address string, port uint16) model.Service {
	t.Helper()
	dial := func(ctx context.Context, _ netip.AddrPort) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "tcp4", address)
	}
	ap := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
	conn, err := dial(t.Context(), ap)
	if err != nil {
		t.Fatal(err)
	}
	p := &prober{dial: dial, ioTimeout: 300 * time.Millisecond}
	return p.identify(t.Context(), ap, conn)
}

func selfSigned(t *testing.T, cn string) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

func TestIdentifyGreeting(t *testing.T) {
	mysql := "\x4a\x00\x00\x00\x0a8.0.36\x00\x01\x02\x03\x04random-salt"
	maria := "\x4a\x00\x00\x00\x0a5.5.5-10.6.12-MariaDB-log\x00\x01\x02salt"
	tests := []struct {
		port                              uint16
		greeting                          string
		name, product, version, bannerHas string
		guessed                           bool
	}{
		{22, "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3\r\n", "ssh", "OpenSSH", "9.6", "9.6p1", false},
		{40022, "SSH-2.0-dropbear_2020.81\r\n", "ssh", "dropbear", "2020.81", "dropbear", false},
		{443, "SSH-2.0-OpenSSH_8.4\r\n", "ssh", "OpenSSH", "8.4", "SSH", false},
		{22, "SSH-2.0-OpenSSH_for_Windows_8.1\r\n", "ssh", "OpenSSH", "8.1", "Windows", false},
		{21, "220 (vsFTPd 3.0.3)\r\n", "ftp", "vsFTPd", "3.0.3", "220", false},
		{40021, "220 ProFTPD Server ready\r\n", "ftp", "", "", "ProFTPD", false},
		{25, "220 mail.lan ESMTP Exim 4.94.2 Mon\r\n", "smtp", "Exim", "4.94.2", "mail.lan", false},
		{587, "220 mail.lan ESMTP Postfix\r\n", "submission", "Postfix", "", "mail.lan", false},
		{143, "* OK Dovecot ready.\r\n", "imap", "Dovecot", "", "ready", false},
		{5900, "RFB 003.008\n", "vnc", "", "", "RFB", false},
		{3306, mysql, "mysql", "MySQL", "8.0.36", "8.0.36", false},
		{3306, maria, "mysql", "MariaDB", "10.6.12", "MariaDB", false},
		{23, "\xff\xfd\x18\xff\xfb\x01router login: ", "telnet", "", "", "router login:", false},
		{22, "\x1b[31mSSH-2.0-Evil\x07\x00\r\n", "ssh", "", "", "SSH-2.0-Evil", false},
		// Unrecognized text proves nothing about the table's guess.
		{22, "go away\r\n", "ssh", "", "", "go away", true},
		{40000, "hello there\n", "unknown", "", "", "hello there", false},
	}
	for _, tt := range tests {
		t.Run(tt.name+"/"+tt.product, func(t *testing.T) {
			got := identifyAs(t, serve(t, greet(tt.greeting)), tt.port)
			if got.Name != tt.name || got.Product != tt.product || got.Version != tt.version || got.Guessed != tt.guessed {
				t.Errorf("got %q %q %q guessed=%v", got.Name, got.Product, got.Version, got.Guessed)
			}
			if !strings.Contains(got.Banner, tt.bannerHas) || strings.Contains(got.Banner, "salt") {
				t.Errorf("banner %q", got.Banner)
			}
			if got.Port != int(tt.port) || got.Protocol != "tcp" || got.State != model.StateOpen || got.TLS {
				t.Errorf("unexpected fields: %+v", got)
			}
		})
	}
}

func TestIdentifyHTTP(t *testing.T) {
	page := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/" {
			t.Errorf("probe sent %s %s", r.Method, r.URL)
		}
		w.Header().Set("Server", "nginx/1.18.0 (Ubuntu)")
		io.WriteString(w, "<html><TITLE>\n Router &amp; &#27;[31mAdmin </TITLE>")
	})
	plain := httptest.NewServer(page)
	defer plain.Close()
	secure := httptest.NewUnstartedServer(page)
	secure.TLS = selfSigned(t, "nas.home")
	secure.Config.ErrorLog = log.New(io.Discard, "", 0)
	secure.StartTLS()
	defer secure.Close()

	tests := []struct {
		name     string
		server   *httptest.Server
		port     uint16
		wantName string
		wantTLS  bool
		guessed  bool
	}{
		{"http", plain, 80, "http", false, false},
		{"http on https port", plain, 443, "http", false, false},
		{"http on unknown port", plain, 40000, "http", false, false},
		{"HTTP does not prove docker", plain, 2375, "docker", false, true},
		{"https", secure, 443, "https", true, false},
		{"https on http port", secure, 8080, "https", true, false},
		{"https on unknown port", secure, 40000, "https", true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := identifyAs(t, tt.server.Listener.Addr().String(), tt.port)
			if got.Name != tt.wantName || got.TLS != tt.wantTLS || got.Guessed != tt.guessed ||
				got.Product != "nginx" || got.Version != "1.18.0" {
				t.Errorf("got %+v", got)
			}
			want := "HTTP/1.1 200 OK | Server: nginx/1.18.0 (Ubuntu) | Title: Router & Admin"
			if tt.wantTLS {
				want += " | Certificate: nas.home"
			}
			if got.Banner != want {
				t.Errorf("banner %q, want %q", got.Banner, want)
			}
		})
	}
}

func TestIdentifyTLS(t *testing.T) {
	cfg := selfSigned(t, "mail.home")
	imap := serve(t, func(c net.Conn) { greet("* OK Dovecot ready.\r\n")(tls.Server(c, cfg)) })
	mute := serve(t, func(c net.Conn) { greet("")(tls.Server(c, cfg)) })

	got := identifyAs(t, imap, 993)
	if got.Name != "imaps" || got.Guessed || !got.TLS || got.Product != "Dovecot" || got.Banner != "* OK Dovecot ready. | Certificate: mail.home" {
		t.Errorf("imap: %+v", got)
	}
	// A handshake alone does not confirm the application protocol.
	for port, name := range map[uint16]string{8883: "mqtts", 443: "https"} {
		if got := identifyAs(t, mute, port); got.Name != name || !got.Guessed || !got.TLS || got.Banner != "Certificate: mail.home" {
			t.Errorf("handshake only on %d: %+v", port, got)
		}
	}
	if got := identifyAs(t, mute, 40000); got.Name != "unknown" || got.Guessed || !got.TLS {
		t.Errorf("handshake only on unlisted port: %+v", got)
	}
}

func TestIdentifyClientCertificateRequired(t *testing.T) {
	cfg := selfSigned(t, "docker.home")
	cfg.ClientAuth = tls.RequireAnyClientCert
	cfg.MaxVersion = tls.VersionTLS12 // the refusal arrives during the handshake
	addr := serve(t, func(c net.Conn) { tls.Server(c, cfg).Handshake() })
	if got := identifyAs(t, addr, 2376); !got.TLS || got.Name != "docker-tls" || !got.Guessed {
		t.Errorf("got %+v", got)
	}
}

// A silent server leaves only the table: a guess, or "unknown".
func TestIdentifySilent(t *testing.T) {
	addr := serve(t, greet(""))
	for port, name := range map[uint16]string{22: "ssh", 80: "http", 443: "https", 40000: "unknown"} {
		got := identifyAs(t, addr, port)
		if got.Name != name || got.Guessed != (name != "unknown") || got.TLS || got.Banner != "" {
			t.Errorf("port %d: %+v", port, got)
		}
	}
}

// Printers put anything they receive on paper, and listen-only protocols must
// not be sent requests either.
func TestIdentifySendsNothing(t *testing.T) {
	for _, port := range []uint16{9100, 515, 502, 5900} {
		received := make(chan int64, 1)
		addr := serve(t, func(c net.Conn) {
			n, _ := io.Copy(io.Discard, c)
			received <- n
		})
		got := identifyAs(t, addr, port)
		if got.Name != portTable[int(port)].name || !got.Guessed || got.Banner != "" {
			t.Errorf("port %d: got %+v", port, got)
		}
		if n := <-received; n != 0 {
			t.Errorf("port %d received %d bytes", port, n)
		}
	}
}

func TestIdentifyBoundsHostileServers(t *testing.T) {
	flood := func(c net.Conn) {
		for {
			if _, err := io.WriteString(c, strings.Repeat("A", 4096)); err != nil {
				return
			}
		}
	}
	drip := func(c net.Conn) {
		for {
			if _, err := io.WriteString(c, "x"); err != nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	for name, h := range map[string]func(net.Conn){"flood": flood, "drip": drip} {
		for _, port := range []uint16{22, 80, 443, 40000} {
			start := time.Now()
			got := identifyAs(t, serve(t, h), port)
			if len(got.Banner) > maxBanner {
				t.Errorf("%s on %d: banner is %d bytes", name, port, len(got.Banner))
			}
			if d := time.Since(start); d > 3*time.Second {
				t.Errorf("%s on %d took %v", name, port, d)
			}
		}
	}
}

func TestSanitize(t *testing.T) {
	tests := []struct{ in, want string }{
		{"plain", "plain"},
		{"  a\r\n\tb  ", "a b"},
		{"\x1b[1;31mred\x1b[0m", "red"},
		{"\x1b]0;owned\x07title", "title"},
		{"a\x00b\x08c\x7f", "abc"},
		{"caf\u00e9 \u202egnp.exe\u200b", "caf\u00e9 gnp.exe"},
		{"bad\xff\xfeutf8", "badutf8"},
		{"\u009b31mC1", "31mC1"},
		{"", ""},
	}
	for _, tt := range tests {
		if got := sanitize(tt.in, maxBanner); got != tt.want {
			t.Errorf("sanitize(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
	long := sanitize(strings.Repeat("\u00e9", 400)+"\x1b", 255)
	if len(long) != 254 || !utf8.ValidString(long) {
		t.Errorf("long input: %d bytes, valid %v", len(long), utf8.ValidString(long))
	}
}

func FuzzSanitize(f *testing.F) {
	f.Add("\x1b[31mhi\x1b]0;x\x07")
	f.Fuzz(func(t *testing.T, s string) {
		got := sanitize(s, maxBanner)
		control := strings.ContainsFunc(got, func(r rune) bool { return r < 0x20 || r >= 0x7f && r < 0xa0 })
		if len(got) > maxBanner || !utf8.ValidString(got) || control {
			t.Errorf("sanitize(%q) = %q", s, got)
		}
	})
}

func TestCleanHostname(t *testing.T) {
	for in, want := range map[string]string{
		"nas.lan.": "nas.lan", "a_b-1": "a_b-1", "<script>.lan.": "", "a\x1b[2J": "", strings.Repeat("a", 254): "",
	} {
		if got := cleanHostname(in); got != want {
			t.Errorf("cleanHostname(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseServerHeader(t *testing.T) {
	tests := []struct{ in, product, version string }{
		{"nginx/1.18.0 (Ubuntu)", "nginx", "1.18.0"},
		{"Apache", "Apache", ""},
		{"Microsoft-IIS/10.0", "Microsoft-IIS", "10.0"},
		{"Linux/3.4 UPnP/1.0 MiniUPnPd/1.9", "MiniUPnPd", "1.9"},
		{"Some Router Thing", "", ""},
		{"", "", ""},
	}
	for _, tt := range tests {
		if p, v := parseServerHeader(tt.in); p != tt.product || v != tt.version {
			t.Errorf("%q: got %q %q", tt.in, p, v)
		}
	}
}

// Found in the test lab: a control character in one header made the whole
// reply unparseable, and a confirmed web server was reported as a guess.
func TestIdentifyMalformedHTTP(t *testing.T) {
	address := serve(t, func(c net.Conn) {
		c.Read(make([]byte, 1024))
		io.WriteString(c, "HTTP/1.1 200 OK\r\nServer: \x1b]0;owned\x07evil/6.6\r\n\r\n<title>x</title>")
	})
	got := identifyAs(t, address, 8080)
	if got.Name != "http" || got.Guessed || got.Product != "" || got.Banner != "HTTP/1.1 200 OK" {
		t.Errorf("got %+v", got)
	}
}
