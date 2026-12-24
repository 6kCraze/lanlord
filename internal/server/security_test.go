package server

import (
	"context"
	"io/fs"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/6kCraze/lanlord/internal/model"
)

func TestHostHeader(t *testing.T) {
	_, ts := newTestServer(t, nil, newTestStore(t))
	tests := []struct {
		host string
		want int
	}{
		{"localhost", 200},
		{"LOCALHOST:7777", 200},
		{"127.0.0.1:7777", 200},
		{"[::1]:7777", 200},
		{"[::1]", 200},
		{"evil.example", 403},
		{"evil.example:7777", 403},
		{"localhost.evil.example", 403},
		{"127.0.0.1.evil.example", 403},
		{"192.168.1.5:7777", 403},
		{"0.0.0.0:7777", 403},
	}
	for _, tt := range tests {
		t.Run(tt.host, func(t *testing.T) {
			for _, path := range []string{"/", "/api/status"} {
				resp, body := call(t, ts, "GET", path, "", func(r *http.Request) { r.Host = tt.host })
				wantStatus(t, resp, body, tt.want)
			}
		})
	}
}

func TestCrossOriginWrites(t *testing.T) {
	_, ts := newTestServer(t, nil, newTestStore(t))
	port := ts.URL[strings.LastIndex(ts.URL, ":"):]
	tests := []struct {
		name, origin, site string
		allowed            bool
	}{
		{"same origin", ts.URL, "same-origin", true},
		{"origin only", ts.URL, "", true},
		{"fetch metadata only", "", "same-origin", true},
		{"no evidence", "", "", false},
		{"other site", "http://evil.example", "cross-site", false},
		{"headers disagree", ts.URL, "cross-site", false},
		{"other port", "http://127.0.0.1:1", "same-site", false},
		{"other loopback name", "http://localhost" + port, "", false},
		{"other scheme", "https" + strings.TrimPrefix(ts.URL, "http"), "", false},
		{"opaque origin", "null", "", false},
		{"typed address", "", "none", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			set := func(r *http.Request) {
				r.Header.Del("Origin")
				if tt.origin != "" {
					r.Header.Set("Origin", tt.origin)
				}
				if tt.site != "" {
					r.Header.Set("Sec-Fetch-Site", tt.site)
				}
			}
			// 404 means the request passed the checks and reached the handler.
			want := 403
			if tt.allowed {
				want = 404
			}
			resp, body := call(t, ts, "DELETE", "/api/scans/current", "", set)
			wantStatus(t, resp, body, want)
			resp, body = call(t, ts, "PATCH", "/api/devices/ip:10.0.0.1", `{"trusted":true}`, set)
			wantStatus(t, resp, body, want)
		})
	}
}

func TestCrossSiteReads(t *testing.T) {
	_, ts := newTestServer(t, nil, newTestStore(t))
	for site, want := range map[string]int{"cross-site": 403, "same-site": 403, "same-origin": 200, "none": 200, "": 200} {
		resp, body := call(t, ts, "GET", "/api/status", "", func(r *http.Request) {
			if site != "" {
				r.Header.Set("Sec-Fetch-Site", site)
			}
		})
		wantStatus(t, resp, body, want)
	}
}

func TestContentTypeRequired(t *testing.T) {
	_, ts := newTestServer(t, nil, newTestStore(t))
	for _, ct := range []string{"", "text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x"} {
		resp, body := call(t, ts, "POST", "/api/scans", `{}`, func(r *http.Request) { r.Header.Set("Content-Type", ct) })
		wantStatus(t, resp, body, 415)
	}
	resp, body := call(t, ts, "PATCH", "/api/devices/x", `{}`, func(r *http.Request) {
		r.Header.Set("Content-Type", "application/json; charset=utf-8")
	})
	wantStatus(t, resp, body, 404)
}

func TestSecurityHeaders(t *testing.T) {
	_, ts := newTestServer(t, nil, newTestStore(t))
	for _, path := range []string{"/", "/js/main.js", "/api/status", "/api/none"} {
		resp, _ := call(t, ts, "GET", path, "")
		if got := resp.Header.Get("Content-Security-Policy"); got != appCSP || strings.Contains(got, "unsafe") {
			t.Errorf("%s: CSP %q", path, got)
		}
		if resp.Header.Get("X-Content-Type-Options") != "nosniff" || resp.Header.Get("X-Frame-Options") != "DENY" {
			t.Errorf("%s: headers %v", path, resp.Header)
		}
	}
}

var (
	jsComment = regexp.MustCompile(`(?m)^\s*//.*$|\s// .*$`) // comments may name what they forbid
	bannedAPI = regexp.MustCompile(`innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function|DOMParser`)
	external  = regexp.MustCompile(`(?:src|href|url|@import|from)\s*[=(]?\s*["']?(?:https?:)?//`)
	inline    = regexp.MustCompile(`<style|\sstyle=|\son\w+=|<script>|javascript:`)
)

// The browser enforces the policy; this catches a violation before it ships.
func TestAssetsFollowPolicy(t *testing.T) {
	err := fs.WalkDir(webFiles, "web", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := webFiles.ReadFile(path)
		if err != nil {
			return err
		}
		text := jsComment.ReplaceAllString(string(data), "")
		if m := bannedAPI.FindString(text); m != "" {
			t.Errorf("%s uses %s", path, m)
		}
		if m := external.FindString(text); m != "" {
			t.Errorf("%s loads an external asset: %s", path, m)
		}
		if m := inline.FindString(text); m != "" && strings.HasSuffix(path, ".html") {
			t.Errorf("%s has inline code or style: %s", path, m)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestCleanText(t *testing.T) {
	tests := []struct{ name, in, want string }{ // the limit is 20 bytes
		{"plain", "Living room TV", "Living room TV"},
		{"unicode", "Küche 📺", "Küche 📺"},
		{"colour", "\x1b[1;31mred\x1b[0m", "red"},
		{"window title", "a\x1b]0;pwned\x07b", "ab"},
		{"C1 control", "a\u009b31mb", "ab"},
		{"lone escape", "a\x1b", "a"},
		{"lines and tabs", "a\r\nb\tc", "a  b c"},
		{"bidi override", "exe\u202etxt", "exetxt"},
		{"zero width", "pay\u200bpal", "paypal"},
		{"invalid UTF-8", "a\xffb", "ab"},
		{"capped on a character", strings.Repeat("a", 19) + "é", strings.Repeat("a", 19)},
		{"markup is kept as text", "<b>x", "<b>x"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := cleanText(tt.in, 20); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

// Hostile text must be clean in the live events and in the database.
func TestScannerOutputIsSanitized(t *testing.T) {
	host := telnetHost("10.0.0.5", "")
	host.Hostname = "\x1b[2Jevil\u202e"
	host.Services[0].Banner = "\x1b]0;x\x07" + strings.Repeat("A", 1000)
	host.Services[0].Guessed = true
	sc := scanFunc(func(_ context.Context, _ model.ScanOptions, emit func(model.Event)) (*model.Scan, error) {
		emit(model.Event{Type: model.EventStarted, ScanID: "s1"})
		emit(model.Event{Type: model.EventHostDone, ScanID: "s1", Host: &host})
		return testScan("s1", host), nil
	})
	_, ts := newTestServer(t, sc, newTestStore(t))
	next := openEvents(t, ts.URL)
	resp, body := call(t, ts, "POST", "/api/scans", `{}`)
	wantStatus(t, resp, body, 202)

	check := func(where string, h model.Host) {
		t.Helper()
		if h.Hostname != "evil" || h.Services[0].Banner != strings.Repeat("A", maxBanner) || !h.Services[0].Guessed {
			t.Errorf("%s: %+v", where, h)
		}
	}
	check("event", *wantEvents(t, next, model.EventStarted, model.EventHostDone).Host)
	wantEvents(t, next, model.EventFinished)
	_, body = call(t, ts, "GET", "/api/scans/s1", "")
	check("database", decode[scanResponse](t, body).Scan.Hosts[0])
}
