package server

import (
	"fmt"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
)

// appCSP allows only same-origin scripts, styles and API calls. Trusted Types
// with no policy makes the browser itself throw if any code assigns a string
// to innerHTML, so the "textContent only" rule is enforced, not just promised.
const appCSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; " +
	"connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; " +
	"require-trusted-types-for 'script'; trusted-types 'none'"

// reportCSP covers the self-contained HTML report, which carries its own
// inline styles. Scripts stay blocked and sandbox gives it an opaque origin.
const reportCSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; " +
	"base-uri 'none'; form-action 'none'; frame-ancestors 'none'; sandbox"

// loopbackAddr checks a listen address and returns it with a literal IP.
// "localhost" is replaced rather than resolved, because a changed hosts file
// could otherwise point it at a LAN interface.
func loopbackAddr(addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("listen address %q: %w", addr, err)
	}
	if strings.EqualFold(host, "localhost") {
		host = "127.0.0.1"
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.Unmap().IsLoopback() {
		return "", fmt.Errorf("listen address %q is not loopback; Lanlord is only served to this machine", addr)
	}
	return net.JoinHostPort(host, port), nil
}

// isLoopbackHost reports whether a Host header names this machine. In a DNS
// rebinding attack evil.example resolves to 127.0.0.1, but the browser still
// sends "Host: evil.example", which is what gives it away.
func isLoopbackHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	} else {
		host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}

// sameOrigin requires positive proof that a request came from our own page.
// Every header present must agree, and at least one must be present, so a
// client that sends neither is refused.
func sameOrigin(r *http.Request) bool {
	site, origin := r.Header.Get("Sec-Fetch-Site"), r.Header.Get("Origin")
	if site == "" && origin == "" {
		return false
	}
	if site != "" && site != "same-origin" {
		return false
	}
	if origin != "" {
		u, err := url.Parse(origin)
		if err != nil || u.Scheme != "http" || !strings.EqualFold(u.Host, r.Host) {
			return false
		}
	}
	return true
}

func isSafeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

func isJSON(r *http.Request) bool {
	t, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return err == nil && t == "application/json"
}

// protect applies the rules that hold for every request, before routing.
func protect(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", appCSP)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), geolocation=(), microphone=()")
		h.Set("Cache-Control", "no-store")

		if !isLoopbackHost(r.Host) {
			writeError(w, http.StatusForbidden, "this server only answers to loopback host names")
			return
		}
		if isSafeMethod(r.Method) {
			// Another site cannot read our responses, but it could still hold
			// event streams open. A page on another localhost port counts as
			// "same-site", so that is refused as well.
			site := r.Header.Get("Sec-Fetch-Site")
			if strings.HasPrefix(r.URL.Path, "/api/") && (site == "cross-site" || site == "same-site") {
				writeError(w, http.StatusForbidden, "cross-origin request refused")
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		if !sameOrigin(r) {
			writeError(w, http.StatusForbidden, "cross-origin request refused")
			return
		}
		// An HTML form cannot send application/json, and a cross-origin fetch
		// that does triggers a preflight, which this server never approves.
		if r.ContentLength != 0 && !isJSON(r) {
			writeError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
			return
		}
		next.ServeHTTP(w, r)
	})
}
