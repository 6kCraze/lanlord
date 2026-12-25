// Command oddities is a deliberately awkward device for the test lab. Each
// port misbehaves in a way that has broken real scanners.
package main

import (
	"log"
	"net"
	"strings"
	"time"
)

func main() {
	serve(":21", func(c net.Conn) { // terminal escapes and markup in a banner
		c.Write([]byte("220 \x1b[2J\x1b[31mpwned\x1b[0m <script>alert(1)</script> \u202egnp.exe\r\n"))
	})
	serve(":23", func(c net.Conn) { // one byte at a time, forever
		for {
			if _, err := c.Write([]byte("x")); err != nil {
				return
			}
			time.Sleep(200 * time.Millisecond)
		}
	})
	serve(":25", func(c net.Conn) { // endless flood
		junk := []byte(strings.Repeat("A", 64<<10))
		for {
			if _, err := c.Write(junk); err != nil {
				return
			}
		}
	})
	serve(":80", func(c net.Conn) { // SSH hiding on the web port
		c.Write([]byte("SSH-2.0-OpenSSH_9.6\r\n"))
		time.Sleep(time.Second)
	})
	serve(":443", func(c net.Conn) { time.Sleep(30 * time.Second) }) // accepts, then silence
	serve(":3306", func(c net.Conn) {})                              // accepts, hangs up
	serve(":8080", func(c net.Conn) {                                // valid HTTP, hostile title
		c.Read(make([]byte, 1024))
		c.Write([]byte("HTTP/1.1 200 OK\r\nServer: \x1b]0;owned\x07evil/6.6\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<title><img src=x onerror=alert(1)></title>"))
	})
	select {}
}

func serve(addr string, handle func(net.Conn)) {
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		log.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				log.Fatal(err)
			}
			go func() { defer c.Close(); handle(c) }()
		}
	}()
}
