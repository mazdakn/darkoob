package inspect_test

import (
	"strings"
	"testing"

	"github.com/mazdakn/darkoob/modules/transform/inspect"
)

func hasASCIIUpper(s string) bool {
	for i := range len(s) {
		if s[i] >= 'A' && s[i] <= 'Z' {
			return true
		}
	}
	return false
}

func FuzzParseTLSClientHello(f *testing.F) {
	f.Add(buildClientHello("API.Example.COM", "h2"))
	f.Add(buildClientHello("example.org", ""))
	f.Add(buildClientHello("a.example", "")[:45])
	f.Add([]byte{})
	f.Add([]byte{0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00})

	f.Fuzz(func(t *testing.T, data []byte) {
		sni, _, ok := inspect.ParseTLSClientHello(data)
		if !ok {
			return
		}
		if hasASCIIUpper(sni) {
			t.Fatalf("ParseTLSClientHello returned non-lowercase ASCII SNI %q", sni)
		}
	})
}

func FuzzParseHTTPRequest(f *testing.F) {
	f.Add([]byte("GET /v1/health HTTP/1.1\r\nHost: API.Local:8080\r\n\r\n"))
	f.Add([]byte("POST /submit HTTP/1.0\r\nHost: example.com\r\nContent-Length: 4\r\n\r\ntest"))
	f.Add([]byte("GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n"))
	f.Add([]byte("GET / HTTP/1.9\r\n\r\n"))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		method, path, host, ok := inspect.ParseHTTPRequest(data)
		if !ok {
			return
		}
		if method == "" || path == "" {
			t.Fatalf("ParseHTTPRequest returned ok with empty method=%q or path=%q", method, path)
		}
		if hasASCIIUpper(host) {
			t.Fatalf("ParseHTTPRequest returned non-lowercase ASCII host %q", host)
		}
	})
}

func FuzzParseDNS(f *testing.F) {
	f.Add(buildDNSQuery("Darkoob.Dev", 28, false))
	f.Add(buildDNSQuery("a.b.c.example", 1, true))
	f.Add([]byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01,
	})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		query, qtype, _, ok := inspect.ParseDNS(data)
		if !ok {
			return
		}
		if query == "" || len(query) > 253 || qtype == "" {
			t.Fatalf("ParseDNS returned invalid result: query=%q qtype=%q", query, qtype)
		}
		if hasASCIIUpper(query) {
			t.Fatalf("ParseDNS returned non-lowercase ASCII query %q", query)
		}
	})
}

func FuzzParseSSHBanner(f *testing.F) {
	f.Add([]byte("SSH-2.0-OpenSSH_9.6\r\n"))
	f.Add([]byte("SSH-1.99-dropbear\n"))
	f.Add([]byte("SSH-2.0"))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		banner, ok := inspect.ParseSSHBanner(data)
		if !ok {
			return
		}
		if len(banner) > 255 || !strings.HasPrefix(banner, "SSH-") {
			t.Fatalf("ParseSSHBanner returned invalid banner %q", banner)
		}
	})
}
