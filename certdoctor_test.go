package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

type pair struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

var serial int64

func make1(t *testing.T, name string, parent *pair, change func(*x509.Certificate)) pair {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial++
	c := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
		NotBefore: now.Add(-30 * day), NotAfter: now.Add(60 * day), BasicConstraintsValid: true,
	}
	if change != nil {
		change(c)
	}
	from, signer := c, key
	if parent != nil {
		from, signer = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, c, from, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return pair{cert, key}
}

func ca(c *x509.Certificate) { c.IsCA, c.KeyUsage = true, x509.KeyUsageCertSign }

func site(names ...string) func(*x509.Certificate) {
	return func(c *x509.Certificate) {
		c.DNSNames = names
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		c.IssuingCertificateURL = []string{"http://ca.test/middle"}
	}
}

func both(a, b func(*x509.Certificate)) func(*x509.Certificate) {
	return func(c *x509.Certificate) { a(c); b(c) }
}

func TestCheck(t *testing.T) {
	root := make1(t, "Known Root", nil, ca)
	middle := make1(t, "Middle", &root, ca)
	other := make1(t, "Company Root", nil, ca)
	roots := x509.NewCertPool()
	roots.AddCert(root.cert)
	fetched := 0
	c := Checker{
		Public: roots, Now: now, Days: 14,
		Local: func(leaf *x509.Certificate, _ []*x509.Certificate, _ time.Time) bool {
			return leaf.Issuer.CommonName == "Company Root"
		},
		Fetch: func(url string) (*x509.Certificate, error) {
			fetched++
			if url != "http://ca.test/middle" {
				return nil, errors.New("not found")
			}
			return middle.cert, nil
		},
	}
	good := make1(t, "", &middle, site("example.com", "*.example.com"))
	ends := func(d time.Duration) func(*x509.Certificate) {
		return both(site("example.com"), func(c *x509.Certificate) { c.NotAfter = now.Add(d) })
	}
	for _, x := range []struct {
		name, host string
		sent       []*x509.Certificate
		problems   string // the start of each one, with | between
		text       string
	}{
		{"good", "example.com", []*x509.Certificate{good.cert, middle.cert}, "", "for 60 days"},
		{"wildcard", "a.example.com", []*x509.Certificate{good.cert, middle.cert}, "", ""},
		{"two levels", "a.b.example.com", []*x509.Certificate{good.cert, middle.cert}, "the certificate is not for", "one level only"},
		{"no intermediate", "example.com", []*x509.Certificate{good.cert}, `the server does not send "Middle"`, "fullchain.pem"},
		{"with the root", "example.com", []*x509.Certificate{good.cert, middle.cert, root.cert}, "", "also sends the root"},
		{"order", "example.com", []*x509.Certificate{good.cert, root.cert, middle.cert}, "", "unusual order"},
		{"expired", "example.com", []*x509.Certificate{make1(t, "", &middle, ends(-3*day-time.Hour)).cert, middle.cert}, "the certificate ended 2026-12-19, 3 days ago", ""},
		{"soon", "example.com", []*x509.Certificate{make1(t, "", &middle, ends(5*day)).cert, middle.cert}, "the certificate ends soon: 2026-12-27, in 5 days", ""},
		{"future", "example.com", []*x509.Certificate{make1(t, "", &middle, both(site("example.com"), func(c *x509.Certificate) { c.NotBefore = now.Add(day) })).cert, middle.cert}, "the certificate is not valid yet", "clock"},
		{"www", "www.other.org", []*x509.Certificate{make1(t, "", &middle, site("other.org")).cert, middle.cert}, "the certificate is not for www.other.org", "without www"},
		{"wildcard and base", "x.org", []*x509.Certificate{make1(t, "", &middle, site("*.x.org")).cert, middle.cert}, "the certificate is not for x.org", "does not include x.org itself"},
		{"only a common name", "old.org", []*x509.Certificate{make1(t, "old.org", &middle, site()).cert, middle.cert}, "the certificate is not for old.org", "common name"},
		{"self-signed", "example.com", []*x509.Certificate{make1(t, "me", nil, site("example.com")).cert}, "the certificate is signed by itself", ""},
		{"company", "example.com", []*x509.Certificate{make1(t, "", &other, site("example.com")).cert}, "only computers like this one trust \"Company Root\"", ""},
		{"nobody knows", "example.com", []*x509.Certificate{make1(t, "", ptr(make1(t, "Evil\x1b[31m\u202e CA", nil, ca)), site("example.com")).cert}, "no public authority stands behind it, it ends at \"Evil[31m CA\"", ""},
		{"expired and incomplete", "example.com", []*x509.Certificate{make1(t, "", &middle, ends(-day-time.Hour)).cert}, "the certificate ended|the server does not send", ""},
	} {
		t.Run(x.name, func(t *testing.T) {
			findings, repaired := c.Check(x.host, x.sent)
			var got, all []string
			for _, f := range findings {
				all = append(all, f.Text+" "+strings.Join(f.More, " "))
				if f.Level == Problem {
					got = append(got, f.Text)
				}
			}
			var want []string
			if x.problems != "" {
				want = strings.Split(x.problems, "|")
			}
			ok := len(got) == len(want)
			for i := 0; ok && i < len(got); i++ {
				ok = strings.HasPrefix(got[i], want[i])
			}
			if !ok || !strings.Contains(strings.Join(all, "\n"), x.text) {
				t.Errorf("problems %q, want %q\n%s", got, want, strings.Join(all, "\n"))
			}
			if (repaired != nil) != strings.Contains(x.problems, "does not send") {
				t.Errorf("repaired: %d", len(repaired))
			}
			if repaired != nil && !trusted(repaired[0], repaired[1:], roots, now.Add(-2*day)) {
				t.Error("the repaired chain is not trusted")
			}
		})
	}
	if fetched == 0 {
		t.Error("nothing was fetched")
	}
}

func ptr(p pair) *pair { return &p }

func TestSplit(t *testing.T) {
	for in, want := range map[string]string{
		"example.com": "example.com 443", "https://Example.com:8443/a?b": "example.com 8443", "[::1]:99": "::1 99", "::1": "::1 443", "example.com.": "example.com 443",
	} {
		if h, p, err := split(in, ""); err != nil || h+" "+p != want {
			t.Errorf("%s: %s %s %v", in, h, p, err)
		}
	}
	for _, in := range []string{"", "a b", "x:0", "x:99999", "x:http", "me@x"} {
		if h, p, err := split(in, ""); err == nil {
			t.Errorf("%q was read as %s %s", in, h, p)
		}
	}
	if _, p, _ := split("x", "smtp"); p != "587" {
		t.Error(p)
	}
}

// server answers on this computer only. "talk" is what a mail server says before TLS.
func server(t *testing.T, p pair, talk func(net.Conn)) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	config := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{p.cert.Raw}, PrivateKey: p.key}}}
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				if talk != nil {
					talk(conn)
				}
				_ = tls.Server(conn, config).Handshake()
			}()
		}
	}()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	return port
}

func TestRun(t *testing.T) {
	self := make1(t, "me", nil, func(c *x509.Certificate) {
		site("site.test")(c)
		c.NotBefore, c.NotAfter = time.Now().Add(-day), time.Now().Add(90*day)
	})
	web := server(t, self, nil)
	say := func(lines ...string) func(net.Conn) {
		return func(c net.Conn) {
			buf := make([]byte, 100)
			for i, l := range lines {
				if i > 0 {
					_, _ = c.Read(buf)
				}
				_, _ = c.Write([]byte(l + "\r\n"))
			}
		}
	}
	smtp := server(t, self, say("220-hello\r\n220 mail", "250-mail\r\n250-SIZE 1\r\n250 STARTTLS", "220 go"))
	imap := server(t, self, say("* OK hi", "* note\r\na OK go"))
	pop3 := server(t, self, say("+OK hi", "+OK go"))
	noTLS := server(t, self, say("220 mail", "250 mail", "502 no"))
	free, _ := net.Listen("tcp", "127.0.0.1:0")
	_, closed, _ := net.SplitHostPort(free.Addr().String())
	free.Close()

	file := filepath.Join(t.TempDir(), "x.pem")
	for _, x := range []struct {
		args string
		code int
		text string
	}{
		{"site.test:" + web + " --connect 127.0.0.1", 1, "signed by itself"},
		{"--connect 127.0.0.1 wrong.test:" + web, 1, "It is for: site.test"},
		{"site.test:" + smtp + " --connect 127.0.0.1 --starttls smtp", 1, "signed by itself"},
		{"site.test:" + imap + " --connect 127.0.0.1 --starttls imap", 1, "signed by itself"},
		{"site.test:" + pop3 + " --connect 127.0.0.1 --starttls pop3", 1, "signed by itself"},
		{"site.test:" + noTLS + " --connect 127.0.0.1 --starttls smtp", 2, `says "502 no"`},
		{"site.test:" + smtp + " --connect 127.0.0.1", 2, "does not speak TLS"},
		{"site.test:" + closed + " --connect 127.0.0.1", 2, "nothing listens"},
		{"site.test:" + web + " --connect 127.0.0.1 --save " + file, 2, "nothing was written"},
		{"nothing.invalid", 2, "has no address"},
		{"", 2, "Usage"},
		{"a b", 2, "certdoctor"},
		{"a --starttls ftp", 2, "must be smtp"},
	} {
		var out bytes.Buffer
		code := run(strings.Fields(x.args), &out, &out)
		if x.text == "Usage" {
			x.text = "Options:"
		}
		if code != x.code || !strings.Contains(out.String(), x.text) {
			t.Errorf("%s: exit %d, want %d and %q\n%s", x.args, code, x.code, x.text, out.String())
		}
	}
	if _, err := os.Stat(file); err == nil {
		t.Error("a file was written")
	}
}

func TestSaveNeverReplaces(t *testing.T) {
	root := make1(t, "Root", nil, ca)
	leaf := make1(t, "", &root, site("a"))
	file := filepath.Join(t.TempDir(), "x.pem")
	if err := writeChain(file, []*x509.Certificate{leaf.cert, root.cert}); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(file)
	if n := strings.Count(string(data), "BEGIN CERTIFICATE"); n != 1 {
		t.Errorf("%d certificates, the root does not belong in it", n)
	}
	if writeChain(file, []*x509.Certificate{leaf.cert}) == nil {
		t.Error("it replaced a file")
	}
}

func TestFetchStaysOutside(t *testing.T) {
	for _, url := range []string{"http://127.0.0.1:1/x", "http://10.0.0.1/x", "http://169.254.169.254/latest", "file:///etc/passwd", "ftp://x"} {
		if _, err := fetch(url); err == nil || !strings.Contains(err.Error(), "own network") && !strings.Contains(err.Error(), "only http") {
			t.Errorf("%s: %v", url, err)
		}
	}
}

func TestRoots(t *testing.T) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(mozilla) || bytes.Count(mozilla, []byte("BEGIN CERTIFICATE")) < 100 {
		t.Error("the list of roots is too short")
	}
}
