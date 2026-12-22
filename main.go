// Certdoctor tells why programs do not accept the certificate of a server.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var version = "dev"

// The roots of Mozilla. Windows and macOS repair a chain silently, so asking them would hide the problem.
//
//go:embed roots.pem
var mozilla []byte

const usage = `Tells why programs do not accept the certificate of a server.

  certdoctor example.com
  certdoctor example.com:8443
  certdoctor mail.example.com:587 --starttls smtp
  certdoctor example.com --connect 203.0.113.7    test a server before you change the DNS

Options:
`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

// run returns 0 when all is right, 1 when there is a problem and 2 when it could not check.
func run(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("certdoctor", flag.ContinueOnError)
	fl.SetOutput(stderr)
	connect := fl.String("connect", "", "connect to this `address` and not to the one in the DNS")
	starttls := fl.String("starttls", "", "for mail servers: smtp, imap or pop3")
	warn := fl.Int("days", 14, "a certificate that ends within so many `days` is a problem")
	save := fl.String("save", "", "write the complete chain to this new `file`, when the server forgot a part")
	showVersion := fl.Bool("version", false, "print the version")
	fl.Usage = func() { fmt.Fprint(stderr, usage); fl.PrintDefaults() }
	// The host can stand before or after the options
	var hosts []string
	for rest := args; ; {
		if err := fl.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		if fl.NArg() == 0 {
			break
		}
		hosts, rest = append(hosts, fl.Arg(0)), fl.Args()[1:]
	}
	if *showVersion {
		fmt.Fprintln(stdout, version)
		return 0
	}
	fail := func(err error) int { fmt.Fprintln(stderr, "certdoctor:", err); return 2 }
	if len(hosts) != 1 {
		fl.Usage()
		return 2
	}
	host, port, err := split(hosts[0], *starttls)
	if err != nil {
		return fail(err)
	}

	addresses := []string{*connect}
	if *connect == "" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if addresses, err = net.DefaultResolver.LookupHost(ctx, host); err != nil {
			return fail(fmt.Errorf("%s has no address: %w", host, err))
		}
	}
	public := x509.NewCertPool()
	if !public.AppendCertsFromPEM(mozilla) {
		return fail(errors.New("the list of roots is damaged"))
	}
	checker := Checker{Public: public, Local: trustedHere, Fetch: fetch, Now: time.Now(), Days: *warn}

	// Behind one name there can be several servers, and one of them can have the old certificate
	type result struct {
		addresses []string
		sent      []*x509.Certificate
	}
	var results []result
	var failures []string
	for _, a := range addresses {
		sent, err := get(a, port, host, *starttls)
		if err != nil {
			failures = append(failures, fmt.Sprintf("%s: %s", a, explain(err)))
			continue
		}
		known := false
		for i := range results {
			if same(results[i].sent, sent) {
				results[i].addresses = append(results[i].addresses, a)
				known = true
			}
		}
		if !known {
			results = append(results, result{[]string{a}, sent})
		}
	}
	if len(results) == 0 {
		return fail(errors.New(strings.Join(failures, "\n            ")))
	}
	code := 0
	var repaired []*x509.Certificate
	for _, r := range results {
		fmt.Fprintf(stdout, "%s port %s, %s\n", host, port, strings.Join(r.addresses, ", "))
		findings, fixed := checker.Check(host, r.sent)
		if fixed != nil {
			repaired = fixed
		}
		for _, f := range findings {
			fmt.Fprintf(stdout, "%-8s %s\n", f.Level, f.Text)
			for _, m := range f.More {
				fmt.Fprintf(stdout, "         %s\n", m)
			}
			if f.Level == Problem {
				code = 1
			}
		}
		fmt.Fprintln(stdout)
	}
	if len(results) > 1 {
		fmt.Fprintf(stdout, "PROBLEM  the addresses of %s send different certificates\n         Visitors get one or the other by chance.\n", host)
		code = 1
	}
	for _, f := range failures {
		// Many computers have no IPv6, and that is not a fault of the server
		fmt.Fprintf(stdout, "note     not checked: %s\n", f)
	}
	if *save != "" {
		if repaired == nil {
			return fail(errors.New("--save: no part of the chain is missing, so nothing was written"))
		}
		if err := writeChain(*save, repaired); err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "Wrote %d certificates to %s. Your private key stays the same.\n", len(repaired), *save)
	}
	return code
}

func split(text, starttls string) (host, port string, err error) {
	port = map[string]string{"": "443", "smtp": "587", "imap": "143", "pop3": "110"}[starttls]
	if port == "" {
		return "", "", errors.New("--starttls must be smtp, imap or pop3")
	}
	text = strings.TrimPrefix(text, "https://")
	text, _, _ = strings.Cut(text, "/")
	host = text
	if h, p, err := net.SplitHostPort(text); err == nil {
		host, port = h, p
	}
	host = strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", "", fmt.Errorf("%q is not a port", port)
	}
	if host == "" || strings.ContainsAny(host, " @\t") {
		return "", "", fmt.Errorf("%q is not a host", text)
	}
	return host, port, nil
}

func get(address, port, host, starttls string) ([]*x509.Certificate, error) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(address, port), 10*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
		return nil, err
	}
	if starttls != "" {
		if err := startTLS(conn, starttls); err != nil {
			return nil, err
		}
	}
	// Nothing secret is sent. The certificate is wanted most of all when it is wrong.
	config := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}
	if net.ParseIP(host) == nil {
		config.ServerName = host
	}
	client := tls.Client(conn, config)
	if err := client.Handshake(); err != nil {
		return nil, err
	}
	return client.ConnectionState().PeerCertificates, nil
}

func startTLS(conn net.Conn, kind string) error {
	r := bufio.NewReader(io.LimitReader(conn, 1<<16))
	// Reads lines until one that ends the answer
	answer := func(done, good string) error {
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return err
			}
			if kind == "smtp" && len(line) > 3 && line[3] == '-' || !strings.HasPrefix(line, done) && kind == "imap" {
				continue
			}
			if !strings.HasPrefix(line, good) {
				return fmt.Errorf("the mail server says %q", clean(strings.TrimSpace(line)))
			}
			return nil
		}
	}
	steps := map[string][][3]string{
		"smtp": {{"", "", "220"}, {"EHLO certdoctor.invalid\r\n", "", "250"}, {"STARTTLS\r\n", "", "220"}},
		"imap": {{"", "* ", "* OK"}, {"a STARTTLS\r\n", "a ", "a OK"}},
		"pop3": {{"", "", "+OK"}, {"STLS\r\n", "", "+OK"}},
	}[kind]
	for _, s := range steps {
		if _, err := io.WriteString(conn, s[0]); err != nil {
			return err
		}
		if err := answer(s[1], s[2]); err != nil {
			return err
		}
	}
	return nil
}

func explain(err error) string {
	var alert tls.AlertError
	var record tls.RecordHeaderError
	var timeout net.Error
	switch {
	case errors.As(err, &record):
		return "this port does not speak TLS. For mail servers, try --starttls smtp"
	case errors.As(err, &alert) && strings.Contains(err.Error(), "unrecognized name"):
		return "the server does not know this name"
	case strings.Contains(err.Error(), "protocol version") || strings.Contains(err.Error(), "handshake failure"):
		return "no common version of TLS or cipher. The server may be too old, or it may not know this name (" + err.Error() + ")"
	case errors.Is(err, syscall.ECONNREFUSED) || strings.Contains(err.Error(), "refused"):
		return "nothing listens on this port"
	case errors.As(err, &timeout) && timeout.Timeout():
		return "no answer. A firewall?"
	case errors.Is(err, io.EOF) || strings.Contains(err.Error(), "reset by peer") || strings.Contains(err.Error(), "forcibly closed"):
		return "the server closed the connection"
	}
	return err.Error()
}

func same(a, b []*x509.Certificate) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !a[i].Equal(b[i]) {
			return false
		}
	}
	return true
}

func trustedHere(leaf *x509.Certificate, others []*x509.Certificate, when time.Time) bool {
	return trusted(leaf, others, nil, when)
}

// dialPublic refuses addresses inside the own network. A server could name one as its issuer.
func dialPublic(ctx context.Context, network, address string) (net.Conn, error) {
	d := net.Dialer{Timeout: 5 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		if ip := net.ParseIP(host); ip == nil || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
			return errors.New("an address in the own network")
		}
		return nil
	}}
	return d.DialContext(ctx, network, address)
}

func writeChain(path string, certs []*x509.Certificate) error {
	// O_EXCL: never replaces a file, because it could be the one that a server uses
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	for _, c := range certs {
		if selfSigned(c) {
			continue
		}
		if err := pem.Encode(f, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}); err != nil {
			f.Close()
			return err
		}
	}
	return f.Close()
}
