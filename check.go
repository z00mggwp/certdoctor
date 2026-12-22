package main

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"
)

// Level says how bad a finding is.
type Level string

const (
	Good    Level = "ok"
	Note    Level = "note"
	Problem Level = "PROBLEM"
)

type Finding struct {
	Level Level
	Text  string
	More  []string
}

// Checker has everything that a test replaces.
type Checker struct {
	// Public has the roots that browsers and phones know.
	Public *x509.CertPool
	// Local says whether this computer trusts it, for example because of a company root.
	Local func(leaf *x509.Certificate, others []*x509.Certificate, now time.Time) bool
	Fetch func(url string) (*x509.Certificate, error)
	Now   time.Time
	Days  int
}

const day = 24 * time.Hour

// Check looks at the certificates that a server sent. It also returns the complete
// chain when the server forgot a part of it.
func (c Checker) Check(host string, sent []*x509.Certificate) (findings []Finding, repaired []*x509.Certificate) {
	add := func(l Level, text string, more ...string) {
		findings = append(findings, Finding{l, text, more})
	}
	leaf, others := sent[0], sent[1:]

	if err := leaf.VerifyHostname(host); err != nil {
		more := []string{"It is for: " + list(names(leaf))}
		if hint := nameHint(host, names(leaf)); hint != "" {
			more = append(more, hint)
		} else {
			more = append(more, "Either the certificate is for another site, or the web server shows its default site for this name.")
		}
		add(Problem, "the certificate is not for "+host, more...)
	} else {
		add(Good, "the certificate is for "+host)
	}

	left := leaf.NotAfter.Sub(c.Now)
	switch {
	case c.Now.Before(leaf.NotBefore):
		add(Problem, "the certificate is not valid yet, it starts "+date(leaf.NotBefore), "Is the clock of this computer right? It says "+date(c.Now)+".")
	case left < 0:
		add(Problem, fmt.Sprintf("the certificate ended %s, %s ago", date(leaf.NotAfter), days(-left)),
			"Renew it, and then reload the web server. A renewed certificate that is not loaded looks like this too.")
	case left < time.Duration(c.Days)*day:
		add(Problem, fmt.Sprintf("the certificate ends soon: %s, in %s", date(leaf.NotAfter), days(left)), "Renewal by itself does not seem to work.")
	default:
		add(Good, fmt.Sprintf("valid until %s, for %s", date(leaf.NotAfter), days(left)))
	}

	// Trust. The dates are looked at above, so ask as of a time when the certificate was valid.
	when := c.Now
	if when.After(leaf.NotAfter) {
		when = leaf.NotAfter.Add(-time.Minute)
	} else if when.Before(leaf.NotBefore) {
		when = leaf.NotBefore.Add(time.Minute)
	}
	switch {
	case trusted(leaf, others, c.Public, when):
		add(Good, "the chain is complete, so every program can check it")
		if len(sent) > 1 && !inOrder(sent) {
			add(Note, "the certificates are in an unusual order", "Most programs sort them. Some old ones do not.")
		}
	case selfSigned(leaf):
		add(Problem, "the certificate is signed by itself, so nobody trusts it", "Get one from a certificate authority. Let's Encrypt is free.")
	default:
		added := c.complete(leaf, others, when)
		switch {
		case added != nil:
			missing := make([]string, len(added))
			for i, a := range added {
				missing[i] = name(a)
			}
			add(Problem, "the server does not send "+list(missing),
				"That is the certificate between yours and the one that everybody knows.",
				"Browsers often find it by themselves. curl, Android, Java, Python and other servers do not, and report an unknown issuer.",
				"Fix: use the file with the whole chain (fullchain.pem with Let's Encrypt), not only your certificate. Or: certdoctor "+host+" --save fullchain.pem")
			repaired = chain(leaf, append(slices.Clone(others), added...))
		case c.Local != nil && c.Local(leaf, others, when):
			add(Problem, "only computers like this one trust "+name2(top(leaf, others)), "It is a private authority, for example of a company or of antivirus software. Everybody else gets an error.")
		default:
			t := top(leaf, others)
			if old := expired(others, c.Now); old != nil {
				add(Problem, fmt.Sprintf("the certificate %s, which the server sends too, ended %s", name(old), date(old.NotAfter)), "Renew yours, or replace the chain file.")
			} else {
				add(Problem, "no public authority stands behind it, it ends at "+name2(t), "It is a private or unknown authority. Programs accept it only after somebody adds its root certificate.")
			}
		}
	}
	for _, o := range others {
		if selfSigned(o) {
			add(Note, "the server also sends the root "+name(o), "It is not needed. A program that does not know it does not trust it because of that.")
		}
	}
	return findings, repaired
}

func trusted(leaf *x509.Certificate, others []*x509.Certificate, roots *x509.CertPool, when time.Time) bool {
	pool := x509.NewCertPool()
	for _, o := range others {
		pool.AddCert(o)
	}
	_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: pool, CurrentTime: when, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	return err == nil
}

// complete follows the address of the issuer that is written in each certificate, as browsers do.
func (c Checker) complete(leaf *x509.Certificate, others []*x509.Certificate, when time.Time) (added []*x509.Certificate) {
	if c.Fetch == nil {
		return nil
	}
	have := slices.Clone(others)
	for range 4 {
		t := top(leaf, have)
		if selfSigned(t) {
			return nil
		}
		var next *x509.Certificate
		for _, url := range t.IssuingCertificateURL {
			if got, err := c.Fetch(url); err == nil && t.CheckSignatureFrom(got) == nil {
				next = got
				break
			}
		}
		if next == nil {
			return nil
		}
		have = append(have, next)
		added = append(added, next)
		if trusted(leaf, have, c.Public, when) {
			return added
		}
	}
	return nil
}

// top is the last certificate that can be reached from the first one.
func top(leaf *x509.Certificate, others []*x509.Certificate) *x509.Certificate {
	all := chain(leaf, others)
	return all[len(all)-1]
}

// chain puts the certificates in order and leaves out what does not belong to it.
func chain(leaf *x509.Certificate, others []*x509.Certificate) []*x509.Certificate {
	out := []*x509.Certificate{leaf}
	for {
		last := out[len(out)-1]
		i := slices.IndexFunc(others, func(o *x509.Certificate) bool {
			return !slices.ContainsFunc(out, o.Equal) && bytes.Equal(o.RawSubject, last.RawIssuer) && last.CheckSignatureFrom(o) == nil
		})
		if i < 0 || selfSigned(last) {
			return out
		}
		out = append(out, others[i])
	}
}

func inOrder(sent []*x509.Certificate) bool {
	for i := 1; i < len(sent); i++ {
		if !bytes.Equal(sent[i-1].RawIssuer, sent[i].RawSubject) {
			return false
		}
	}
	return true
}

func selfSigned(c *x509.Certificate) bool {
	return bytes.Equal(c.RawSubject, c.RawIssuer) && c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil
}

func expired(others []*x509.Certificate, now time.Time) *x509.Certificate {
	for _, o := range others {
		if now.After(o.NotAfter) && !selfSigned(o) {
			return o
		}
	}
	return nil
}

func names(c *x509.Certificate) []string {
	out := slices.Clone(c.DNSNames)
	for _, ip := range c.IPAddresses {
		out = append(out, ip.String())
	}
	return out
}

func nameHint(host string, names []string) string {
	if len(names) == 0 {
		return "It has no names in it, only the old field \"common name\". Programs stopped looking at that."
	}
	if net.ParseIP(host) != nil {
		return "You asked for an address. Certificates are mostly for names."
	}
	for _, n := range names {
		n = strings.ToLower(n)
		if n == "www."+host || "www."+n == host {
			return "The name with and the name without www are two names. Put both in the certificate."
		}
		if base, ok := strings.CutPrefix(n, "*."); ok {
			if host == base {
				return n + " does not include " + base + " itself. Put both in the certificate."
			}
			if strings.HasSuffix(host, "."+base) {
				return n + " covers one level only, not names with another dot."
			}
		}
	}
	return ""
}

func name(c *x509.Certificate) string {
	for _, n := range []string{c.Subject.CommonName, strings.Join(c.Subject.Organization, " "), strings.Join(c.DNSNames, " ")} {
		if n != "" {
			return `"` + clean(n) + `"`
		}
	}
	return "a certificate without a name"
}

// name2 is the authority that signed the last certificate.
func name2(c *x509.Certificate) string {
	for _, n := range []string{c.Issuer.CommonName, strings.Join(c.Issuer.Organization, " ")} {
		if n != "" {
			return `"` + clean(n) + `"`
		}
	}
	return "an authority without a name"
}

// clean takes out control characters: these names come from the server and go to a terminal.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 32 || r >= 127 && r < 160 || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 {
			return -1
		}
		return r
	}, s)
}

func list(items []string) string {
	if len(items) == 0 {
		return "nothing"
	}
	more := ""
	if len(items) > 6 {
		more = fmt.Sprintf(" and %d more", len(items)-6)
		items = items[:6]
	}
	return clean(strings.Join(items, ", ")) + more
}

func date(t time.Time) string { return t.UTC().Format("2006-01-02") }

func days(d time.Duration) string {
	n := int(d / day)
	switch n {
	case 0:
		return "less than a day"
	case 1:
		return "1 day"
	}
	return fmt.Sprintf("%d days", n)
}

// fetch gets the certificate of an issuer. The address comes from the server, so be careful with it.
func fetch(url string) (*x509.Certificate, error) {
	if !strings.HasPrefix(url, "http://") {
		return nil, errors.New("only http is used for this")
	}
	client := http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DialContext: dialPublic, Proxy: http.ProxyFromEnvironment}}
	res, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, errors.New(res.Status)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, 1<<17))
	if err != nil {
		return nil, err
	}
	if block, _ := pem.Decode(data); block != nil {
		data = block.Bytes
	}
	return x509.ParseCertificate(data)
}
