> **Note:** This project is no longer actively developed. The code and releases stay available.

# certdoctor

[![CI](https://github.com/z00mggwp/certdoctor/actions/workflows/ci.yml/badge.svg)](https://github.com/z00mggwp/certdoctor/actions/workflows/ci.yml)

Your site opens in the browser. But curl says `unable to get local issuer certificate`, Java says `PKIX path building failed`, the Android app does not connect, and webhooks fail.

```console
$ certdoctor example.com
example.com port 443, 203.0.113.7
ok       the certificate is for example.com
ok       valid until 2027-02-20, for 60 days
PROBLEM  the server does not send "R11"
         That is the certificate between yours and the one that everybody knows.
         Browsers often find it by themselves. curl, Android, Java, Python and other servers do not, and report an unknown issuer.
         Fix: use the file with the whole chain (fullchain.pem with Let's Encrypt), not only your certificate. Or: certdoctor example.com --save fullchain.pem
```

With [Scoop](https://scoop.sh):

```
scoop bucket add z00 https://github.com/z00mggwp/scoop-bucket
scoop install z00/certdoctor
```

## Install

Download the file for your system from [Releases](https://github.com/z00mggwp/certdoctor/releases/latest). It is one program without dependencies. On Linux:

```sh
curl -fLo certdoctor https://github.com/z00mggwp/certdoctor/releases/latest/download/certdoctor-linux-amd64
chmod +x certdoctor && ./certdoctor example.com
```

Or with Go: `go install github.com/z00mggwp/certdoctor@latest`

## What it finds

- A chain with a missing part. `--save` writes the complete one to a new file
- A certificate that ended, ends soon, or is not valid yet
- Another name, with the reason: `www` is missing, or `*.example.com` does not cover `a.b.example.com`
- A certificate that is signed by itself, by a private authority, or that only your computer trusts
- **Several servers behind one name**, where one still has the old certificate. It asks every address in the DNS

## Use

```sh
certdoctor example.com:8443
certdoctor mail.example.com --starttls smtp        # also imap and pop3
certdoctor example.com --connect 203.0.113.7       # a new server, before you change the DNS
certdoctor example.com --days 30 || echo "renew!"  # for cron
```

The exit code is 0 when all is right, 1 when there is a problem, and 2 when it could not check.

## How it works

It connects as a browser does, but it judges only by what the server sends and by the [roots of Mozilla](https://wiki.mozilla.org/CA/Included_Certificates), which are inside the program. Windows and macOS repair a chain silently, so asking them would hide the problem.

If a part is missing, it gets that from the address of the issuer in your certificate, over plain HTTP, as browsers do. That address, and the server you name, are the only ones it talks to.

## What it does not look at

- Revoked certificates, weak ciphers and old versions of TLS. [testssl.sh](https://testssl.sh/) and [SSL Labs](https://www.ssllabs.com/ssltest/) are good at that.
- Trust stores of old devices, such as Android 7, which know fewer roots.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Code: MIT. `roots.pem`: MPL 2.0, from Mozilla.
