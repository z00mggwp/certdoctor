# Contributing

`go test ./...` and `gofmt -w .` are all you need. The tests make their own certificates and use no internet.

- The rules are in `check.go`. A new one needs a line in `TestCheck`.
- `roots.pem` is the list of Mozilla for web servers, as it comes with Git for Windows. A newer one is at https://curl.se/docs/caextract.html. To update it, replace the file and say in the pull request which date it has.
- Text from a certificate goes through `clean()` before it is printed, because a server can put anything in it.
