# hadit

Score security headers on a list of URLs. One GET per URL, six header checks,
JSON on stdout. Exit code is 1 when any URL lands below the threshold.

```
go install github.com/ata-ume/hadit@latest
hadit urls.txt --min-score 3
```

Checked headers: strict-transport-security, content-security-policy,
x-content-type-options, x-frame-options, referrer-policy, permissions-policy.
Each pass adds one point; max score is six.

Input is one URL per line, blank lines and `#` comments skipped.

Run the tests with `go test ./...`.
