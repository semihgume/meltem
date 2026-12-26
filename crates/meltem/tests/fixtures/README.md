# Test certificates

Used by `tests/probe.rs` and `tests/cli.rs` (through `tests/common`): a
test CA (`ca.pem`) and a server certificate signed by it (`server.pem`, key
`server.key`) for the names `blocked.example` and `allowed.example`.

The key is for tests only: it is public and protects nothing. The CA key was
made in a temporary directory and deleted; it is not in the tree.

Made with OpenSSL 3, from this directory (`$T` is a temporary directory):

```sh
T=$(mktemp -d)
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$T/ca.key"
openssl req -x509 -new -key "$T/ca.key" -days 36500 -subj "/CN=meltem test CA" \
  -config /dev/null \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out ca.pem
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out server.key
openssl req -new -key server.key -subj "/CN=blocked.example" -config /dev/null \
  -out "$T/server.csr"
printf '%s\n' \
  "subjectAltName=DNS:blocked.example,DNS:allowed.example" \
  "basicConstraints=critical,CA:FALSE" \
  "extendedKeyUsage=serverAuth" > "$T/server.ext"
openssl x509 -req -in "$T/server.csr" -CA ca.pem -CAkey "$T/ca.key" \
  -CAcreateserial -CAserial "$T/ca.srl" -days 36500 \
  -extfile "$T/server.ext" -out server.pem
openssl verify -CAfile ca.pem server.pem
rm -r "$T"
```

`genpkey` writes the key as PKCS#8 (`BEGIN PRIVATE KEY`). A self-signed
certificate cannot be the server certificate itself: webpki rejects a CA
used as an end entity (`CaUsedAsEndEntity`).
