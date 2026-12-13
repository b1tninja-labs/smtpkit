# Throwaway test keys

`throwaway-rsa2048.txt`, `throwaway-rsa1024.txt` and `throwaway-rsa768.txt` hold RSA keys made with
`openssl genrsa` for these tests only. They protect nothing and must never be published in a DNS zone or used to
sign mail.

Each file is `name=value` lines: `spki` and `pkcs1` are the public key as base64 DER (`SubjectPublicKeyInfo` and
`RSAPublicKey`), `n`, `e` and `d` are hex. The 768-bit key is below the RFC 8301 minimum and only its public half
is kept.
