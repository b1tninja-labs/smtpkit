A throwaway self-signed certificate and its private key, made with openssl for the loopback tests of this crate.
The key is public. Never use it for anything else.

relay-test-only-ca.pem, relay-test-only-cert.pem and relay-test-only-key.pem are the smarthost of the relay tests: a
certificate for 127.0.0.1 and smarthost.test issued by a throwaway authority whose key was deleted.

throwaway-dkim-key.pem and .pub are an RSA key for the DKIM signing tests, the public half as it stands in a key
record.
