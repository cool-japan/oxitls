Test-only self-signed P-256 certificate and key for "localhost", used by
tests/pq_default.rs for an in-memory TLS 1.3 handshake. Not a secret: it
protects nothing and must never be used outside the tests.

rsa*_pub_pkcs1.der / rsa*_sig_pkcs1_sha256.bin / rsa_msg.bin: test-only RSA
public keys (1024 and 2048 bits) and PKCS#1 v1.5 SHA-256 signatures over
rsa_msg.bin; the private keys were discarded. Used by src/verify/rsa.rs tests.
