# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.1] - 2026-10-24 (jjir fork)

### Security
- Moved to the current RustCrypto generation (aead 0.6, aes-gcm 0.11,
  chacha20poly1305 0.11, sha2/digest 0.11, hmac 0.13, signature 3, ecdsa 0.17,
  p256/p384 0.14, der 0.8, pkcs8 0.11, sec1 0.8, rsa 0.10.0-rc.19,
  ed25519-dalek/x25519-dalek 3, rand_core 0.10 + getrandom 0.4 `SysRng`).
  Removes crypto-bigint 0.5.5 (RUSTSEC-2026-0387) from the dependency tree.
  Cipher suites, key-exchange groups and signature schemes are unchanged.
