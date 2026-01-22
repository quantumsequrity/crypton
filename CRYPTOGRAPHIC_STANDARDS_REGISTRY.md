# Complete Registry of Standardized Cryptographic Algorithms & Encoding Methods

> Official standards from NIST, IANA, ISO/IEC, ITU-T, IETF, IEEE, and SECG

---

## Table of Contents
1. [Symmetric Block Ciphers](#1-symmetric-block-ciphers)
2. [Stream Ciphers](#2-stream-ciphers)
3. [Block Cipher Modes of Operation](#3-block-cipher-modes-of-operation)
4. [Hash Functions](#4-hash-functions)
5. [Message Authentication Codes (MAC)](#5-message-authentication-codes-mac)
6. [Random Number Generators (DRBG)](#6-random-number-generators-drbg)
7. [Asymmetric/Public-Key Algorithms](#7-asymmetricpublic-key-algorithms)
8. [Digital Signature Algorithms](#8-digital-signature-algorithms)
9. [Key Exchange/Agreement Protocols](#9-key-exchangeagreement-protocols)
10. [Key Derivation Functions (KDF)](#10-key-derivation-functions-kdf)
11. [Password Hashing Functions](#11-password-hashing-functions)
12. [Post-Quantum Cryptography](#12-post-quantum-cryptography)
13. [Elliptic Curves](#13-elliptic-curves)
14. [TLS Cipher Suites](#14-tls-cipher-suites)
15. [Binary-to-Text Encodings](#15-binary-to-text-encodings)
16. [Character Encodings](#16-character-encodings)
17. [Data Encoding Rules (ASN.1)](#17-data-encoding-rules-asn1)
18. [PKCS Standards](#18-pkcs-standards)
19. [X.509 & PKI Standards](#19-x509--pki-standards)
20. [JOSE Standards (JWT/JWE/JWS)](#20-jose-standards-jwtjwejws)
21. [Cryptographic Protocol Standards](#21-cryptographic-protocol-standards)
22. [Authentication Protocols](#22-authentication-protocols)
23. [One-Time Password (OTP) Standards](#23-one-time-password-otp-standards)
24. [FIDO2 / WebAuthn / Passkeys](#24-fido2--webauthn--passkeys)
25. [Threshold & Secret Sharing Cryptography](#25-threshold--secret-sharing-cryptography)
26. [Homomorphic Encryption](#26-homomorphic-encryption)
27. [Algorithm Object Identifiers (OIDs)](#27-algorithm-object-identifiers-oids)
28. [Secure Messaging Protocols](#28-secure-messaging-protocols)
29. [Zero-Knowledge Proofs](#29-zero-knowledge-proofs)
30. [DNS Security (DNSSEC)](#30-dns-security-dnssec)
31. [Email Authentication](#31-email-authentication)
32. [OAuth / OpenID Connect](#32-oauth--openid-connect)
33. [Hardware Security Standards](#33-hardware-security-standards)
34. [Cryptographic Module Validation](#34-cryptographic-module-validation)
35. [Certificate Transparency](#35-certificate-transparency)
36. [SAML 2.0](#36-saml-20)
37. [Blockchain Cryptographic Standards](#37-blockchain-cryptographic-standards)
38. [Quantum Key Distribution (QKD)](#38-quantum-key-distribution-qkd)

---

## 1. Symmetric Block Ciphers

### NIST FIPS Standards

| Algorithm | Standard | Block Size | Key Sizes | Formula/Structure |
|-----------|----------|------------|-----------|-------------------|
| **AES** | FIPS 197 | 128-bit | 128/192/256-bit | Substitution-Permutation Network (SPN), 10/12/14 rounds |
| **TDEA (3DES)** | SP 800-67 Rev.2 | 64-bit | 112/168-bit | 3x DES: E_K1(D_K2(E_K3(P))) |

### ISO/IEC 18033-3 Block Ciphers

| Algorithm | Block Size | Key Size | Origin |
|-----------|------------|----------|--------|
| AES | 128-bit | 128/192/256-bit | NIST (Rijndael) |
| Camellia | 128-bit | 128/192/256-bit | Japan (NTT/Mitsubishi) |
| SEED | 128-bit | 128-bit | South Korea (KISA) |
| SM4 | 128-bit | 128-bit | China (added 2021) |
| TDEA | 64-bit | 128/192-bit | NIST |
| MISTY1 | 64-bit | 128-bit | Japan (Mitsubishi) |
| CAST-128 | 64-bit | 40-128-bit | Canada |
| HIGHT | 64-bit | 128-bit | South Korea |

---

## 2. Stream Ciphers

### IETF Standardized Stream Ciphers

| Algorithm | Standard | Key Size | Nonce | Structure |
|-----------|----------|----------|-------|-----------|
| **ChaCha20** | RFC 8439 | 256-bit | 96-bit | ARX (Add-Rotate-XOR), 20 rounds |
| **ChaCha20-Poly1305** | RFC 8439 | 256-bit | 96-bit | AEAD (ChaCha20 + Poly1305 MAC) |
| **Salsa20** | eSTREAM | 256-bit | 64-bit | ARX, 20 rounds (ChaCha20 predecessor) |

### ChaCha20 Quarter Round Function
```
a += b; d ^= a; d <<<= 16;
c += d; b ^= c; b <<<= 12;
a += b; d ^= a; d <<<= 8;
c += d; b ^= c; b <<<= 7;
```

### Legacy/Deprecated Stream Ciphers

| Algorithm | Standard | Status | Notes |
|-----------|----------|--------|-------|
| RC4 | RFC 7465 | **PROHIBITED** | Biases in keystream |
| A5/1, A5/2 | GSM | **BROKEN** | GSM voice encryption |

---

## 3. Block Cipher Modes of Operation

### NIST SP 800-38 Series

| Mode | Standard | Type | Formula/Operation |
|------|----------|------|-------------------|
| **ECB** | SP 800-38A | Confidentiality | C_i = E_K(P_i) |
| **CBC** | SP 800-38A | Confidentiality | C_i = E_K(P_i XOR C_{i-1}) |
| **CFB** | SP 800-38A | Confidentiality | C_i = P_i XOR E_K(C_{i-1}) |
| **OFB** | SP 800-38A | Confidentiality | O_i = E_K(O_{i-1}); C_i = P_i XOR O_i |
| **CTR** | SP 800-38A | Confidentiality | C_i = P_i XOR E_K(Counter+i) |
| **CMAC** | SP 800-38B | Authentication | CBC-MAC with subkey derivation |
| **CCM** | SP 800-38C | AEAD | CTR + CBC-MAC combined |
| **GCM** | SP 800-38D | AEAD | CTR + GHASH (Galois field multiplication) |
| **GMAC** | SP 800-38D | Authentication | GCM without encryption |
| **XTS** | SP 800-38E | Storage encryption | Tweakable block cipher (IEEE 1619) |
| **KW** | SP 800-38F | Key Wrap | AES Key Wrap (RFC 3394) |
| **KWP** | SP 800-38F | Key Wrap + Padding | Key Wrap with Padding |
| **FF1** | SP 800-38G | FPE | Format-Preserving Encryption (Feistel) |
| **FF3-1** | SP 800-38G Rev.1 | FPE | Format-Preserving Encryption |

---

## 4. Hash Functions

### NIST FIPS 180-4 (SHA-1/SHA-2)

| Algorithm | Digest Size | Block Size | Rounds | Structure |
|-----------|-------------|------------|--------|-----------|
| SHA-1 | 160-bit | 512-bit | 80 | Merkle-Damgård |
| SHA-224 | 224-bit | 512-bit | 64 | Merkle-Damgård |
| SHA-256 | 256-bit | 512-bit | 64 | Merkle-Damgård |
| SHA-384 | 384-bit | 1024-bit | 80 | Merkle-Damgård |
| SHA-512 | 512-bit | 1024-bit | 80 | Merkle-Damgård |
| SHA-512/224 | 224-bit | 1024-bit | 80 | Truncated SHA-512 |
| SHA-512/256 | 256-bit | 1024-bit | 80 | Truncated SHA-512 |

> Note: SHA-1 deprecated (2011), disallowed for signatures (2013), removal planned in FIPS 180-5

### NIST FIPS 202 (SHA-3/Keccak)

| Algorithm | Digest Size | Capacity | Rate | Structure |
|-----------|-------------|----------|------|-----------|
| SHA3-224 | 224-bit | 448-bit | 1152-bit | Sponge (Keccak-f[1600]) |
| SHA3-256 | 256-bit | 512-bit | 1088-bit | Sponge (Keccak-f[1600]) |
| SHA3-384 | 384-bit | 768-bit | 832-bit | Sponge (Keccak-f[1600]) |
| SHA3-512 | 512-bit | 1024-bit | 576-bit | Sponge (Keccak-f[1600]) |
| SHAKE128 | Variable | 256-bit | 1344-bit | XOF (Extendable Output) |
| SHAKE256 | Variable | 512-bit | 1088-bit | XOF (Extendable Output) |
| cSHAKE128 | Variable | 256-bit | 1344-bit | Customizable SHAKE |
| cSHAKE256 | Variable | 512-bit | 1088-bit | Customizable SHAKE |

### Other Standardized Hashes

| Algorithm | Standard | Digest Size | Structure |
|-----------|----------|-------------|-----------|
| MD5 | RFC 1321 | 128-bit | Merkle-Damgård (BROKEN) |
| RIPEMD-160 | ISO/IEC 10118-3 | 160-bit | Merkle-Damgård |
| Whirlpool | ISO/IEC 10118-3 | 512-bit | Miyaguchi-Preneel |
| BLAKE2 | RFC 7693 | Up to 512-bit | HAIFA |
| BLAKE3 | - | 256-bit (variable) | Merkle tree |

---

## 5. Message Authentication Codes (MAC)

| Algorithm | Standard | Formula | Key Size |
|-----------|----------|---------|----------|
| **HMAC** | FIPS 198-1, RFC 2104 | HMAC(K,m) = H((K' XOR opad) \|\| H((K' XOR ipad) \|\| m)) | Same as hash |
| **CMAC** | SP 800-38B | CBC-MAC with subkey derivation | Same as cipher |
| **GMAC** | SP 800-38D | GHASH with single block cipher call | 128/192/256-bit |
| **Poly1305** | RFC 8439 | One-time authenticator | 256-bit |
| **SipHash** | - | Fast short-input PRF | 128-bit |

---

## 6. Random Number Generators (DRBG)

### NIST SP 800-90A Rev.1

| Algorithm | Standard | Based On | Security Strength |
|-----------|----------|----------|-------------------|
| **Hash_DRBG** | SP 800-90A | SHA-1/SHA-2 | Up to 256-bit |
| **HMAC_DRBG** | SP 800-90A | HMAC-SHA | Up to 256-bit |
| **CTR_DRBG** | SP 800-90A | AES/TDEA in CTR mode | Up to 256-bit |

> Note: Dual_EC_DRBG removed in 2015 (suspected backdoor)

### DRBG Functions
- **Instantiate**: Initialize with entropy + nonce + personalization
- **Generate**: Produce pseudorandom bits
- **Reseed**: Add new entropy
- **Uninstantiate**: Destroy state

### Related Standards

| Standard | Title |
|----------|-------|
| SP 800-90B | Entropy Sources for Random Bit Generation |
| SP 800-90C | Random Bit Generator Constructions |

---

## 7. Asymmetric/Public-Key Algorithms

### RSA (PKCS #1 / RFC 8017)

| Scheme | Version | Formula |
|--------|---------|---------|
| RSAES-PKCS1-v1_5 | v1.5 | m^e mod n (with PKCS#1 v1.5 padding) |
| RSAES-OAEP | v2.0+ | m^e mod n (with OAEP: MGF+Hash) |
| RSASSA-PKCS1-v1_5 | v1.5 | s = m^d mod n (PKCS#1 v1.5 signature) |
| RSASSA-PSS | v2.1+ | s = m^d mod n (with PSS padding) |

**Key sizes (NIST SP 800-57):** 2048, 3072, 4096-bit (minimum 2048-bit for 112-bit security)

### Diffie-Hellman (SP 800-56A)

| Variant | Standard | Formula |
|---------|----------|---------|
| DH | SP 800-56A | Shared = g^(ab) mod p |
| ECDH | SP 800-56A | Shared = [a]([b]G) = [ab]G |
| X25519 | RFC 7748 | Curve25519 ECDH |
| X448 | RFC 7748 | Curve448 ECDH |

---

## 8. Digital Signature Algorithms

### NIST FIPS 186-5 (Current)

| Algorithm | Standard | Formula/Structure | Key Sizes |
|-----------|----------|-------------------|-----------|
| **RSA** | FIPS 186-5 | s = H(m)^d mod n | 2048/3072/4096-bit |
| **ECDSA** | FIPS 186-5 | (r,s) where r = (kG).x, s = k^-1(H(m)+rd) | P-224/256/384/521 |
| **EdDSA** | FIPS 186-5 | Deterministic, Ed25519/Ed448 | 255/448-bit |
| **DSA** | FIPS 186-5 | Verification only (deprecated) | 2048/3072-bit |

> Note: DSA removed from FIPS 186-5 for new signatures; retained for verification only

### EdDSA Variants (RFC 8032)

| Variant | Curve | Hash | Signature Size |
|---------|-------|------|----------------|
| Ed25519 | Curve25519 | SHA-512 | 512-bit |
| Ed25519ph | Curve25519 | SHA-512 (prehash) | 512-bit |
| Ed448 | Curve448 | SHAKE256 | 912-bit |
| Ed448ph | Curve448 | SHAKE256 (prehash) | 912-bit |

---

## 9. Key Exchange/Agreement Protocols

### NIST SP 800-56 Series

| Standard | Algorithms | Description |
|----------|------------|-------------|
| SP 800-56A Rev.3 | DH, ECDH, MQV, ECMQV | Discrete Logarithm Key Agreement |
| SP 800-56B Rev.2 | RSA-OAEP, RSA-KEM | RSA-based Key Transport |
| SP 800-56C Rev.2 | HKDF, Single-Step KDF | Key Derivation Methods |

### Key Agreement Schemes (SP 800-56A)

| Scheme | Type | Description |
|--------|------|-------------|
| dhEphem | Ephemeral-Ephemeral | One-pass DH |
| dhHybridOneFlow | Static-Ephemeral | Hybrid DH |
| dhOneFlow | Static-Ephemeral | One-pass unified model |
| dhStatic | Static-Static | Static DH |
| MQV | Authenticated | Menezes-Qu-Vanstone |

---

## 10. Key Derivation Functions (KDF)

| Algorithm | Standard | Formula/Structure | Use Case |
|-----------|----------|-------------------|----------|
| **HKDF** | RFC 5869, SP 800-56C | Extract-then-Expand (HMAC-based) | Key expansion |
| **KBKDF** | SP 800-108 | Counter/Feedback/Pipeline modes | Key-based derivation |
| **Single-Step KDF** | SP 800-56C | Hash(Z \|\| Counter \|\| FixedInfo) | Key agreement |
| **PBKDF2** | SP 800-132, RFC 2898 | DK = T1 \|\| T2 \|\| ... T_dkLen/hLen | Password-based |
| **Concat KDF** | SP 800-56A | Hash(Counter \|\| Z \|\| OtherInfo) | ECDH |

---

## 11. Password Hashing Functions

| Algorithm | Standard | Parameters | Structure |
|-----------|----------|------------|-----------|
| **PBKDF2** | SP 800-132, RFC 2898 | Iterations, salt | HMAC-SHA iterations |
| **Argon2** | RFC 9106 (PHC Winner 2015) | Memory, time, parallelism | Memory-hard (3 variants: d, i, id) |
| **bcrypt** | - (1999, OpenBSD) | Cost factor | Blowfish-based, 72-byte limit |
| **scrypt** | RFC 7914 | N, r, p (memory params) | Memory-hard, PBKDF2 + ROMix |
| **yescrypt** | - | Memory-hard variant | scrypt extension |

### Argon2 Variants
- **Argon2d**: Data-dependent (faster, GPU-vulnerable)
- **Argon2i**: Data-independent (side-channel resistant)
- **Argon2id**: Hybrid (RFC 9106 recommended)

---

## 12. Post-Quantum Cryptography

### NIST PQC Standards (August 2024)

| Standard | Algorithm | Original Name | Type | Security Level |
|----------|-----------|---------------|------|----------------|
| **FIPS 203** | ML-KEM | CRYSTALS-Kyber | Key Encapsulation | 512/768/1024 |
| **FIPS 204** | ML-DSA | CRYSTALS-Dilithium | Digital Signature | 44/65/87 |
| **FIPS 205** | SLH-DSA | SPHINCS+ | Digital Signature (Hash-based) | Multiple |

### ML-KEM Parameter Sets (FIPS 203)

| Parameter Set | Security Level | Public Key | Ciphertext | Shared Secret |
|---------------|----------------|------------|------------|---------------|
| ML-KEM-512 | 1 (AES-128) | 800 bytes | 768 bytes | 32 bytes |
| ML-KEM-768 | 3 (AES-192) | 1184 bytes | 1088 bytes | 32 bytes |
| ML-KEM-1024 | 5 (AES-256) | 1568 bytes | 1568 bytes | 32 bytes |

### Upcoming PQC Standards

| Standard | Algorithm | Type | Status |
|----------|-----------|------|--------|
| FIPS 206 (Draft) | FN-DSA (FALCON) | Digital Signature | Expected ~2025 |
| TBD | HQC | Key Encapsulation | Draft expected 2026 |

---

## 13. Elliptic Curves

### NIST SP 800-186 Recommended Curves

| Curve | Field Size | Type | a | b | Security |
|-------|------------|------|---|---|----------|
| P-224 | 224-bit | Prime Weierstrass | -3 | verifiable | 112-bit |
| P-256 | 256-bit | Prime Weierstrass | -3 | verifiable | 128-bit |
| P-384 | 384-bit | Prime Weierstrass | -3 | verifiable | 192-bit |
| P-521 | 521-bit | Prime Weierstrass | -3 | verifiable | 256-bit |
| Curve25519 | 255-bit | Montgomery | - | - | ~128-bit |
| Curve448 | 448-bit | Montgomery | - | - | ~224-bit |
| Edwards25519 | 255-bit | Twisted Edwards | -1 | d | ~128-bit |
| Edwards448 | 448-bit | Edwards | 1 | d | ~224-bit |

### SECG SEC 2 Curves

| Curve | Field | Key Size | Usage |
|-------|-------|----------|-------|
| secp192r1 | Prime | 192-bit | Legacy |
| secp224r1 | Prime | 224-bit | NIST P-224 |
| secp256r1 | Prime | 256-bit | NIST P-256 |
| secp384r1 | Prime | 384-bit | NIST P-384 |
| secp521r1 | Prime | 521-bit | NIST P-521 |
| secp256k1 | Prime (Koblitz) | 256-bit | Bitcoin, Ethereum |

### Brainpool Curves (RFC 5639)

| Curve | Field Size | Type |
|-------|------------|------|
| brainpoolP256r1 | 256-bit | Random |
| brainpoolP384r1 | 384-bit | Random |
| brainpoolP512r1 | 512-bit | Random |

---

## 14. TLS Cipher Suites

### IANA TLS Cipher Suites Registry
- **Registry:** https://www.iana.org/assignments/tls-parameters
- **Total Registered:** 300+ cipher suites
- **Last Updated:** 2025-09-19

### TLS 1.3 Cipher Suites (RFC 8446)

| Value | Name | AEAD | Hash |
|-------|------|------|------|
| 0x1301 | TLS_AES_128_GCM_SHA256 | AES-128-GCM | SHA-256 |
| 0x1302 | TLS_AES_256_GCM_SHA384 | AES-256-GCM | SHA-384 |
| 0x1303 | TLS_CHACHA20_POLY1305_SHA256 | ChaCha20-Poly1305 | SHA-256 |
| 0x1304 | TLS_AES_128_CCM_SHA256 | AES-128-CCM | SHA-256 |
| 0x1305 | TLS_AES_128_CCM_8_SHA256 | AES-128-CCM-8 | SHA-256 |

### Cipher Suite Categories

| Category | Key Exchange | Examples |
|----------|--------------|----------|
| RSA | RSA key transport | TLS_RSA_WITH_AES_128_GCM_SHA256 |
| DHE | Ephemeral DH | TLS_DHE_RSA_WITH_AES_128_GCM_SHA256 |
| ECDHE | Ephemeral ECDH | TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 |
| PSK | Pre-Shared Key | TLS_PSK_WITH_AES_128_GCM_SHA256 |

---

## 15. Binary-to-Text Encodings

### RFC 4648 Encodings

| Encoding | Alphabet Size | Bits/Char | Padding | RFC |
|----------|---------------|-----------|---------|-----|
| **Base64** | 64 | 6 | '=' | RFC 4648 |
| **Base64URL** | 64 | 6 | '=' (optional) | RFC 4648 |
| **Base32** | 32 | 5 | '=' | RFC 4648 |
| **Base32Hex** | 32 | 5 | '=' | RFC 4648 |
| **Base16 (Hex)** | 16 | 4 | None | RFC 4648 |

### Base64 Alphabet
```
Standard:  A-Z a-z 0-9 + /
URL-safe:  A-Z a-z 0-9 - _
```

### Other Binary-to-Text

| Encoding | Use Case | Standard |
|----------|----------|----------|
| Ascii85 (Base85) | PDF, Git | - |
| Z85 | ZeroMQ | - |
| Base58 | Bitcoin addresses | - |
| Bech32 | Bitcoin SegWit | BIP 173 |
| PEM | Certificates | RFC 7468 |
| Quoted-Printable | Email | RFC 2045 |
| UUencode | Legacy Unix | - |

---

## 16. Character Encodings

### IANA Character Sets Registry
- **Registry:** https://www.iana.org/assignments/character-sets
- **Total Registered:** ~230+ character sets
- **Defined by:** RFC 2978

### Major Categories (by MIBenum)

| Range | Category | Count | Examples |
|-------|----------|-------|----------|
| 3-999 | Standards Organizations | ~95 | ISO-8859-1, JIS, EBCDIC |
| 1000-1999 | Unicode/ISO 10646 | ~20 | UTF-8, UTF-16, UTF-32 |
| 2000+ | Vendor-Specific | ~115 | Windows-1252, IBM code pages |

### Unicode Encodings (ISO 10646)

| Encoding | Code Unit | BOM | Byte Order |
|----------|-----------|-----|------------|
| UTF-8 | 8-bit | Optional (EF BB BF) | N/A |
| UTF-16 | 16-bit | FE FF / FF FE | BE/LE |
| UTF-16BE | 16-bit | None | Big-Endian |
| UTF-16LE | 16-bit | None | Little-Endian |
| UTF-32 | 32-bit | 00 00 FE FF | BE/LE |
| UTF-7 | 7-bit | None | N/A (legacy) |

### ISO 8859 Series (Latin)

| Standard | Name | Region/Use |
|----------|------|------------|
| ISO-8859-1 | Latin-1 | Western European |
| ISO-8859-2 | Latin-2 | Central European |
| ISO-8859-5 | Cyrillic | Russian, etc. |
| ISO-8859-6 | Arabic | Arabic |
| ISO-8859-7 | Greek | Greek |
| ISO-8859-8 | Hebrew | Hebrew |
| ISO-8859-9 | Latin-5 | Turkish |
| ISO-8859-15 | Latin-9 | Western European + Euro |

---

## 17. Data Encoding Rules (ASN.1)

### ITU-T X.690 Encoding Rules

| Encoding | Standard | Description | Use Case |
|----------|----------|-------------|----------|
| **BER** | X.690 | Basic Encoding Rules | General |
| **CER** | X.690 | Canonical Encoding Rules | Streaming |
| **DER** | X.690 | Distinguished Encoding Rules | Cryptography, X.509 |
| **PER** | X.691 | Packed Encoding Rules | Bandwidth-efficient |
| **XER** | X.693 | XML Encoding Rules | XML interchange |
| **JER** | X.697 | JSON Encoding Rules | JSON interchange |

### TLV Structure (BER/DER)
```
Tag (1+ bytes) | Length (1+ bytes) | Value (0+ bytes)
```

### PEM Format (RFC 7468)

| Label | Content |
|-------|---------|
| CERTIFICATE | X.509 certificate |
| PRIVATE KEY | PKCS#8 private key |
| PUBLIC KEY | SubjectPublicKeyInfo |
| CERTIFICATE REQUEST | PKCS#10 CSR |
| X509 CRL | Certificate Revocation List |
| ENCRYPTED PRIVATE KEY | Encrypted PKCS#8 |

---

## 18. PKCS Standards

### RSA Laboratories PKCS

| Standard | Title | Current RFC | Status |
|----------|-------|-------------|--------|
| **PKCS#1** | RSA Cryptography v2.2 | RFC 8017 | Active |
| **PKCS#3** | DH Key Agreement | - | Obsolete |
| **PKCS#5** | Password-Based Cryptography v2.1 | RFC 8018 | Active |
| **PKCS#7** | Cryptographic Message Syntax | RFC 5652 (CMS) | Superseded |
| **PKCS#8** | Private-Key Information Syntax v1.2 | RFC 5958 | Active |
| **PKCS#9** | Selected Attributes | RFC 2985 | Active |
| **PKCS#10** | Certification Request Syntax v1.7 | RFC 2986 | Active |
| **PKCS#11** | Cryptographic Token Interface | OASIS | Active |
| **PKCS#12** | Personal Information Exchange | RFC 7292 | Active |

### PKCS#5 Key Derivation

| Function | Version | Algorithm |
|----------|---------|-----------|
| PBKDF1 | 1.5 | MD2/MD5/SHA-1 (legacy) |
| PBKDF2 | 2.0/2.1 | HMAC-SHA-1/SHA-256/etc. |

---

## 19. X.509 & PKI Standards

### Core Standards

| Standard | Title | Version |
|----------|-------|---------|
| ITU-T X.509 | PKI & PMI Framework | v3 certificates, v2 CRL |
| RFC 5280 | Internet X.509 PKI Certificate & CRL Profile | - |
| RFC 6960 | OCSP | v1 |
| RFC 5652 | Cryptographic Message Syntax (CMS) | - |
| RFC 6818 | X.509 PKI Updates | - |

### Certificate Extensions (RFC 5280)

| Extension | OID | Critical |
|-----------|-----|----------|
| Key Usage | 2.5.29.15 | Yes |
| Extended Key Usage | 2.5.29.37 | Depends |
| Basic Constraints | 2.5.29.19 | Yes (CA) |
| Subject Alt Name | 2.5.29.17 | No |
| Authority Key ID | 2.5.29.35 | No |
| Subject Key ID | 2.5.29.14 | No |
| CRL Distribution Points | 2.5.29.31 | No |
| Authority Info Access | 1.3.6.1.5.5.7.1.1 | No |

### X.509 Version History

| Version | Standard | Features |
|---------|----------|----------|
| v1 | X.509 (1988) | Basic fields |
| v2 | X.509 (1993) | Issuer/Subject Unique ID |
| v3 | X.509 (1996) | Extensions |

---

## 20. JOSE Standards (JWT/JWE/JWS)

### Core JOSE RFCs (May 2015)

| RFC | Title | Purpose |
|-----|-------|---------|
| **RFC 7515** | JSON Web Signature (JWS) | Digital signatures/MACs for JSON |
| **RFC 7516** | JSON Web Encryption (JWE) | Encryption for JSON content |
| **RFC 7517** | JSON Web Key (JWK) | JSON format for cryptographic keys |
| **RFC 7518** | JSON Web Algorithms (JWA) | Algorithm registry for JOSE |
| **RFC 7519** | JSON Web Token (JWT) | Claims-based security tokens |

### JWA Algorithm Identifiers

| Category | Algorithms |
|----------|------------|
| **Signing (JWS)** | HS256/384/512, RS256/384/512, ES256/384/512, PS256/384/512, EdDSA |
| **Key Encryption (JWE)** | RSA1_5, RSA-OAEP, RSA-OAEP-256, A128KW, A256KW, ECDH-ES |
| **Content Encryption (JWE)** | A128CBC-HS256, A256CBC-HS512, A128GCM, A256GCM |

### Related Standards

| RFC | Title |
|-----|-------|
| RFC 7638 | JWK Thumbprint |
| RFC 8037 | EdDSA, Ed25519, Ed448, X25519, X448 for JOSE |
| RFC 8812 | CBOR Object Signing and Encryption (COSE) |

---

## 21. Cryptographic Protocol Standards

### OpenPGP

| Standard | Version | Status | Key Features |
|----------|---------|--------|--------------|
| RFC 4880 | v4 | Obsoleted (2024) | PGP message format |
| **RFC 9580** | v6 | Current (July 2024) | Modern crypto, AEAD support |
| LibrePGP | v4+ | Fork | GnuPG-maintained alternative |

### SSH (Secure Shell)

| RFC | Title | Content |
|-----|-------|---------|
| RFC 4251 | SSH Protocol Architecture | Overview & security model |
| RFC 4252 | SSH Authentication Protocol | User authentication |
| RFC 4253 | SSH Transport Layer Protocol | Key exchange, encryption |
| RFC 4254 | SSH Connection Protocol | Channels, port forwarding |
| RFC 5656 | ECC for SSH | ECDH, ECDSA support |
| RFC 8332 | RSA-SHA2 for SSH | SHA-256/512 signatures |
| RFC 8709 | Ed25519/Ed448 for SSH | EdDSA support |

### IPsec / IKE

| RFC | Title | Version |
|-----|-------|---------|
| RFC 4301 | Security Architecture for IP | IPsec v3 |
| RFC 4303 | Encapsulating Security Payload (ESP) | - |
| RFC 4302 | Authentication Header (AH) | - |
| RFC 7296 | Internet Key Exchange (IKE) | IKEv2 |
| RFC 8221 | Cryptographic Algorithm Requirements | Current |

### IPsec Transforms

| Type | Algorithms |
|------|------------|
| **Encryption** | AES-CBC, AES-GCM, AES-CCM, ChaCha20-Poly1305 |
| **Integrity** | HMAC-SHA-256, HMAC-SHA-384, HMAC-SHA-512, AES-XCBC |
| **Key Exchange** | DH Groups 14-21, ECDH (P-256, P-384, P-521, X25519) |

### XML Security (W3C)

| Standard | Namespace | Purpose |
|----------|-----------|---------|
| XML-DSig 1.1 | `xmldsig#` | XML Digital Signatures |
| XML-DSig 2.0 | `xmldsig2#` | Updated signature standard |
| XML-Enc 1.1 | `xmlenc#` | XML Encryption |
| XML-Enc 1.1 | `xmlenc11#` | Extended encryption |

### S/MIME

| RFC | Title |
|-----|-------|
| RFC 8551 | S/MIME 4.0 Message Specification |
| RFC 5652 | Cryptographic Message Syntax (CMS) |
| RFC 5751 | S/MIME 3.2 |

---

## 22. Authentication Protocols

### Kerberos V5

| RFC | Title | Description |
|-----|-------|-------------|
| RFC 4120 | Kerberos V5 | Core protocol specification |
| RFC 3961 | Encryption & Checksum Specs | Crypto framework |
| RFC 3962 | AES for Kerberos 5 | AES encryption types |
| RFC 4537 | Cryptosystem Negotiation | Algorithm negotiation |
| RFC 6649 | Deprecate Weak Algorithms | DES, RC4-HMAC-EXP deprecated |
| RFC 8429 | Deprecate 3DES & RC4 | Current deprecations |

### Kerberos Encryption Types (etypes)

| etype | Algorithm | Status |
|-------|-----------|--------|
| 17 | aes128-cts-hmac-sha1-96 | Recommended |
| 18 | aes256-cts-hmac-sha1-96 | Recommended |
| 19 | aes128-cts-hmac-sha256-128 | Current |
| 20 | aes256-cts-hmac-sha384-192 | Current |
| 23 | rc4-hmac | Deprecated |
| 3 | des-cbc-md5 | Disabled |

### RADIUS / Diameter (AAA Protocols)

| Protocol | RFC | Transport | Description |
|----------|-----|-----------|-------------|
| **RADIUS** | RFC 2865 | UDP 1812 | Remote Authentication Dial-In |
| RADIUS Accounting | RFC 2866 | UDP 1813 | Accounting |
| RADIUS EAP | RFC 3579 | UDP | EAP support |
| **Diameter** | RFC 6733 | TCP/SCTP | Next-gen AAA |
| Diameter EAP | RFC 4072 | TCP/SCTP | EAP application |

### EAP Methods (RFC 3748 Framework)

| Method | RFC | Authentication Type |
|--------|-----|---------------------|
| EAP-TLS | RFC 5216 | Certificate-based |
| EAP-TTLS | RFC 5281 | Tunneled TLS |
| PEAP | - (Microsoft) | Protected EAP |
| EAP-SIM | RFC 4186 | GSM SIM |
| EAP-AKA | RFC 4187 | UMTS AKA |
| EAP-AKA' | RFC 5448 | Improved AKA |
| EAP-FAST | RFC 4851 | Flexible Authentication |
| EAP-PWD | RFC 5931 | Password-based |

### IEEE 802.1X

| Standard | Title |
|----------|-------|
| IEEE 802.1X-2020 | Port-Based Network Access Control |
| IEEE 802.1AE | MACsec (Media Access Control Security) |
| IEEE 802.11i | WPA2/WPA3 Security |

---

## 23. One-Time Password (OTP) Standards

### OATH Standards

| Algorithm | RFC | Formula | Default |
|-----------|-----|---------|---------|
| **HOTP** | RFC 4226 | HOTP(K,C) = Truncate(HMAC-SHA1(K,C)) | 6 digits |
| **TOTP** | RFC 6238 | TOTP = HOTP(K, T) where T = (Time - T0)/X | 30 sec interval |

### HOTP Parameters
- **K**: Shared secret (minimum 128-bit)
- **C**: 8-byte counter value
- **Truncate**: Dynamic truncation to 6-8 digit code

### TOTP Parameters
- **T0**: Unix epoch start (default: 0)
- **X**: Time step in seconds (default: 30)
- **Hash**: HMAC-SHA1 (default), SHA-256, SHA-512

### Related Standards

| Standard | Description |
|----------|-------------|
| RFC 6030 | PSKC (Portable Symmetric Key Container) |
| RFC 6287 | OCRA (OATH Challenge-Response) |

---

## 24. FIDO2 / WebAuthn / Passkeys

### Core Standards

| Standard | Organization | Description |
|----------|--------------|-------------|
| **WebAuthn Level 2** | W3C | Web Authentication API (April 2021) |
| **WebAuthn Level 3** | W3C | Working Draft |
| **CTAP2** | FIDO Alliance | Client to Authenticator Protocol |
| **CTAP1 (U2F)** | FIDO Alliance | Legacy Universal 2nd Factor |
| RFC 8809 | IETF | WebAuthn Registries |

### Cryptographic Algorithms (WebAuthn)

| Algorithm | COSE ID | Use |
|-----------|---------|-----|
| ES256 | -7 | ECDSA w/ P-256 + SHA-256 |
| ES384 | -35 | ECDSA w/ P-384 + SHA-384 |
| ES512 | -36 | ECDSA w/ P-521 + SHA-512 |
| RS256 | -257 | RSASSA-PKCS1-v1_5 + SHA-256 |
| PS256 | -37 | RSASSA-PSS + SHA-256 |
| EdDSA | -8 | Ed25519 / Ed448 |

### Attestation Formats

| Format | Description |
|--------|-------------|
| packed | Standard FIDO2 attestation |
| tpm | TPM 2.0 attestation |
| android-key | Android Keystore |
| android-safetynet | Google SafetyNet |
| fido-u2f | Legacy U2F |
| apple | Apple Anonymous Attestation |
| none | Self-attestation |

---

## 25. Threshold & Secret Sharing Cryptography

### Secret Sharing Schemes

| Scheme | Year | Type | Formula |
|--------|------|------|---------|
| **Shamir's Secret Sharing** | 1979 | (t,n)-threshold | Polynomial interpolation over GF(p) |
| **Blakley's Scheme** | 1979 | (t,n)-threshold | Hyperplane geometry |
| **Additive Sharing** | - | (n,n)-threshold | s = s₁ + s₂ + ... + sₙ |

### Shamir's Secret Sharing (SSS)
```
Secret s encoded as f(0) where:
f(x) = a₀ + a₁x + a₂x² + ... + a_{t-1}x^{t-1}
Shares: (i, f(i)) for i = 1..n
Recovery: Lagrange interpolation with t shares
```

### Standards & Specifications

| Standard | Description |
|----------|-------------|
| OASIS SAM-TSS 1.0 | Threshold Sharing Schemes (March 2022) |
| SLIP-0039 | Shamir's SSS for Mnemonic Codes (wallets) |
| NISTIR 8214 | Threshold Schemes for Cryptographic Primitives |
| ISO/IEC 19592-2 | Secret sharing (Part 2: Fundamental mechanisms) |

### Threshold Cryptography Applications

| Application | Description |
|-------------|-------------|
| Threshold Signatures | t-of-n parties sign without reconstructing key |
| Threshold Decryption | t-of-n parties decrypt |
| Distributed Key Generation | Generate keys without trusted dealer |
| MPC (Multi-Party Computation) | Compute on secret-shared data |

---

## 26. Homomorphic Encryption

### ISO/IEC 18033-6:2019

| Algorithm | Type | Operations | Use Case |
|-----------|------|------------|----------|
| **Paillier** | Partially HE | Addition | Voting, aggregation |
| **Exponential ElGamal** | Partially HE | Addition | Privacy-preserving computation |

### Homomorphic Encryption Types

| Type | Operations | Examples |
|------|------------|----------|
| **PHE** (Partial) | Add OR Multiply | Paillier, ElGamal, RSA |
| **SHE** (Somewhat) | Limited Add+Multiply | BGN |
| **LHE** (Leveled) | Bounded depth circuits | BGV, BFV, CKKS |
| **FHE** (Fully) | Unlimited operations | TFHE, FHEW |

### FHE Schemes

| Scheme | Based On | Features |
|--------|----------|----------|
| BGV | Ring-LWE | Integer arithmetic |
| BFV | Ring-LWE | Integer arithmetic (scale-invariant) |
| CKKS | Ring-LWE | Approximate arithmetic (ML/AI) |
| TFHE | LWE/Ring-LWE | Fast bootstrapping |
| FHEW | LWE | Binary circuits |

### Standards & Guidelines

| Standard | Description |
|----------|-------------|
| ISO/IEC 18033-6:2019 | HE algorithms (Paillier, ElGamal) |
| ISO/IEC 18033-8 (Draft) | FHE schemes |
| HomomorphicEncryption.org | Security Standard (2018) |

---

## 27. Algorithm Object Identifiers (OIDs)

### NIST CSOR Arc (2.16.840.1.101.3.4)

| OID | Algorithm Category |
|-----|-------------------|
| 2.16.840.1.101.3.4.1 | AES |
| 2.16.840.1.101.3.4.2 | Hash Algorithms (SHA-2, SHA-3) |
| 2.16.840.1.101.3.4.3 | Digital Signature Algorithms |

### AES OIDs (2.16.840.1.101.3.4.1.x)

| OID Suffix | Algorithm |
|------------|-----------|
| .1 | aes128-ECB |
| .2 | aes128-CBC |
| .6 | aes128-GCM |
| .21 | aes192-ECB |
| .22 | aes192-CBC |
| .26 | aes192-GCM |
| .41 | aes256-ECB |
| .42 | aes256-CBC |
| .46 | aes256-GCM |

### SHA-2/SHA-3 OIDs (2.16.840.1.101.3.4.2.x)

| OID Suffix | Algorithm |
|------------|-----------|
| .1 | SHA-256 |
| .2 | SHA-384 |
| .3 | SHA-512 |
| .4 | SHA-224 |
| .7 | SHA3-224 |
| .8 | SHA3-256 |
| .9 | SHA3-384 |
| .10 | SHA3-512 |
| .11 | SHAKE128 |
| .12 | SHAKE256 |

### RSA/PKCS OIDs (1.2.840.113549.x)

| OID | Algorithm |
|-----|-----------|
| 1.2.840.113549.1.1.1 | rsaEncryption |
| 1.2.840.113549.1.1.5 | sha1WithRSAEncryption |
| 1.2.840.113549.1.1.11 | sha256WithRSAEncryption |
| 1.2.840.113549.1.1.12 | sha384WithRSAEncryption |
| 1.2.840.113549.1.1.13 | sha512WithRSAEncryption |
| 1.2.840.113549.1.1.10 | RSASSA-PSS |

### Elliptic Curve OIDs

| OID | Curve |
|-----|-------|
| 1.2.840.10045.3.1.7 | secp256r1 (P-256) |
| 1.3.132.0.34 | secp384r1 (P-384) |
| 1.3.132.0.35 | secp521r1 (P-521) |
| 1.3.132.0.10 | secp256k1 |
| 1.3.101.110 | X25519 |
| 1.3.101.111 | X448 |
| 1.3.101.112 | Ed25519 |
| 1.3.101.113 | Ed448 |

### Post-Quantum OIDs (NIST)

| OID | Algorithm |
|-----|-----------|
| 2.16.840.1.101.3.4.4.1 | ML-KEM-512 |
| 2.16.840.1.101.3.4.4.2 | ML-KEM-768 |
| 2.16.840.1.101.3.4.4.3 | ML-KEM-1024 |
| 2.16.840.1.101.3.4.3.17 | ML-DSA-44 |
| 2.16.840.1.101.3.4.3.18 | ML-DSA-65 |
| 2.16.840.1.101.3.4.3.19 | ML-DSA-87 |

---

## 28. Secure Messaging Protocols

### Signal Protocol

| Component | Algorithm | Purpose |
|-----------|-----------|---------|
| Identity Keys | Curve25519 | Long-term identity |
| Signed Pre-Keys | Curve25519 + EdDSA | Medium-term keys |
| One-Time Pre-Keys | Curve25519 | Ephemeral keys |
| Double Ratchet | X3DH + symmetric ratchet | Forward secrecy + PCS |
| Message Encryption | AES-256-CBC | Confidentiality |
| Message Auth | HMAC-SHA256 | Integrity |

### MLS - Messaging Layer Security (RFC 9420)

| RFC | Title | Status |
|-----|-------|--------|
| **RFC 9420** | The Messaging Layer Security Protocol | Standards Track (July 2023) |
| RFC 9750 | MLS Architecture | Informational |

### MLS Cipher Suites

| ID | Name | KEM | AEAD | Hash | Signature |
|----|------|-----|------|------|-----------|
| 0x0001 | MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519 | X25519 | AES-128-GCM | SHA-256 | Ed25519 |
| 0x0002 | MLS_128_DHKEMP256_AES128GCM_SHA256_P256 | P-256 | AES-128-GCM | SHA-256 | P-256 |
| 0x0003 | MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519 | X25519 | ChaCha20Poly1305 | SHA-256 | Ed25519 |
| 0x0007 | MLS_256_DHKEMP384_AES256GCM_SHA384_P384 | P-384 | AES-256-GCM | SHA-384 | P-384 |

### Noise Protocol Framework

| Pattern | Messages | Use Case |
|---------|----------|----------|
| N | 1 | One-way, anonymous sender |
| K | 1 | One-way, known sender |
| X | 1 | One-way, transmitted sender |
| NN | 2 | Mutual anonymous |
| NK | 2 | Anonymous initiator |
| IK | 2 | **WireGuard uses this** |
| XX | 3 | Mutual authentication |

### WireGuard VPN

| Component | Algorithm |
|-----------|-----------|
| Key Exchange | Noise_IKpsk2 (Curve25519) |
| Symmetric Encryption | ChaCha20 |
| Authentication | Poly1305 |
| Hashing | BLAKE2s |
| Key Derivation | HKDF |
| Hash Table Keys | SipHash24 |

---

## 29. Zero-Knowledge Proofs

### ZKP Protocol Families

| Protocol | Trusted Setup | Proof Size | Post-Quantum | Use Case |
|----------|---------------|------------|--------------|----------|
| **zk-SNARK** | Yes (circuit-specific) | ~O(1) | No | Privacy coins, rollups |
| **zk-STARK** | No (transparent) | O(poly-log n) | Yes | Scalability, transparency |
| **Bulletproofs** | No | O(log n) | No | Range proofs, confidential tx |
| **Groth16** | Yes | 3 group elements | No | Efficient verification |
| **PLONK** | Yes (universal) | ~O(1) | No | Universal circuits |

### SNARK Schemes

| Scheme | Setup | Features |
|--------|-------|----------|
| Groth16 | Circuit-specific | Smallest proofs, fastest verify |
| PLONK | Universal (updatable) | Flexible circuits |
| Marlin | Universal | Efficient recursion |
| Halo 2 | No trusted setup | Recursive proofs |

### STARK Features
- Based on: FRI (Fast Reed-Solomon IOP of Proximity)
- Collision-resistant hash functions only
- Transparent setup (no toxic waste)
- Quantum-resistant

### Implementation Frameworks

| Framework | Language | Schemes Supported |
|-----------|----------|-------------------|
| arkworks | Rust | Groth16, Marlin, GM17 |
| snarkjs | JavaScript | Groth16, PLONK, FFLONK |
| libsnark | C++ | Groth16, BCTV14 |
| bellman | Rust | Groth16 |
| gnark | Go | Groth16, PLONK |

---

## 30. DNS Security (DNSSEC)

### Core RFCs

| RFC | Title | Description |
|-----|-------|-------------|
| **RFC 4033** | DNS Security Introduction | Requirements & overview |
| **RFC 4034** | Resource Records for DNSSEC | DNSKEY, RRSIG, NSEC, DS |
| **RFC 4035** | Protocol Modifications | Signing & validation procedures |
| RFC 5155 | NSEC3 | Hashed denial of existence |
| RFC 6840 | Clarifications | Implementation notes |
| RFC 9364 | DNSSEC Overview | Consolidated documentation |

### DNSSEC Resource Records

| Record | Purpose | Content |
|--------|---------|---------|
| **DNSKEY** | Zone public key | Flags, protocol, algorithm, public key |
| **RRSIG** | Signature | Algorithm, labels, TTL, expiration, signature |
| **DS** | Delegation Signer | Key tag, algorithm, digest type, digest |
| **NSEC** | Denial of existence | Next domain name, type bitmap |
| **NSEC3** | Hashed denial | Hash algorithm, flags, iterations, salt, hash |

### DNSSEC Algorithms

| Number | Algorithm | Status |
|--------|-----------|--------|
| 8 | RSA/SHA-256 | Recommended |
| 10 | RSA/SHA-512 | Recommended |
| 13 | ECDSA P-256/SHA-256 | Recommended |
| 14 | ECDSA P-384/SHA-384 | Recommended |
| 15 | Ed25519 | Recommended |
| 16 | Ed448 | Recommended |

---

## 31. Email Authentication

### Core Standards

| Protocol | RFC | Purpose |
|----------|-----|---------|
| **SPF** | RFC 7208 | Sender IP authorization |
| **DKIM** | RFC 6376 | Message integrity (signatures) |
| **DMARC** | RFC 7489 | Policy & reporting |
| **ARC** | RFC 8617 | Authenticated Received Chain |
| **BIMI** | Draft | Brand Indicators for Message ID |

### SPF (Sender Policy Framework)

| Mechanism | Description |
|-----------|-------------|
| `a` | Match domain's A record |
| `mx` | Match domain's MX records |
| `ip4:` | Match IPv4 address/range |
| `ip6:` | Match IPv6 address/range |
| `include:` | Include another domain's SPF |
| `all` | Match all (with qualifier) |

### DKIM Signature Algorithms

| Algorithm | Tag Value | Status |
|-----------|-----------|--------|
| RSA-SHA256 | `rsa-sha256` | Required |
| RSA-SHA1 | `rsa-sha1` | Deprecated |
| Ed25519-SHA256 | `ed25519-sha256` | RFC 8463 |

### DMARC Policy Actions

| Tag | Value | Action |
|-----|-------|--------|
| `p=` | `none` | Monitor only |
| `p=` | `quarantine` | Mark as spam |
| `p=` | `reject` | Reject message |

---

## 32. OAuth / OpenID Connect

### OAuth 2.0 Core RFCs

| RFC | Title | Description |
|-----|-------|-------------|
| **RFC 6749** | OAuth 2.0 Framework | Core authorization |
| **RFC 6750** | Bearer Token Usage | Token transport |
| RFC 7636 | PKCE | Proof Key for Code Exchange |
| RFC 7662 | Token Introspection | Token validation |
| RFC 8414 | Authorization Server Metadata | Discovery |
| RFC 9126 | Pushed Authorization Requests | PAR |
| RFC 9449 | DPoP | Demonstrating Proof of Possession |

### OAuth 2.0 Grant Types

| Grant | Use Case | Recommended |
|-------|----------|-------------|
| Authorization Code | Web/mobile apps | Yes + PKCE |
| Client Credentials | Machine-to-machine | Yes |
| Device Code | Input-constrained devices | Yes |
| Implicit | Legacy SPAs | **Deprecated** |
| Password (ROPC) | Legacy trusted apps | **Deprecated** |

### OpenID Connect (OIDC)

| Specification | Description |
|---------------|-------------|
| OpenID Connect Core 1.0 | Authentication layer on OAuth 2.0 |
| OpenID Connect Discovery | Provider configuration |
| OpenID Connect Dynamic Registration | Client registration |
| OpenID Connect Session Management | Session handling |
| OpenID Connect Front/Back-Channel Logout | Logout mechanisms |

### ID Token Claims (JWT)

| Claim | Description | Required |
|-------|-------------|----------|
| `iss` | Issuer identifier | Yes |
| `sub` | Subject identifier | Yes |
| `aud` | Audience | Yes |
| `exp` | Expiration time | Yes |
| `iat` | Issued at | Yes |
| `nonce` | Replay prevention | Conditional |
| `auth_time` | Authentication time | Conditional |

---

## 33. Hardware Security Standards

### TPM (Trusted Platform Module)

| Standard | Title |
|----------|-------|
| **ISO/IEC 11889:2015** | TPM Library Specification (Parts 1-4) |
| TCG TPM 2.0 | Trusted Computing Group specification |

### TPM 2.0 Cryptographic Algorithms

| Category | Algorithms |
|----------|------------|
| Hash | SHA-1, SHA-256, SHA-384, SHA-512, SM3 |
| Symmetric | AES (128/192/256), SM4 |
| Asymmetric | RSA (1024-4096), ECC (P-256, P-384, P-521, SM2) |
| Signature | RSASSA, RSAPSS, ECDSA, ECSCHNORR, SM2 |
| KDF | KDFa (SP 800-108 counter mode) |

### HSM Standards

| Standard | Title |
|----------|-------|
| PKCS#11 | Cryptographic Token Interface |
| KMIP | Key Management Interoperability Protocol (OASIS) |
| ISO 13491 | Secure cryptographic devices |

### Secure Element / Smart Card

| Standard | Description |
|----------|-------------|
| GlobalPlatform | Card specifications |
| Java Card | Java for smart cards |
| ISO/IEC 7816 | Contact smart cards |
| ISO/IEC 14443 | Contactless smart cards |

---

## 34. Cryptographic Module Validation

### FIPS 140-3 / ISO 19790

| Standard | Title |
|----------|-------|
| **FIPS 140-3** | Security Requirements for Cryptographic Modules |
| **ISO/IEC 19790:2012** | Security requirements (referenced by FIPS 140-3) |
| **ISO/IEC 24759:2017** | Test requirements |

### FIPS 140-3 Security Levels

| Level | Physical Security | Authentication | Key Management |
|-------|-------------------|----------------|----------------|
| 1 | Production-grade | Role-based | Basic |
| 2 | Tamper-evident | Role-based | Enhanced |
| 3 | Tamper-resistant + EFP | Identity-based | Sensitive parameters protected |
| 4 | Tamper-active + EFP/EFT | Multi-factor | Zeroization on tamper |

### NIST SP 800-140 Series

| Document | Title |
|----------|-------|
| SP 800-140 | FIPS 140-3 Derived Test Requirements |
| SP 800-140A | CMVP Documentation Requirements |
| SP 800-140B | Security Policy Requirements |
| SP 800-140C | Approved Security Functions |
| SP 800-140D | Approved Sensitive Parameter Generation |
| SP 800-140E | Approved Authentication Mechanisms |
| SP 800-140F | Approved Non-Invasive Attack Mitigation |

### Common Criteria (ISO 15408)

| Standard | Title |
|----------|-------|
| ISO/IEC 15408-1 | Introduction and general model |
| ISO/IEC 15408-2 | Security functional components |
| ISO/IEC 15408-3 | Security assurance components |

### Evaluation Assurance Levels (EAL)

| Level | Name | Rigor |
|-------|------|-------|
| EAL1 | Functionally Tested | Minimal |
| EAL2 | Structurally Tested | Low |
| EAL3 | Methodically Tested | Moderate |
| EAL4 | Methodically Designed, Tested, Reviewed | High |
| EAL5 | Semi-formally Designed and Tested | Very High |
| EAL6 | Semi-formally Verified Design and Tested | Rigorous |
| EAL7 | Formally Verified Design and Tested | Highest |

---

## 35. Certificate Transparency

### Core Standards

| RFC | Title | Status |
|-----|-------|--------|
| RFC 6962 | Certificate Transparency | Original (2013) |
| **RFC 9162** | Certificate Transparency Version 2.0 | Current |
| RFC 9162 | Static CT API | Latest |

### CT Components

| Component | Purpose |
|-----------|---------|
| **CT Log** | Append-only Merkle tree of certificates |
| **SCT** | Signed Certificate Timestamp (proof of submission) |
| **MMD** | Maximum Merge Delay (≤24 hours) |
| **STH** | Signed Tree Head |

### SCT Delivery Methods

| Method | Description |
|--------|-------------|
| X.509 Extension | Embedded in certificate (OID 1.3.6.1.4.1.11129.2.4.2) |
| TLS Extension | `signed_certificate_timestamp` extension |
| OCSP Stapling | SCT in OCSP response |

### CT Log Signature Algorithms

| Algorithm | Requirement |
|-----------|-------------|
| ECDSA P-256 | Recommended |
| RSA ≥2048-bit | Allowed (RSASSA-PKCS1-v1_5 + SHA-256) |

### Browser Requirements

| Browser | Minimum SCTs |
|---------|--------------|
| Chrome | 2-3 (based on cert lifetime) |
| Safari | 2 |
| Firefox | Following CT policy |

---

## 36. SAML 2.0

### OASIS SAML 2.0 Specifications (March 2005)

| Document | Title |
|----------|-------|
| **saml-core-2.0** | Assertions and Protocols |
| **saml-bindings-2.0** | Bindings |
| **saml-profiles-2.0** | Profiles |
| **saml-metadata-2.0** | Metadata |
| **saml-authn-context-2.0** | Authentication Context |
| **saml-conformance-2.0** | Conformance Requirements |

### SAML Assertions

| Assertion Type | Purpose |
|----------------|---------|
| Authentication | Confirms user identity |
| Attribute | User attributes/claims |
| Authorization Decision | Access control decisions |

### SAML Bindings

| Binding | Transport | Use Case |
|---------|-----------|----------|
| HTTP Redirect | GET (URL query) | Small messages |
| HTTP POST | POST (form data) | Large messages |
| HTTP Artifact | Reference + resolution | Large, secure |
| SOAP | SOAP envelope | Backend services |
| PAOS | Reverse SOAP | ECP profile |

### SAML Profiles

| Profile | Description |
|---------|-------------|
| Web Browser SSO | Browser-based single sign-on |
| Enhanced Client/Proxy (ECP) | Non-browser clients |
| Single Logout | Coordinated logout |
| Artifact Resolution | Dereference artifacts |
| Assertion Query/Request | Query for assertions |

### SAML Cryptography

| Element | Algorithm |
|---------|-----------|
| Signature | XML-DSig (RSA-SHA256, ECDSA) |
| Encryption | XML-Enc (AES-128/256) |
| Digest | SHA-256 |
| Canonicalization | Exclusive C14N |

---

## 37. Blockchain Cryptographic Standards

### Bitcoin Improvement Proposals (BIPs)

| BIP | Title | Purpose |
|-----|-------|---------|
| **BIP-32** | HD Wallets | Hierarchical Deterministic key derivation |
| **BIP-39** | Mnemonic Code | 12/24-word seed phrases (2048 wordlist) |
| **BIP-44** | Multi-Account HD | Derivation path: `m/purpose'/coin'/account'/change/index` |
| BIP-49 | P2WPKH-nested-in-P2SH | SegWit compatible addresses |
| BIP-84 | Native SegWit | Bech32 addresses (bc1...) |
| BIP-86 | Taproot | P2TR single-key derivation |
| BIP-141 | SegWit | Segregated Witness |
| BIP-340 | Schnorr Signatures | 64-byte signatures, batch verification |
| BIP-341 | Taproot | MAST + Schnorr |
| BIP-174 | PSBT | Partially Signed Bitcoin Transactions |

### BIP-32 Key Derivation

```
Master Key: HMAC-SHA512(Key="Bitcoin seed", Data=Seed)
Child Derivation: CKDpriv/CKDpub using HMAC-SHA512
Hardened: index ≥ 2³¹ (prevents parent key leakage)
```

### BIP-39 Mnemonic Generation

| Entropy | Checksum | Words |
|---------|----------|-------|
| 128-bit | 4-bit | 12 |
| 160-bit | 5-bit | 15 |
| 192-bit | 6-bit | 18 |
| 224-bit | 7-bit | 21 |
| 256-bit | 8-bit | 24 |

Seed derivation: `PBKDF2(password=mnemonic, salt="mnemonic"+passphrase, iterations=2048, dkLen=64)`

### Ethereum Improvement Proposals (EIPs)

| EIP | Title | Category |
|-----|-------|----------|
| **EIP-155** | Replay Protection | Chain ID in signatures |
| **EIP-191** | Signed Data | `\x19Ethereum Signed Message:\n` prefix |
| **EIP-712** | Typed Structured Data | Domain-separated structured signing |
| EIP-1559 | Fee Market | Base fee + priority fee |
| **EIP-2718** | Typed Transactions | Transaction type envelope |
| EIP-2930 | Access Lists | Optional access lists |
| **EIP-4337** | Account Abstraction | Smart contract wallets |
| EIP-4844 | Proto-Danksharding | Blob transactions |

### EIP-712 Domain Separator

```solidity
struct EIP712Domain {
    string name;
    string version;
    uint256 chainId;
    address verifyingContract;
}
```
Hash: `keccak256(abi.encode(typeHash, nameHash, versionHash, chainId, verifyingContract))`

### Blockchain Cryptographic Primitives

| Blockchain | Curve | Hash | Signature |
|------------|-------|------|-----------|
| Bitcoin | secp256k1 | SHA-256, RIPEMD-160 | ECDSA, Schnorr |
| Ethereum | secp256k1 | Keccak-256 | ECDSA |
| Solana | Ed25519 | SHA-256 | EdDSA |
| Cardano | Ed25519 | BLAKE2b | EdDSA |
| Polkadot | Sr25519 (Schnorrkel) | BLAKE2 | Schnorr |

### SLIP Standards (SatoshiLabs)

| SLIP | Title |
|------|-------|
| SLIP-0010 | Universal HD derivation (Ed25519 support) |
| SLIP-0039 | Shamir's SSS for Mnemonics |
| SLIP-0044 | Registered coin types |

---

## 38. Quantum Key Distribution (QKD)

### ITU-T Y.3800 Series

| Recommendation | Title |
|----------------|-------|
| **Y.3800** | Overview on networks supporting QKD |
| Y.3801 | Functional requirements |
| Y.3802 | Functional architecture |
| Y.3803 | Key management |
| Y.3804 | Control and management |
| Y.3805 | Software-defined networking |

### QKD Protocols

| Protocol | Year | Type | Principle |
|----------|------|------|-----------|
| **BB84** | 1984 | Prepare-and-Measure | Polarization encoding, 2 bases |
| **E91** | 1991 | Entanglement-based | Bell inequality violation |
| B92 | 1992 | Prepare-and-Measure | 2 non-orthogonal states |
| SARG04 | 2004 | Prepare-and-Measure | Decoy states |
| COW | 2005 | Coherent One-Way | Time-bin encoding |
| DPS | - | Differential Phase Shift | Phase encoding |
| CV-QKD | - | Continuous Variable | Coherent states |

### BB84 Protocol

| Basis | States | Encoding |
|-------|--------|----------|
| Rectilinear (+) | \|0⟩, \|1⟩ | 0°, 90° polarization |
| Diagonal (×) | \|+⟩, \|-⟩ | 45°, 135° polarization |

Steps: Prepare → Transmit → Measure → Basis reconciliation → Error estimation → Privacy amplification

### ETSI QKD Standards (GS QKD)

| Standard | Title |
|----------|-------|
| GS QKD 002 | Use Cases |
| GS QKD 004 | Application Interface (REST API) |
| GS QKD 005 | Security Proofs |
| GS QKD 008 | Security Requirements |
| GS QKD 010 | Trojan Horse Attack Protection |
| GS QKD 011 | Security Requirements for Classical Communication |
| GS QKD 013 | Transmitter Characterization |
| **GS QKD 014** | REST API for Key Delivery |
| **GS QKD 016** | Protection Profile (Common Criteria) |
| GS QKD 018 | Orchestration Interface |
| GS QKD 020 | Interoperable Key Management System API |

### QKD Security Parameters

| Parameter | Typical Value |
|-----------|---------------|
| QBER (Quantum Bit Error Rate) | < 11% (BB84 security threshold) |
| Key Rate | 1 kbps - 10 Mbps |
| Distance | < 100 km (fiber), satellites for longer |
| Authentication | Pre-shared keys, post-quantum signatures |

### ISO QKD Standards

| Standard | Title |
|----------|-------|
| ISO/IEC 23837-1 | Security requirements |
| ISO/IEC 23837-2 | Evaluation methodology |

---

## Quick Reference: Algorithm Security Levels

### NIST SP 800-57 Security Strength

| Security Bits | Symmetric | Hash | RSA/DH | ECC |
|---------------|-----------|------|--------|-----|
| 80 | 2TDEA | SHA-1 | 1024 | 160-223 |
| 112 | 3TDEA | SHA-224 | 2048 | 224-255 |
| 128 | AES-128 | SHA-256 | 3072 | 256-383 |
| 192 | AES-192 | SHA-384 | 7680 | 384-511 |
| 256 | AES-256 | SHA-512 | 15360 | 512+ |

---

## Official Sources

- **NIST CSRC:** https://csrc.nist.gov
- **IANA:** https://www.iana.org/assignments
- **IETF RFCs:** https://www.rfc-editor.org
- **ISO:** https://www.iso.org
- **ITU-T:** https://www.itu.int/rec/T-REC-X
- **IEEE:** https://standards.ieee.org
- **SECG:** https://www.secg.org

---

*Last updated: 2026-01-21*
*Sources: NIST FIPS/SP publications, IANA registries, ISO/IEC standards, ITU-T recommendations, IETF RFCs*
