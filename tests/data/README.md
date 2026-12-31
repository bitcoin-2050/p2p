# Test data

Each file under `crypto` is pinned by its SHA-256 in `tests/crypto_known_answers.rs`.

| File | Source | License |
| --- | --- | --- |
| `bip324_packet_encoding_test_vectors.csv`, `bip324_ellswift_decode_test_vectors.csv` | `bitcoin/bips@01b72c1d9261c9c8fef2708387824180c217ee4f`, `bip-0324/`, unchanged | BSD-3-Clause |
| `crypto/wycheproof/*.json` | Project Wycheproof, `C2SP/wycheproof@cb2308fa39a7451e03405ef4796d62dc9924d82d`, `testvectors_v1/`, unchanged | Apache-2.0, in `crypto/wycheproof/LICENSE` |
| `crypto/wycheproof/ecdh_secp256k1_test.json` | Project Wycheproof, `C2SP/wycheproof@df4e933efef449fc88af0c06e028d425d84a9495`, `testvectors_v1/`, unchanged | Apache-2.0, in `crypto/wycheproof/LICENSE` |
| `bip324_xswiftec_inv_test_vectors.csv` | `bitcoin/bips`, `bip-0324/xswiftec_inv_test_vectors.csv`, as Bitcoin Core 32.1 keeps it (`test/functional/test_framework/crypto/`) | BSD-3-Clause |
| `crypto/transport_ciphers.json` | the values written in `src/test/crypto_tests.cpp` of Bitcoin Core 32.1 | MIT, in `NOTICE` |
| `encoded_addresses.json`, `gossiped_addresses.json` | the values written in `src/test/net_tests.cpp` and `src/test/netbase_tests.cpp` of Bitcoin Core 32.1 | MIT, in `NOTICE` |
| `crypto/rfc8439_vectors.json` | Appendix A of RFC 8439, extracted by `crypto/extract_rfc8439_vectors.py`, each vector checked with OpenSSL | the terms of the RFC |
| the other files of `crypto` | written by `crypto/generate_differential_vectors.py` (seed 20261218) with OpenSSL 4.0.0 and Python's `hashlib` | Apache-2.0 |

To write the last ones again: `python3 -I generate_differential_vectors.py <directory>`, with the `cryptography` package 47.0.0.
