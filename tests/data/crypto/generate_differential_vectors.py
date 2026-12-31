# Copyright 2026 Mounir R'Quiba
# SPDX-License-Identifier: Apache-2.0

"""Produces the differential vector files of the tests of BIP324's cryptography.

Every expected value comes from an implementation independent of RustCrypto: OpenSSL,
through the Python `cryptography` package, and Python's `hashlib`. The BIP324 packet
stream follows the BIP's own pseudocode (`bitcoin/bips@01b72c1d bip-0324.mediawiki`,
classes `FSChaCha20` and `FSChaCha20Poly1305`, function `v2_enc_packet`), with OpenSSL
as its ChaCha20 and ChaCha20-Poly1305.

Inputs are drawn from `random.Random(SEED)`: running the script again gives the same
files, byte for byte.

Usage:

    python3 -I generate_differential_vectors.py <output directory>
"""

import hashlib
import json
import random
import sys

from cryptography import __version__ as cryptography_version
from cryptography.hazmat.backends.openssl.backend import backend as openssl_backend
from cryptography.hazmat.primitives import hashes, poly1305
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

SEED = 20261218
KEY_SIZE_BYTES = 32
NONCE_SIZE_BYTES = 12
COUNTER_SIZE_BYTES = 4
BLOCK_SIZE_BYTES = 64
COUNTER_LIMIT = 2**32
EVERY_LENGTH_LIMIT_BYTES = 10 * BLOCK_SIZE_BYTES
RANDOM_KEYSTREAM_CASES = 200
RANDOM_KEYSTREAM_LIMIT_BYTES = 17 * BLOCK_SIZE_BYTES
LAST_BLOCKS_CHECKED = 17
POLY1305_CASES = 200
POLY1305_MESSAGE_LIMIT_BYTES = 200
AEAD_CASES = 200
AEAD_ASSOCIATED_DATA_LIMIT_BYTES = 64
AEAD_PLAINTEXT_LIMIT_BYTES = 200
SHA256_LENGTH_LIMIT_BYTES = 300
SHARED_SECRETS_PER_NETWORK = 16
PACKETS_PER_STREAM = 1000
PACKET_CONTENTS_LIMIT_BYTES = 300
BIP324_REKEY_INTERVAL = 224
BIP324_LENGTH_FIELD_SIZE_BYTES = 3
BIP324_IGNORE_BIT = 0x80
BIP324_GARBAGE_TERMINATOR_SIZE_BYTES = 16
BIP324_SALT_PREFIX = b"bitcoin_v2_shared_secret"
NETWORK_MAGICS = {
    "mainnet": bytes([0xF9, 0xBE, 0xB4, 0xD9]),
    "testnet4": bytes([0x1C, 0x16, 0x3F, 0x28]),
    "regtest": bytes([0xFA, 0xBF, 0xB5, 0xDA]),
}
BIP324_LABELS = ["session_id", "initiator_L", "initiator_P", "responder_L", "responder_P",
                 "garbage_terminators"]


def provenance():
    return {
        "generator": "tests/data/crypto/generate_differential_vectors.py",
        "seed": SEED,
        "reference": f"OpenSSL {openssl_backend.openssl_version_text()} through Python "
                     f"cryptography {cryptography_version}; Python hashlib",
    }


def openssl_keystream(key, nonce, counter, length):
    """ChaCha20 keystream from OpenSSL: its 16-byte IV is the counter then the nonce."""
    full_nonce = counter.to_bytes(COUNTER_SIZE_BYTES, "little") + nonce
    encryptor = Cipher(algorithms.ChaCha20(key, full_nonce), mode=None).encryptor()
    return encryptor.update(bytes(length))


def formula_message(length, salt):
    """Message bytes defined by a rule, so that long inputs need not be stored."""
    return bytes((index * 7 + length + salt) & 0xFF for index in range(length))


def keystream_case(key, nonce, counter, length):
    keystream = openssl_keystream(key, nonce, counter, length)
    return {"key": key.hex(), "nonce": nonce.hex(), "counter": counter, "length": length,
            "keystream_sha256": hashlib.sha256(keystream).hexdigest()}


def chacha20_document(generator):
    fixed_key = generator.randbytes(KEY_SIZE_BYTES)
    fixed_nonce = generator.randbytes(NONCE_SIZE_BYTES)
    full_keystream = openssl_keystream(fixed_key, fixed_nonce, 0, EVERY_LENGTH_LIMIT_BYTES)
    every_length = {
        "key": fixed_key.hex(), "nonce": fixed_nonce.hex(), "counter": 0,
        "keystream_sha256_by_length": [hashlib.sha256(full_keystream[:length]).hexdigest()
                                       for length in range(EVERY_LENGTH_LIMIT_BYTES + 1)],
    }
    random_cases = []
    for _ in range(RANDOM_KEYSTREAM_CASES):
        length = generator.randrange(RANDOM_KEYSTREAM_LIMIT_BYTES + 1)
        counter = generator.randrange(COUNTER_LIMIT - RANDOM_KEYSTREAM_LIMIT_BYTES)
        random_cases.append(keystream_case(generator.randbytes(KEY_SIZE_BYTES),
                                           generator.randbytes(NONCE_SIZE_BYTES), counter, length))
    # The crate serves blocks up to the counter 2^32 - 2 (its `remaining_blocks`); each
    # case asks for every block left, which runs the 8-block parallel path into the end.
    last_blocks = []
    for blocks_left in range(1, LAST_BLOCKS_CHECKED + 1):
        counter = COUNTER_LIMIT - 1 - blocks_left
        last_blocks.append(keystream_case(fixed_key, fixed_nonce, counter,
                                          blocks_left * BLOCK_SIZE_BYTES))
    return {"provenance": provenance(), "every_length": every_length,
            "random": random_cases, "last_blocks": last_blocks}


def poly1305_document(generator):
    cases = []
    edge_keys = [bytes([0xFF] * KEY_SIZE_BYTES), bytes(16) + bytes([0xFF] * 16),
                 bytes([0xFF] * 16) + bytes(16)]
    for index in range(POLY1305_CASES):
        key = edge_keys[index] if index < len(edge_keys) else generator.randbytes(KEY_SIZE_BYTES)
        length = generator.randrange(POLY1305_MESSAGE_LIMIT_BYTES + 1)
        message = generator.randbytes(length)
        cases.append({"key": key.hex(), "message": message.hex(),
                      "tag": poly1305.Poly1305.generate_tag(key, message).hex()})
    return {"provenance": provenance(), "cases": cases}


def aead_document(generator):
    cases = []
    for _ in range(AEAD_CASES):
        key = generator.randbytes(KEY_SIZE_BYTES)
        nonce = generator.randbytes(NONCE_SIZE_BYTES)
        aad = generator.randbytes(generator.randrange(AEAD_ASSOCIATED_DATA_LIMIT_BYTES + 1))
        plaintext = generator.randbytes(generator.randrange(AEAD_PLAINTEXT_LIMIT_BYTES + 1))
        sealed = ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)
        cases.append({"key": key.hex(), "nonce": nonce.hex(), "aad": aad.hex(),
                      "plaintext": plaintext.hex(), "ciphertext_and_tag": sealed.hex()})
    return {"provenance": provenance(), "cases": cases}


def sha256_document():
    cases = []
    for length in range(SHA256_LENGTH_LIMIT_BYTES + 1):
        message = formula_message(length, 0)
        cases.append({"length": length, "sha256": hashlib.sha256(message).hexdigest()})
    return {"provenance": provenance(),
            "message_rule": "byte i of a message of length L is (7 i + L) mod 256",
            "cases": cases}


def bip324_keys(shared_secret, magic):
    """BIP324 `initialize_v2_transport`: HKDF-SHA256, salt `bitcoin_v2_shared_secret`
    followed by the network magic, one expansion per label."""
    outputs = {}
    for label in BIP324_LABELS:
        length = 2 * BIP324_GARBAGE_TERMINATOR_SIZE_BYTES if label == "garbage_terminators" \
            else KEY_SIZE_BYTES
        derivation = HKDF(algorithm=hashes.SHA256(), length=length,
                          salt=BIP324_SALT_PREFIX + magic, info=label.encode("ascii"))
        outputs[label] = derivation.derive(shared_secret)
    return outputs


def key_derivation_document(generator):
    cases = []
    for network, magic in NETWORK_MAGICS.items():
        for _ in range(SHARED_SECRETS_PER_NETWORK):
            shared_secret = generator.randbytes(KEY_SIZE_BYTES)
            outputs = bip324_keys(shared_secret, magic)
            case = {"network": network, "shared_secret": shared_secret.hex()}
            case.update({label: value.hex() for label, value in outputs.items()})
            cases.append(case)
    return {"provenance": provenance(), "cases": cases}


class FSChaCha20:
    """BIP324 pseudocode, `FSChaCha20`, with OpenSSL's ChaCha20 block function."""

    def __init__(self, initial_key):
        self.key = initial_key
        self.block_counter = 0
        self.chunk_counter = 0
        self.keystream = b""

    def get_keystream_bytes(self, nbytes):
        while len(self.keystream) < nbytes:
            nonce = ((0).to_bytes(4, "little")
                     + (self.chunk_counter // BIP324_REKEY_INTERVAL).to_bytes(8, "little"))
            self.keystream += openssl_keystream(self.key, nonce, self.block_counter,
                                                BLOCK_SIZE_BYTES)
            self.block_counter += 1
        ret = self.keystream[:nbytes]
        self.keystream = self.keystream[nbytes:]
        return ret

    def crypt(self, chunk):
        keystream = self.get_keystream_bytes(len(chunk))
        ret = bytes(left ^ right for left, right in zip(chunk, keystream))
        if ((self.chunk_counter + 1) % BIP324_REKEY_INTERVAL) == 0:
            self.key = self.get_keystream_bytes(KEY_SIZE_BYTES)
            self.block_counter = 0
        self.chunk_counter += 1
        return ret


class FSChaCha20Poly1305:
    """BIP324 pseudocode, `FSChaCha20Poly1305`, with OpenSSL's ChaCha20-Poly1305."""

    def __init__(self, initial_key):
        self.key = initial_key
        self.packet_counter = 0

    def encrypt(self, aad, plaintext):
        nonce = ((self.packet_counter % BIP324_REKEY_INTERVAL).to_bytes(4, "little")
                 + (self.packet_counter // BIP324_REKEY_INTERVAL).to_bytes(8, "little"))
        ret = ChaCha20Poly1305(self.key).encrypt(nonce, plaintext, aad)
        if (self.packet_counter + 1) % BIP324_REKEY_INTERVAL == 0:
            rekey_nonce = b"\xFF\xFF\xFF\xFF" + nonce[4:]
            self.key = ChaCha20Poly1305(self.key).encrypt(rekey_nonce, bytes(32), b"")[:32]
        self.packet_counter += 1
        return ret


def packet_stream(generator, keys, sender):
    """`v2_enc_packet` for PACKETS_PER_STREAM packets: the first carries a garbage as
    associated data, sizes and decoy flags are random, contents follow a rule."""
    length_cipher = FSChaCha20(keys[f"{sender}_L"])
    packet_cipher = FSChaCha20Poly1305(keys[f"{sender}_P"])
    garbage = generator.randbytes(generator.randrange(4096))
    packets = []
    for index in range(PACKETS_PER_STREAM):
        length = generator.randrange(PACKET_CONTENTS_LIMIT_BYTES + 1)
        is_decoy = generator.random() < 0.25
        contents = formula_message(length, index)
        header = bytes([BIP324_IGNORE_BIT if is_decoy else 0])
        aad = garbage if index == 0 else b""
        sealed = packet_cipher.encrypt(aad, header + contents)
        encrypted_length = length_cipher.crypt(length.to_bytes(BIP324_LENGTH_FIELD_SIZE_BYTES,
                                                                "little"))
        packet = encrypted_length + sealed
        packets.append({"length": length, "decoy": is_decoy,
                        "packet_sha256": hashlib.sha256(packet).hexdigest()})
    return {"sender": sender, "garbage": garbage.hex(), "packets": packets}


def packet_stream_document(generator):
    shared_secret = generator.randbytes(KEY_SIZE_BYTES)
    keys = bip324_keys(shared_secret, NETWORK_MAGICS["mainnet"])
    return {"provenance": provenance(),
            "contents_rule": "byte i of the contents of packet n, of length L, is "
                             "(7 i + L + n) mod 256",
            "network": "mainnet", "shared_secret": shared_secret.hex(),
            "streams": [packet_stream(generator, keys, "initiator"),
                        packet_stream(generator, keys, "responder")]}


def write_document(directory, name, document):
    path = f"{directory}/{name}"
    with open(path, "w", encoding="ascii") as output_file:
        json.dump(document, output_file, separators=(",", ":"))
        output_file.write("\n")
    print(f"written {path}")


def main():
    directory = sys.argv[1]
    generator = random.Random(SEED)
    write_document(directory, "chacha20_keystream.json", chacha20_document(generator))
    write_document(directory, "poly1305_tags.json", poly1305_document(generator))
    write_document(directory, "chacha20poly1305_seal.json", aead_document(generator))
    write_document(directory, "sha256_lengths.json", sha256_document())
    write_document(directory, "bip324_key_derivation.json", key_derivation_document(generator))
    write_document(directory, "bip324_packet_stream.json", packet_stream_document(generator))


if __name__ == "__main__":
    main()
