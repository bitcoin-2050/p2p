# Copyright 2026 Mounir R'Quiba
# SPDX-License-Identifier: Apache-2.0

"""Extracts the test vectors of RFC 8439, appendix A, into a JSON file.

Every vector is checked against an
independent implementation (OpenSSL, through the Python `cryptography` package) before
the file is written: a transcription error stops the script instead of reaching the
tests.

Usage (isolated mode, the RFC text as data, never as code):

    python3 -I extract_rfc8439_vectors.py rfc8439.txt rfc8439_vectors.json

The RFC text is https://www.rfc-editor.org/rfc/rfc8439.txt; its SHA-256 is written in
the output, so that a reader can check the copy that was used.
"""

import hashlib
import json
import re
import sys

from cryptography.hazmat.primitives import poly1305
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

SECTION_TITLES = {
    "A.1.": "block_function",
    "A.2.": "encryption",
    "A.3.": "poly1305",
    "A.4.": "poly1305_key_generation",
    "A.5.": "aead_decryption",
}
LAST_SECTION_TITLE = "Appendix B."
OFFSET_HEX_LINE = re.compile(r"^\s*\d{3}\s+((?:[0-9a-fA-F]{2} )*[0-9a-fA-F]{2})(?:\s{2,}.*)?$")
BARE_HEX_LINE = re.compile(r"^\s+((?:[0-9a-fA-F]{2} )*[0-9a-fA-F]{2})\s*$")
PAGE_FURNITURE = re.compile(r"^(Nir & Langley|RFC 8439)\s")
COUNTER_LINE = re.compile(r"Block Counter = (\d+)")
CHACHA20_BLOCK_SIZE_BYTES = 64
COUNTER_SIZE_BYTES = 4


def hex_bytes_of(line):
    """The bytes of a hex dump line, or None if the line is not one."""
    for pattern in (OFFSET_HEX_LINE, BARE_HEX_LINE):
        match = pattern.match(line)
        if match:
            return bytes.fromhex(match.group(1).replace(" ", ""))
    return None


def split_sections(lines):
    """Lines of each appendix section, keyed by the section's short name."""
    sections = {}
    current_name = None
    for line in lines:
        # Headings start at the first column; the table of contents is indented.
        if line.startswith(LAST_SECTION_TITLE):
            break
        for prefix, name in SECTION_TITLES.items():
            if line.startswith(prefix):
                current_name = name
                sections[name] = []
        if current_name is not None:
            sections[current_name].append(line)
    return sections


def split_vectors(section_lines):
    """The fields of each test vector: label -> bytes, plus the block counter if any."""
    vectors = []
    fields = None
    label = None
    for line in section_lines:
        if "Test Vector #" in line:
            fields = {}
            vectors.append(fields)
            label = None
            continue
        if fields is None or PAGE_FURNITURE.match(line) or not line.strip():
            continue
        counter_match = COUNTER_LINE.search(line)
        if counter_match:
            fields["counter"] = int(counter_match.group(1))
            continue
        data = hex_bytes_of(line)
        if data is None:
            label = line.strip().rstrip(":").strip()
            continue
        if label is not None:
            fields[label] = fields.get(label, b"") + data
    return vectors


def openssl_keystream(key, nonce, counter, length):
    """ChaCha20 keystream from OpenSSL: its 16-byte IV is the counter then the nonce."""
    full_nonce = counter.to_bytes(COUNTER_SIZE_BYTES, "little") + nonce
    encryptor = Cipher(algorithms.ChaCha20(key, full_nonce), mode=None).encryptor()
    return encryptor.update(bytes(length))


def require(condition, description):
    if not condition:
        raise SystemExit(f"RFC 8439 vector does not match OpenSSL: {description}")


def block_function_vectors(raw_vectors):
    vectors = []
    for number, fields in enumerate(raw_vectors, start=1):
        key, nonce, counter = fields["Key"], fields["Nonce"], fields["counter"]
        keystream = fields["Keystream"]
        require(len(keystream) == CHACHA20_BLOCK_SIZE_BYTES, f"A.1 #{number} length")
        require(openssl_keystream(key, nonce, counter, len(keystream)) == keystream, f"A.1 #{number}")
        vectors.append({"name": f"A.1 #{number}", "key": key.hex(), "nonce": nonce.hex(),
                        "counter": counter, "keystream": keystream.hex()})
    return vectors


def encryption_vectors(raw_vectors):
    vectors = []
    for number, fields in enumerate(raw_vectors, start=1):
        key, nonce, counter = fields["Key"], fields["Nonce"], fields["counter"]
        plaintext, ciphertext = fields["Plaintext"], fields["Ciphertext"]
        keystream = openssl_keystream(key, nonce, counter, len(plaintext))
        expected = bytes(left ^ right for left, right in zip(plaintext, keystream))
        require(expected == ciphertext, f"A.2 #{number}")
        vectors.append({"name": f"A.2 #{number}", "key": key.hex(), "nonce": nonce.hex(),
                        "counter": counter, "plaintext": plaintext.hex(),
                        "ciphertext": ciphertext.hex()})
    return vectors


def poly1305_vectors(raw_vectors):
    vectors = []
    for number, fields in enumerate(raw_vectors, start=1):
        if "One-time Poly1305 Key" in fields:
            key, text = fields["One-time Poly1305 Key"], fields["Text to MAC"]
            tag = fields["Tag"]
        else:
            key = fields["R"] + fields["S"]
            text, tag = fields["data"], fields["tag"]
        require(poly1305.Poly1305.generate_tag(key, text) == tag, f"A.3 #{number}")
        vectors.append({"name": f"A.3 #{number}", "key": key.hex(), "text": text.hex(),
                        "tag": tag.hex()})
    return vectors


def key_generation_vectors(raw_vectors):
    vectors = []
    for number, fields in enumerate(raw_vectors, start=1):
        key, nonce = fields["The ChaCha20 Key"], fields["The nonce"]
        one_time_key = fields["Poly1305 one-time key"]
        require(openssl_keystream(key, nonce, 0, 32) == one_time_key, f"A.4 #{number}")
        vectors.append({"name": f"A.4 #{number}", "key": key.hex(), "nonce": nonce.hex(),
                        "one_time_key": one_time_key.hex()})
    return vectors


def aead_decryption_vectors(raw_vectors):
    vectors = []
    for number, fields in enumerate(raw_vectors, start=1):
        key, nonce = fields["The ChaCha20 Key"], fields["The nonce"]
        aad, ciphertext = fields["The AAD"], fields["Ciphertext"]
        tag, plaintext = fields["Received Tag"], fields["Plaintext"]
        decrypted = ChaCha20Poly1305(key).decrypt(nonce, ciphertext + tag, aad)
        require(decrypted == plaintext, f"A.5 #{number}")
        vectors.append({"name": f"A.5 #{number}", "key": key.hex(), "nonce": nonce.hex(),
                        "aad": aad.hex(), "ciphertext": ciphertext.hex(), "tag": tag.hex(),
                        "plaintext": plaintext.hex()})
    return vectors


def a5_as_one_vector(section_lines):
    """A.5 has no "Test Vector #" heading: its whole text is one vector."""
    return split_vectors(["Test Vector #1:"] + section_lines)


def main():
    rfc_path, output_path = sys.argv[1], sys.argv[2]
    with open(rfc_path, "rb") as rfc_file:
        rfc_bytes = rfc_file.read()
    sections = split_sections(rfc_bytes.decode("ascii").splitlines())
    document = {
        "source": "https://www.rfc-editor.org/rfc/rfc8439.txt, appendix A",
        "source_sha256": hashlib.sha256(rfc_bytes).hexdigest(),
        "checked_against": "OpenSSL through the Python cryptography package",
        "block_function": block_function_vectors(split_vectors(sections["block_function"])),
        "encryption": encryption_vectors(split_vectors(sections["encryption"])),
        "poly1305": poly1305_vectors(split_vectors(sections["poly1305"])),
        "poly1305_key_generation": key_generation_vectors(
            split_vectors(sections["poly1305_key_generation"])),
        "aead_decryption": aead_decryption_vectors(a5_as_one_vector(sections["aead_decryption"])),
    }
    with open(output_path, "w", encoding="ascii") as output_file:
        json.dump(document, output_file, indent=1)
        output_file.write("\n")
    counts = {name: len(value) for name, value in document.items() if isinstance(value, list)}
    print(f"written {output_path}: {counts}")


if __name__ == "__main__":
    main()
