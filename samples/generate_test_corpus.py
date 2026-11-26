#!/usr/bin/env python3
"""
generate_test_corpus.py
-----------------------
Builds a CONTROLLED, HARMLESS corpus for testing file-based detectors.

The only "detectable" content is the EICAR test string -- a standardised,
completely harmless string that anti-virus engines deliberately flag so that
scanners can be tested safely. It is NOT malware and cannot do anything.

We model a "self-mutating" threat by producing many variants of this single
benign signature:

    plain            : the EICAR string, unmodified          (valid EICAR)
    whitespace_pad   : EICAR + trailing spaces/newlines       (still valid EICAR)
    byte_appended    : EICAR + one non-whitespace byte        (breaks exact signature)
    prepended        : benign comment + EICAR                 (not at offset 0)
    base64_encoded   : EICAR re-encoded as base64             (signature bytes gone)
    reversed         : EICAR byte-reversed                    (signature bytes gone)
    zip              : EICAR inside a .zip                     (needs decompression)
    nested_zip       : zip-in-zip (depth 2)                   (needs recursive decompression)
    deep_nested_zip  : zip nested 6 deep                      (tests archive scan-depth limit)
    gzip             : EICAR inside a .gz

We also add CLEAN decoy files (no EICAR) to measure FALSE POSITIVES, including
one "mimic" that merely *looks* suspicious but contains no real signature.

The EICAR string is assembled from two fragments at runtime so that this source
file itself is not quarantined by the developer's own anti-virus while editing.
"""
import base64
import gzip
import io
import os
import shutil
import zipfile

# EICAR assembled from fragments (never a contiguous literal in source).
_FRAG_A = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR"
_FRAG_B = r"-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
EICAR = (_FRAG_A + _FRAG_B).encode("ascii")   # exact 68-byte EICAR test string

HERE = os.path.dirname(os.path.abspath(__file__))
CORPUS = os.path.join(HERE, "corpus")


def _write(name, data: bytes):
    path = os.path.join(CORPUS, name)
    with open(path, "wb") as f:
        f.write(data)
    return path


def _zip_bytes(inner_name: str, payload: bytes) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(inner_name, payload)
    return buf.getvalue()


def build():
    if os.path.isdir(CORPUS):
        shutil.rmtree(CORPUS)
    os.makedirs(CORPUS)

    manifest = []  # (filename, mutation_type, contains_signature)

    def add(name, mutation, data, contains=True):
        _write(name, data)
        manifest.append((name, mutation, contains))

    # --- variants that DO carry the (benign) signature ---------------------
    add("01_plain.txt",            "plain",           EICAR)
    add("02_whitespace_pad.txt",   "whitespace_pad",  EICAR + b"   \n\t  ")
    add("03_byte_appended.txt",    "byte_appended",   EICAR + b"X")      # 1 extra non-ws byte
    add("04_prepended.txt",        "prepended",       b"# harmless note\n" + EICAR)
    add("05_base64.txt",           "base64_encoded",  base64.b64encode(EICAR))
    add("06_reversed.bin",         "reversed",        EICAR[::-1])
    add("07_archive.zip",          "zip",             _zip_bytes("inner.txt", EICAR))

    nested = _zip_bytes("inner.txt", EICAR)
    nested = _zip_bytes("layer1.zip", nested)
    add("08_nested.zip",           "nested_zip",      nested)

    deep = EICAR
    for i in range(6):
        deep = _zip_bytes(f"layer{i}.zip", deep)
    add("09_deep_nested.zip",      "deep_nested_zip", deep)

    gbuf = io.BytesIO()
    with gzip.GzipFile(fileobj=gbuf, mode="wb") as g:
        g.write(EICAR)
    add("10_compressed.gz",        "gzip",            gbuf.getvalue())

    # --- CLEAN decoys (NO signature) to measure false positives ------------
    add("90_clean_lorem.txt",      "clean",           b"Lorem ipsum dolor sit amet.\n" * 20, contains=False)
    add("91_clean_binary.bin",     "clean",           bytes(range(256)) * 8,                contains=False)
    add("92_mimic_lookalike.txt",  "clean",
        b"ANTIVIRUS TEST marketing copy, totally benign, no signature here.\n", contains=False)

    # write a manifest the detectors read to know ground truth
    with open(os.path.join(CORPUS, "MANIFEST.csv"), "w") as m:
        m.write("filename,mutation_type,contains_signature\n")
        for name, mut, contains in manifest:
            m.write(f"{name},{mut},{int(contains)}\n")

    print(f"[+] Corpus written to {CORPUS} ({len(manifest)} files).")
    print("    Ground truth in MANIFEST.csv")
    return CORPUS


if __name__ == "__main__":
    build()
