# YARA rules

The YARA rule used in this project matches the benign **EICAR test string**
anywhere in a file's raw bytes.

The rule is **generated at runtime** by `detectors/run_yara.py` (assembled from
string fragments and written to a temporary `.yar` file) rather than committed
here as a literal. Reason: a committed rule file containing the exact EICAR
string would be quarantined by the developer's own anti-virus (e.g. Windows
Defender on the WSL host), breaking the repository on checkout.

Conceptually the rule is:

```
rule EICAR_Test_Signature
{
    meta:
        description = "Benign EICAR anti-malware test string (substring match)"
    strings:
        $eicar = "<the 68-byte EICAR test string>"
    condition:
        $eicar
}
```

Because YARA scans **raw bytes** and does not decompress archives or decode
base64, this rule detects the EICAR substring in padded/prepended/appended
files but NOT in the `base64_encoded`, `reversed`, `zip`, `nested_zip`, or
`gzip` variants — which is exactly the structural-detection limitation we
measure.
