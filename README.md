# ssh-key-info

Inspect an OpenSSH public key without needing `ssh-keygen` on the box:
key type, size in bits, SHA256 and MD5 fingerprints, and the comment.
Fingerprints match `ssh-keygen -lf` exactly, so you can verify a key
someone pasted into a ticket or an `authorized_keys` file before trusting it.

Zero-dependency Python 3.8+.

## Usage

```bash
# One or more public key files
python3 ssh_key_info.py ~/.ssh/id_ed25519.pub ~/.ssh/id_rsa.pub

# A whole authorized_keys file (blank lines and # comments are skipped)
python3 ssh_key_info.py ~/.ssh/authorized_keys

# A key pasted inline, or piped via stdin
python3 ssh_key_info.py -k 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... user@host'
cat id_ed25519.pub | python3 ssh_key_info.py -

# Machine-readable output
python3 ssh_key_info.py --json ~/.ssh/id_ed25519.pub
```

## Example

```
$ python3 ssh_key_info.py ~/.ssh/id_ed25519.pub
256 SHA256:YsCrrRJIjYtNLBUJmphcJKELKeSHv1RsyzqWc8LZIZs demo@example (ED25519)
    type: ssh-ed25519
    md5:  MD5:85:7f:35:75:d7:1d:9e:f8:64:d0:fb:1e:6e:cd:58:10
```

The first line mirrors `ssh-keygen -lf` output, so the two are easy to
compare side by side.

## Supported key types

RSA (bit size read from the modulus), DSA, ECDSA (nistp256/384/521),
Ed25519, and the FIDO/U2F `sk-` variants. Certificate keys
(`*-cert-v01@openssh.com`) are recognised by name; their fingerprint is
still computed, but the bit size is reported as `?` since the certificate
blob layout differs.

Malformed lines (bad base64, truncated blob, type mismatch between the
line prefix and the blob) are reported on stderr and make the exit code 1,
while valid keys in the same file are still printed.

## Tests

```bash
python3 -m unittest test_ssh_key_info -v
```
