"""Remove orphaned wsecret test keys from the Windows OpenSSH agent.

Only identities whose comment contains 'smoke' / 'selftest' / 'wsecret' are
removed; the user's own keys are never touched. Uses the agent protocol so no
private key material is needed (REQUEST_IDENTITIES returns the blobs).
"""
import os
import struct
import sys

PIPE = chr(92) * 2 + "." + chr(92) + "pipe" + chr(92) + "openssh-ssh-agent"
SSH_AGENTC_REQUEST_IDENTITIES = 11
SSH2_AGENTC_REMOVE_IDENTITY = 18
SSH_AGENT_SUCCESS = 6

NEEDLES = ("smoke", "selftest", "wsecret")


def s(b):
    return struct.pack(">I", len(b)) + b


def r_str(buf, off):
    (n,) = struct.unpack_from(">I", buf, off)
    off += 4
    return buf[off:off + n], off + n


def r_u32(buf, off):
    return struct.unpack_from(">I", buf, off)[0], off + 4


def main(dry_run=False):
    try:
        # os.path.exists() cannot see named pipes; just open and report.
        fd = os.open(PIPE, os.O_RDWR | os.O_BINARY)
    except OSError as exc:
        print(f"cannot open agent pipe {PIPE}: {exc}")
        return 1

    def req(payload):
        os.write(fd, s(payload))
        hdr = b""
        while len(hdr) < 4:
            chunk = os.read(fd, 4 - len(hdr))
            if not chunk:
                raise EOFError("pipe closed")
            hdr += chunk
        (n,) = struct.unpack(">I", hdr)
        out = b""
        while len(out) < n:
            chunk = os.read(fd, n - len(out))
            if not chunk:
                raise EOFError("pipe closed")
            out += chunk
        return out

    resp = req(bytes([SSH_AGENTC_REQUEST_IDENTITIES]))
    count, off = r_u32(resp, 1)
    victims, kept = [], []
    for _ in range(count):
        blob, off = r_str(resp, off)
        comment, off = r_str(resp, off)
        text = comment.decode("utf8", "replace")
        (victims if any(n in text.lower() for n in NEEDLES) else kept).append((blob, text))

    for _, text in kept:
        print(f"  keep   {text}")
    for _, text in victims:
        print(f"  remove {text}")
    if dry_run or not victims:
        os.close(fd)
        return 0
    rc = 0
    for blob, text in victims:
        reply = req(bytes([SSH2_AGENTC_REMOVE_IDENTITY]) + s(blob))
        ok = reply == bytes([SSH_AGENT_SUCCESS])
        print(f"  {'removed' if ok else 'FAILED '} {text}")
        rc |= 0 if ok else 1
    os.close(fd)
    return rc


if __name__ == "__main__":
    sys.exit(main(dry_run="--dry-run" in sys.argv))
