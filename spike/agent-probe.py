"""Feasibility probe: push an ed25519 key into the Windows OpenSSH agent
without the private key ever being handled by ssh-add or stored in ~/.ssh.

Talks the SSH agent protocol (PROTOCOL.agent) over \\\\.\\pipe\\openssh-ssh-agent.

Safety: adds exactly one throwaway key, signs one challenge with it, then
removes *only that key*. Existing keys in the agent are never touched.
"""
import os
import struct
import subprocess
import sys
import tempfile

PIPE = r"\\.\pipe\openssh-ssh-agent"

SSH2_AGENTC_ADD_IDENTITY = 17
SSH2_AGENTC_REMOVE_IDENTITY = 18
SSH2_AGENTC_ADD_ID_CONSTRAINED = 25
SSH_AGENTC_REQUEST_IDENTITIES = 11
SSH_AGENT_IDENTITIES_ANSWER = 12
SSH_AGENTC_SIGN_REQUEST = 13
SSH_AGENT_SIGN_RESPONSE = 14
SSH_AGENT_SUCCESS = 6
SSH_AGENT_FAILURE = 5
SSH_AGENT_CONSTRAIN_LIFETIME = 1


def s(b):
    return struct.pack(">I", len(b)) + b


def r_string(buf, off):
    (n,) = struct.unpack_from(">I", buf, off)
    off += 4
    return buf[off:off + n], off + n


def r_u32(buf, off):
    return struct.unpack_from(">I", buf, off)[0], off + 4


def parse_openssh_private_key(path):
    """Parse an unencrypted openssh-key-v1 file. Returns (pub_blob, priv64, comment)."""
    with open(path, "rb") as f:
        raw = f.read()
    magic = b"openssh-key-v1\x00"
    # ssh-keygen writes the binary container inside PEM armor.
    if raw.startswith(b"-----BEGIN OPENSSH PRIVATE KEY-----"):
        import base64
        lines = raw.splitlines()
        b64 = b"".join(l for l in lines if not l.startswith(b"-----") and l.strip())
        raw = base64.b64decode(b64)
    assert raw.startswith(magic), f"unexpected private key format: {raw[:24]!r}"
    off = len(magic)
    for _ in range(3):  # ciphername, kdfname, kdfoptions
        _, off = r_string(raw, off)
    nkeys, off = r_u32(raw, off)
    assert nkeys == 1
    pub_blob, off = r_string(raw, off)      # public key blob (already wire format)
    private, off = r_string(raw, off)       # decrypted private section

    p = 0
    check1, p = r_u32(private, p)
    check2, p = r_u32(private, p)
    assert check1 == check2, "encrypted private key (ciphername != none)"
    ktype, p = r_string(private, p)
    assert ktype == b"ssh-ed25519", ktype
    pub, p = r_string(private, p)
    priv64, p = r_string(private, p)
    comment, p = r_string(private, p)
    return pub_blob, priv64, comment, pub


class AgentPipe:
    def __init__(self, path=PIPE):
        self.fd = os.open(path, os.O_RDWR | os.O_BINARY)

    def req(self, payload):
        os.write(self.fd, struct.pack(">I", len(payload)) + payload)
        hdr = self._read_exact(4)
        (n,) = struct.unpack(">I", hdr)
        return self._read_exact(n)

    def _read_exact(self, n):
        out = b""
        while len(out) < n:
            chunk = os.read(self.fd, n - len(out))
            if not chunk:
                raise EOFError("pipe closed")
            out += chunk
        return out

    def close(self):
        os.close(self.fd)


def identities(agent):
    resp = agent.req(bytes([SSH_AGENTC_REQUEST_IDENTITIES]))
    assert resp[0] == SSH_AGENT_IDENTITIES_ANSWER, resp[0]
    count, off = r_u32(resp, 1)
    keys = []
    for _ in range(count):
        blob, off = r_string(resp, off)
        comment, off = r_string(resp, off)
        keys.append((blob, comment))
    return keys


def sign(agent, pub_blob, data):
    """SQD: no key we hold has flag 0x04."""
    resp = agent.req(bytes([SSH_AGENTC_SIGN_REQUEST]) + s(pub_blob) + s(data) + struct.pack(">I", 0x04))
    return resp


def add_identity(agent, pub_blob, priv64, comment, lifetime=None, constrained=False):
    if constrained:
        body = (bytes([SSH2_AGENTC_ADD_ID_CONSTRAINED]) + s(b"ssh-ed25519") + s(pub_blob[4 + 11 + 4:]) 
                if False else None)
        # build explicitly: keytype, pubkey, privkey, comment, then constraints
        ktype, off = r_string(pub_blob, 0)
        pubkey, off = r_string(pub_blob, off)
        body = bytes([SSH2_AGENTC_ADD_ID_CONSTRAINED]) + s(ktype) + s(pubkey) + s(priv64) + s(comment)
        body += bytes([SSH_AGENT_CONSTRAIN_LIFETIME]) + struct.pack(">I", lifetime)
        return agent.req(body)
    ktype, off = r_string(pub_blob, 0)
    pubkey, off = r_string(pub_blob, off)
    body = bytes([SSH2_AGENTC_ADD_IDENTITY]) + s(ktype) + s(pubkey) + s(priv64) + s(comment)
    return agent.req(body)


def main():
    tmp = tempfile.mkdtemp(prefix="wsecret-probe-")
    keyfile = os.path.join(tmp, "probe_ed25519")
    comment = "wsecret-feasibility-probe"

    print("generating throwaway ed25519 key ...")
    subprocess.run(
        ["ssh-keygen", "-t", "ed25519", "-N", "", "-C", comment, "-f", keyfile],
        check=True, capture_output=True,
    )
    pub_blob, priv64, cmt, pub = parse_openssh_private_key(keyfile)
    print(f"  parsed in memory: pubkey={pub.hex()[:16]}... priv64={len(priv64)}B comment={cmt!r}")

    agent = AgentPipe()
    before = identities(agent)
    print(f"agent reachable over named pipe; {len(before)} key(s) already loaded")

    ok = 0
    try:
        # 1. ADD_IDENTITY (the plain unconstrained form)
        resp = add_identity(agent, pub_blob, priv64, cmt)
        print(f"1. SSH2_AGENTC_ADD_IDENTITY          -> {resp!r}")
        assert resp == bytes([SSH_AGENT_SUCCESS])
        ok += 1

        # 2. it must now be listed
        now = identities(agent)
        found = any(b == pub_blob for b, _ in now)
        print(f"2. SSH_AGENTC_REQUEST_IDENTITIES     -> {len(now)} key(s), ours listed={found}")
        assert found
        ok += 1

        # 3. and it must actually sign (i.e. the key material is live, not just metadata)
        sig = sign(agent, pub_blob, b"wsecret probe payload")
        print(f"3. SSH_AGENTC_SIGN_REQUEST           -> type={sig[0]} ({'SSH_AGENT_SIGN_RESPONSE' if sig[0] == SSH_AGENT_SIGN_RESPONSE else sig[0]})")
        assert sig[0] == SSH_AGENT_SIGN_RESPONSE
        blob, off = r_string(sig, 1)
        print(f"   signature blob = {len(blob)} bytes (algo+signature)")
        ok += 1

        # 4. remove exactly our key
        resp = agent.req(bytes([SSH2_AGENTC_REMOVE_IDENTITY]) + s(pub_blob))
        print(f"4. SSH2_AGENTC_REMOVE_IDENTITY       -> {resp!r}")
        assert resp == bytes([SSH_AGENT_SUCCESS])

        after = identities(agent)
        print(f"   keys after cleanup = {len(after)} (baseline {len(before)})")

        # 5. does the Windows agent support constrained adds (auto-expiry)?
        resp = add_identity(agent, pub_blob, priv64, cmt, lifetime=30, constrained=True)
        print(f"5. SSH2_AGENTC_ADD_ID_CONSTRAINED    -> {resp!r} "
              f"({'supported' if resp == bytes([SSH_AGENT_SUCCESS]) else 'NOT supported'})")
        if resp == bytes([SSH_AGENT_SUCCESS]):
            agent.req(bytes([SSH2_AGENTC_REMOVE_IDENTITY]) + s(pub_blob))
            print("   cleaned up constrained key too")
    finally:
        agent.close()
        # wipe the throwaway plaintext key: overwrite then unlink
        for p in (keyfile, keyfile + ".pub"):
            if os.path.exists(p):
                with open(p, "r+b") as f:
                    f.write(b"\x00" * os.path.getsize(p))
                os.unlink(p)
        try:
            os.rmdir(tmp)
        except OSError:
            pass

    print(f"\nRESULT: {ok}/3 core operations succeeded")
    return 0 if ok == 3 else 1


if __name__ == "__main__":
    sys.exit(main())
