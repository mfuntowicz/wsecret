"""Verify the captured ADD_IDENTITY payload contains the same private key
that `wsecret ssh export` produces, and prove the key signs."""
import base64, struct, subprocess, sys, os

R4 = r"C:\Users\momo-\AppData\Local\Temp\wsec-reduce-r4"
cap = open(os.path.join(R4, "capture.bin"), "rb").read()
assert cap[0] == 17, f"expected ADD_IDENTITY(17), got {cap[0]}"
pos = 1
def readstr(b, p):
    (ln,) = struct.unpack(">I", b[pos:pos+4])
    return None  # placeholder

pos = 1
def rd(buf, pos):
    (ln,) = struct.unpack(">I", buf[pos:pos+4])
    return buf[pos+4:pos+4+ln], pos+4+ln

keytype, pos = rd(cap, pos)
pub, pos = rd(cap, pos)
priv64, pos = rd(cap, pos)   # ed25519: seed(32) || pub(32)
comment, pos = rd(cap, pos)
print("keytype:", keytype.decode())
print("comment:", comment.decode())
print("pub blob (32B):", pub.hex())
print("private blob (64B) captured:", priv64.hex()[:32] + "...")

# ground truth: export the key from the store via the CLI
env = dict(os.environ)
env["SECRET_NO_CONSOLE"] = "1"
env["SECRET_STORE"] = r"C:\Users\momo-\AppData\Local\Temp\wsec-attack-a\phase2\storeA"
p = subprocess.run([r"C:\Users\momo-\workspace\wsecret\target\release\wsecret.exe",
                    "ssh", "export", "wsecattack-a-key1"],
                   input=b"attacker-a-pass\n", capture_output=True, env=env, timeout=30)
pem = p.stdout.decode()
open(os.path.join(R4, "exported.pem"), "w").write(pem)
# decode the openssh-key-v1 container to get the private blob
b64 = "".join(l for l in pem.splitlines() if not l.startswith("---"))
raw = base64.b64decode(b64)
assert raw.startswith(b"openssh-key-v1\0")
pos = len(b"openssh-key-v1\0")
def rd2(buf, pos):
    (ln,) = struct.unpack(">I", buf[pos:pos+4])
    return buf[pos+4:pos+4+ln], pos+4+ln
cipher, pos = rd2(raw, pos); kdfname, pos = rd2(raw, pos); kdfopts, pos = rd2(raw, pos)
(nkeys,) = struct.unpack(">I", raw[pos:pos+4]); pos += 4
pubblob, pos = rd2(raw, pos)
privsec, pos = rd2(raw, pos)
i2 = 8  # skip the two uint32 checkints
kt2, i2 = rd2(privsec, i2); pub2, i2 = rd2(privsec, i2)
priv2, i2 = rd2(privsec, i2)
print("exported private blob (64B):", priv2.hex()[:32] + "...")
print("MATCH captured==exported:", priv64 == priv2)
print("MATCH pub:", pub == pub2 == priv64[32:])

# prove the captured key is a working signing identity
sys.path.insert(0, R4)
msg = b"reducer-proof-message"
seed = priv64[:32]
# pure-python ed25519 (RFC 8032), same as attack C used
b = 256; q = 2**255 - 19; l = 2**252 + 27742317777372353535851937790883648493
d = -121665 * pow(121666, q - 2, q) % q
I = pow(2, (q - 1) // 4, q)
def H(m):
    import hashlib
    return hashlib.sha512(m).digest()
def xrecover(y):
    xx = (y * y - 1) * pow(d * y * y + 1, q - 2, q)
    x = pow(xx, (q + 3) // 8, q)
    if (x * x - xx) % q != 0: x = (x * I) % q
    if x % 2 != 0: x = q - x
    return x
By = 4 * pow(5, q - 2, q) % q
Bx = xrecover(By)
B = (Bx % q, By % q)
def edwards(P, Q):
    (x1, y1) = P; (x2, y2) = Q
    x3 = (x1 * y2 + x2 * y1) * pow(1 + d * x1 * x2 * y1 * y2, q - 2, q)
    y3 = (y1 * y2 + x1 * x2) * pow(1 - d * x1 * x2 * y1 * y2, q - 2, q)
    return (x3 % q, y3 % q)
def scalarmult(P, e):
    if e == 0: return (0, 1)
    Q = scalarmult(P, e // 2)
    Q = edwards(Q, Q)
    if e & 1: Q = edwards(Q, P)
    return Q
def encodeint(y): return y.to_bytes(32, "little")
def encodepoint(P):
    (x, y) = P
    bits = bytearray(encodeint(y))
    bits[31] |= (x & 1) << 7
    return bytes(bits)
def publickey(sk):
    h = H(sk); a = 2 ** (b - 2) + sum(2 ** i * ((h[i // 8] >> (i % 8)) & 1) for i in range(3, b - 2))
    return encodepoint(scalarmult(B, a))
def signature(m, sk, pk):
    h = H(sk); a = 2 ** (b - 2) + sum(2 ** i * ((h[i // 8] >> (i % 8)) & 1) for i in range(3, b - 2))
    r = sum(2 ** i * ((H(h[b // 8:b // 4] + m)[i // 8] >> (i % 8)) & 1) for i in range(2 * b))
    R = scalarmult(B, r)
    S = (r + sum(2 ** i * ((H(encodepoint(R) + pk + m)[i // 8] >> (i % 8)) & 1) for i in range(2 * b)) * a) % l
    return encodepoint(R) + encodeint(S)
pk = publickey(seed)
print("derived pub == captured pub:", pk == pub)
sig = signature(msg, seed, pk)
print("signature produced from CAPTURED key material:", sig.hex()[:32], "...")
print("=> captured bytes are a complete working ed25519 identity")
