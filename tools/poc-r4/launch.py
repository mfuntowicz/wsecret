"""Reducer launcher: runs wsecret with a clean environment (no MSYS mangling)."""
import os, subprocess, sys

WS = r"C:\Users\momo-\workspace\wsecret\target\release"
R4 = r"C:\Users\momo-\AppData\Local\Temp\wsec-reduce-r4"

def run(exe, args, store=None, pipe=None, stdin=b"attacker-a-pass\n", extra=None, tmo=30):
    env = dict(os.environ)
    env["SECRET_NO_CONSOLE"] = "1"
    if store:
        env["SECRET_STORE"] = store
    if pipe:
        env["WSECRET_SSH_AUTH_SOCK"] = pipe
    if extra:
        env.update(extra)
    p = subprocess.run([os.path.join(WS, exe)] + args, input=stdin,
                       capture_output=True, env=env, timeout=tmo)
    sys.stdout.write(p.stdout.decode("utf-8", "replace"))
    sys.stderr.write(p.stderr.decode("utf-8", "replace"))
    print(f"[rc={p.returncode}]")
    return p.returncode

if __name__ == "__main__":
    # args: exe, then argv...; R4_PIPE_SIMPLE is a bare pipe name (bash cannot
    # transport leading backslashes through env unscathed)
    exe = sys.argv[1]
    simple = os.environ.get("R4_PIPE_SIMPLE")
    pipe = (chr(92)*2 + "." + chr(92) + "pipe" + chr(92) + simple) if simple else None
    store = os.environ.get("R4_STORE")
    run(exe, sys.argv[2:], store=store, pipe=pipe)
