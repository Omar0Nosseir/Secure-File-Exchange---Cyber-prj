"""Writes raw evidence (environment, test log, CLI demo transcript) to evidence/."""
import contextlib, io, platform, subprocess, sys, tempfile, datetime
from pathlib import Path
from unittest import mock
import cryptography, sfx

out = Path("evidence"); out.mkdir(exist_ok=True)
(out / "environment.txt").write_text(f"{datetime.datetime.now().isoformat()}\n{platform.platform()}\n"
    f"Python {platform.python_version()}\ncryptography {cryptography.__version__}\n")
r = subprocess.run([sys.executable, "-m", "pytest", "-v", "-s"], capture_output=True, text=True)
(out / "test_log.txt").write_text(r.stdout + r.stderr)
log = io.StringIO()
with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(log), contextlib.redirect_stderr(log), \
        mock.patch("getpass.getpass", return_value="demo password 1"):
    d = Path(d)
    def run(who, *a):
        print("$ sfx --home", who, *[Path(x).name if isinstance(x, Path) else x for x in a])
        code = sfx.main(["--home", str(d / who), *map(str, a)])
        print("exit code:", code)
    for n in ("alice", "bob"):
        run(n, "keygen", n)
    for me, other in (("alice", "bob"), ("bob", "alice")):
        pub = d / other / f"{other}.pub"
        with mock.patch("builtins.input", return_value=sfx.fingerprint(*sfx.load_public(pub)).hex()):
            run(me, "trust", other, pub)
    (d / "hello.txt").write_text("hello from alice")
    run("alice", "encrypt", d / "hello.txt", "--from", "alice", "--to", "bob")
    pkg = d / "hello.txt.sfx"
    run("bob", "decrypt", pkg, "--as", "bob", "--from", "alice", "-d", d / "in")
    pkg.write_bytes(pkg.read_bytes() + b"x")
    print("# one byte appended to the package")
    run("bob", "decrypt", pkg, "--as", "bob", "--from", "alice", "-d", d / "in2")
(out / "demo_transcript.txt").write_text(log.getvalue())
print(r.stdout.splitlines()[-1])
