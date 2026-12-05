"""End-to-end check of pwm in a real Windows console.

The automated tests replace getpass with a fake. This script runs the real
pwm program in a Windows pseudo console (ConPTY) instead, so the password
prompts read from a console just like when a person types. It goes through
the 18 steps in docs/testing.md section 5 and checks each result.

Windows only. It needs pywinpty, which is not a dependency of pwm itself:

    pip install pywinpty
    python tools\\console_check.py

Everything happens in a new temporary home folder, so your own vault is
never touched. --transcript FILE saves what the console showed.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

try:
    from winpty import PTY
except ImportError:
    sys.exit("This check needs Windows and the pywinpty package (pip install pywinpty).")

MASTER = "correct horse battery 42"
NEW_MASTER = MASTER + " v2"
ENTRY_PASSWORD = "Gh-Example-Pass-2026!"

# Escape sequences the console adds (colours, cursor moves, window title).
ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07|\x1b[()][0-9A-Za-z]|\x1b[=>]")


def clean(text):
    text = ANSI.sub("", text).replace("\r\n", "\n").replace("\r", "")
    return "\n".join(line.rstrip() for line in text.split("\n"))


def find_pwm():
    """The pwm.exe next to this Python, or python -m pwmanager from src."""
    exe = os.path.join(os.path.dirname(sys.executable), "pwm.exe")
    if os.path.exists(exe):
        return [exe], {}
    src = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src")
    return [sys.executable, "-m", "pwmanager"], {"PYTHONPATH": os.path.abspath(src)}


class Console:
    def __init__(self, home):
        self.home = home
        self.program, self.extra_env = find_pwm()
        self.transcript = []

    def run(self, args, answers=(), timeout=60):
        """Run pwm with args in a new pseudo console. answers is a list of
        (prompt, text): text is typed when the prompt shows up.
        Returns the exit code, what the console showed and the seconds taken."""
        env = dict(os.environ, USERPROFILE=self.home, HOME=self.home, **self.extra_env)
        env_block = "\0".join(f"{k}={v}" for k, v in env.items()) + "\0"
        pty = PTY(120, 40)
        # pywinpty puts the program name in front of the command line itself.
        cmdline = subprocess.list2cmdline(self.program[1:] + list(args))
        start = time.time()
        pty.spawn(self.program[0], cmdline, self.home, env_block)
        buf = ""
        mark = 0  # only look for the next prompt after the last answer
        pending = list(answers)
        while True:
            try:
                chunk = pty.read(blocking=False) or ""
            except Exception:
                chunk = ""
            buf += chunk
            if pending and pending[0][0] in clean(buf[mark:]):
                time.sleep(0.2)
                pty.write(pending.pop(0)[1] + "\r")  # "\r" is the Enter key
                mark = len(buf)
            if not pty.isalive() and not chunk:
                time.sleep(0.3)
                try:
                    buf += pty.read(blocking=False) or ""
                except Exception:
                    pass
                break
            if time.time() - start > timeout:
                buf += "\n[timeout]"
                break
            time.sleep(0.05)
        seconds = time.time() - start
        code = pty.get_exitstatus()
        text = clean(buf).strip()
        self.transcript.append(f"PS> pwm {subprocess.list2cmdline(list(args))}\n{text}\n"
                               f"[exit code {code}, {seconds:.1f} s]\n")
        return code, text, seconds


def icacls_entries(path):
    """The access entries icacls shows for one file, like DOMAIN\\user:(F)."""
    out = subprocess.run(["icacls", path], capture_output=True, text=True,
                         errors="replace").stdout
    entries = []
    for line in out.splitlines():
        if line.startswith(path):
            line = line[len(path):]
        line = line.strip()
        if ":(" in line:
            entries.append(line)
    return out.strip(), entries


def main():
    parser = argparse.ArgumentParser(
        description="Run pwm in a real Windows console and check the results.")
    parser.add_argument("--transcript", help="save what the console showed to this file")
    parser.add_argument("--keep", action="store_true", help="keep the temporary home folder")
    opts = parser.parse_args()

    home = tempfile.mkdtemp(prefix="pwm-console-check-")
    vault_dir = os.path.join(home, ".pwmanager")
    vault = os.path.join(vault_dir, "vault.json")
    con = Console(home)
    results = []

    def check(step, what, ok):
        results.append(ok)
        print(f"{'PASS' if ok else 'FAIL'}  {step:>2}  {what}", flush=True)

    print(f"pwm: {' '.join(con.program)}")
    print(f"temporary home: {home}\n")

    code, out, _ = con.run(["init"], [("Master password:", MASTER),
                                      ("Repeat master password:", MASTER)])
    check(1, "init creates the vault, the password is not shown",
          code == 0 and "Created a new vault" in out and MASTER not in out)

    code, out, _ = con.run(["add", "github"], [
        ("Master password:", MASTER), ("Username:", "javid"),
        ("Password:", ENTRY_PASSWORD), ("Repeat password:", ENTRY_PASSWORD),
        ("Notes (optional):", "school account")])
    check(2, "add github", code == 0 and "Added 'github'." in out and ENTRY_PASSWORD not in out)

    code, out, _ = con.run(["add", "email", "--generate", "--length", "24"], [
        ("Master password:", MASTER), ("Username:", "student@example.com"),
        ("Notes (optional):", "")])
    # The generated password would be 24 characters without spaces.
    check(3, "add --generate, the generated password is not shown",
          code == 0 and "Added 'email'." in out and not re.search(r"\S{24,}", out))

    code, out, _ = con.run(["list"], [("Master password:", MASTER)])
    check(4, "list shows names and usernames only",
          code == 0 and "2 entries" in out and "javid" in out and ENTRY_PASSWORD not in out)

    code, out, _ = con.run(["get", "github"], [("Master password:", MASTER)])
    check(5, "get hides the password",
          code == 0 and "******** (hidden, use --copy)" in out and ENTRY_PASSWORD not in out)

    code, out, seconds = con.run(["list"], [("Master password:", "not the right password")])
    check(6, f"wrong master password refused after a delay ({seconds:.1f} s)",
          code == 1 and "could not unlock vault" in out and seconds >= 2)

    code, out, _ = con.run(["add", "my bank!"])
    check(7, "bad entry name refused", code == 2 and "entry name must be 1-64 characters" in out)

    code, out, _ = con.run(["generate", "--length", "4"])
    check(8, "bad --length refused",
          code == 2 and "length must be a whole number from 8 to 128" in out)

    code, out, _ = con.run(["add", "github"], [("Master password:", MASTER)])
    check(9, "adding the same name twice refused", code == 1 and "already exists" in out)

    code, out, _ = con.run(["update", "github"], [
        ("Master password:", MASTER), ("Username [javid]:", ""),
        ("Change the password?", "n"), ("Notes:", "school account, 2FA on")])
    check(10, "update github", code == 0 and "Updated 'github'." in out)

    code, out, _ = con.run(["delete", "email"], [("Master password:", MASTER),
                                                 ("Delete 'email'?", "n")])
    check(11, "delete answered with n deletes nothing", code == 0 and "Nothing deleted." in out)

    code, out, _ = con.run(["--vault", "..\\..\\secret.txt", "list"])
    check(12, "vault path outside the rules refused",
          code == 1 and "vault path must end in .json" in out)

    with open(vault, encoding="utf-8") as f:
        original = f.read()

    doc = json.loads(original)
    ct = doc["ciphertext"]
    i = len(ct) // 2
    doc["ciphertext"] = ct[:i] + ("A" if ct[i] != "A" else "B") + ct[i + 1:]
    with open(vault, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2)
    code, out, _ = con.run(["list"], [("Master password:", MASTER)])
    check(13, "one changed character in the ciphertext is detected",
          code == 1 and "could not unlock vault" in out)

    doc = json.loads(original)
    doc["header"]["kdf_params"]["memory_cost"] = 1024
    with open(vault, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2)
    code, out, _ = con.run(["list"], [("Master password:", MASTER)])
    check(14, "weaker Argon2id settings in the header refused",
          code == 1 and "could not unlock vault" in out)

    with open(vault, "w", encoding="utf-8") as f:
        f.write(original)
    code, out, _ = con.run(["list"], [("Master password:", MASTER)])
    check(15, "the original file opens again", code == 0 and "2 entries" in out)

    code, out, _ = con.run(["change-master"], [
        ("Master password:", MASTER), ("New master password:", NEW_MASTER),
        ("Repeat new master password:", NEW_MASTER)])
    ok = code == 0 and "Master password changed." in out
    code, out, _ = con.run(["list"], [("Master password:", MASTER)])
    ok = ok and code == 1
    code, out, _ = con.run(["list"], [("Master password:", NEW_MASTER)])
    check(16, "change-master: old password refused, new one works",
          ok and code == 0 and "2 entries" in out)

    shown, entries = icacls_entries(vault)
    con.transcript.append(f"PS> icacls vault.json\n{shown}\n")
    me = subprocess.run(["whoami"], capture_output=True, text=True).stdout.strip().lower()
    check(17, "only the current user has access to vault.json (icacls)",
          len(entries) == 1 and entries[0].lower() == f"{me}:(f)")

    secrets = [MASTER, NEW_MASTER, ENTRY_PASSWORD, "school account", "javid", "github",
               "student@example.com"]
    found = []
    files = sorted(os.listdir(vault_dir))
    for name in files:
        with open(os.path.join(vault_dir, name), "rb") as f:
            data = f.read()
        for s in secrets:
            for enc in ("utf-8", "utf-16-le"):
                if s.encode(enc) in data:
                    found.append(f"{s!r} ({enc}) in {name}")
    con.transcript.append(f"searched {files} for the secrets: "
                          f"{'found ' + ', '.join(found) if found else 'nothing found'}\n")
    check(18, f"no secret in plain text in {', '.join(files)}", not found)

    if opts.transcript:
        with open(opts.transcript, "w", encoding="utf-8") as f:
            f.write("\n".join(con.transcript))
    if opts.keep:
        print(f"\nkept {home}")
    else:
        shutil.rmtree(home, ignore_errors=True)

    print(f"\n{sum(results)} of {len(results)} steps passed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
