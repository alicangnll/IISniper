#!/usr/bin/env python3
"""Run a PowerShell script on a Windows lab VM over WinRM (matches lab/LAB.md)."""
import sys

try:
    import winrm
except ImportError:
    print("error: pywinrm is not installed (run: pip install pywinrm)", file=sys.stderr)
    sys.exit(2)


def main() -> int:
    if len(sys.argv) != 4:
        print(f"Usage: {sys.argv[0]} <winrm_url> <password> <script.ps1>", file=sys.stderr)
        return 2
    url, password, script_path = sys.argv[1], sys.argv[2], sys.argv[3]
    with open(script_path, encoding="utf-8") as fh:
        script = fh.read()
    session = winrm.Session(url, auth=("Administrator", password), transport="ntlm")
    result = session.run_ps(script)
    if result.std_out:
        sys.stdout.write(result.std_out.decode(errors="replace"))
    if result.std_err:
        sys.stderr.write(result.std_err.decode(errors="replace"))
    return int(result.status_code)


if __name__ == "__main__":
    raise SystemExit(main())
