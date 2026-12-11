#!/usr/bin/env python3
"""Run a PowerShell script on a Windows lab VM over WinRM (matches lab/LAB.md)."""
import re
import sys
import xml.etree.ElementTree as ET

try:
    import winrm
except ImportError:
    print("error: pywinrm is not installed (run: pip install pywinrm)", file=sys.stderr)
    sys.exit(2)


def _format_stderr(raw: bytes) -> str:
    text = raw.decode(errors="replace")
    if not text.lstrip().startswith("#< CLIXML"):
        return text
    xml_body = re.sub(r"^\s*#< CLIXML\s*", "", text)
    try:
        root = ET.fromstring(xml_body)
    except ET.ParseError:
        return text
    lines = []
    for elem in root:
        tag = elem.tag.rsplit("}", 1)[-1]
        stream = elem.attrib.get("S", "")
        if stream == "progress":
            continue
        if tag == "S" and elem.text:
            lines.append(elem.text.replace("_x000D__x000A_", "\n"))
    return "".join(lines)


def main() -> int:
    if len(sys.argv) != 4:
        print(f"Usage: {sys.argv[0]} <winrm_url> <password> <script.ps1>", file=sys.stderr)
        return 2
    url, password, script_path = sys.argv[1], sys.argv[2], sys.argv[3]
    with open(script_path, encoding="utf-8") as fh:
        script = fh.read()
    session = winrm.Session(
        url,
        auth=("Administrator", password),
        transport="ntlm",
        operation_timeout_sec=120,
        read_timeout_sec=180,
    )
    result = session.run_ps(script)
    if result.std_out:
        sys.stdout.write(result.std_out.decode(errors="replace"))
    if result.std_err:
        err_text = _format_stderr(result.std_err)
        if err_text.strip():
            sys.stderr.write(err_text)
    return int(result.status_code)


if __name__ == "__main__":
    raise SystemExit(main())
