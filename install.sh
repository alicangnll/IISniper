#!/bin/sh
# Installs iisniper as a command: ./install.sh  (change the location with PREFIX=/usr)
set -eu

PREFIX="${PREFIX:-/usr/local}"
BINDIR="$PREFIX/bin"
SRC="$(dirname "$0")/iisniper.py"
DEST="$BINDIR/iisniper"

if [ ! -f "$SRC" ]; then
    echo "iisniper.py not found next to install.sh: $SRC" >&2
    exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
    echo "python3 not found; IISniper needs Python 3.8 or newer" >&2
    exit 1
fi
if ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 8))' 2>/dev/null; then
    echo "IISniper needs Python 3.8 or newer; python3 on PATH is older" >&2
    exit 1
fi

case "$(uname -s):$BINDIR" in
    Darwin:/usr/bin|Darwin:/bin|Darwin:/sbin|Darwin:/usr/sbin)
        echo "$BINDIR is read-only on macOS (System Integrity Protection)." >&2
        echo "Use the default PREFIX=/usr/local, which is already on PATH." >&2
        exit 1
        ;;
esac

if [ -d "$BINDIR" ] && [ ! -w "$BINDIR" ]; then
    echo "$BINDIR is not writable; run: sudo PREFIX=\"$PREFIX\" \"$0\"" >&2
    exit 1
fi

mkdir -p "$BINDIR"
install -m 0755 "$SRC" "$DEST"
echo "Installed $DEST"
echo "Run: iisniper -u https://target.com --body --raw -v"
