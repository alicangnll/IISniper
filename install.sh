#!/bin/sh
# Installs iisniper into /opt/iisniper and links it into PREFIX/bin: ./install.sh
set -eu

PREFIX="${PREFIX:-/usr/local}"
LIBDIR="${LIBDIR:-/opt/iisniper}"
BINDIR="$PREFIX/bin"
SRC="$(dirname "$0")"

for f in iisniper.py winsxs.txt; do
    if [ ! -f "$SRC/$f" ]; then
        echo "$f not found next to install.sh ($SRC)" >&2
        exit 1
    fi
done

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

for dir in "$LIBDIR" "$BINDIR"; do
    d="$dir"
    while [ ! -d "$d" ]; do
        d="$(dirname "$d")"
    done
    if [ ! -w "$d" ]; then
        echo "$dir is not writable; run: sudo PREFIX=\"$PREFIX\" LIBDIR=\"$LIBDIR\" \"$0\"" >&2
        exit 1
    fi
done

mkdir -p "$LIBDIR" "$BINDIR"
install -m 0755 "$SRC/iisniper.py" "$LIBDIR/iisniper.py"
install -m 0644 "$SRC/winsxs.txt" "$LIBDIR/winsxs.txt"
ln -sfn "$LIBDIR/iisniper.py" "$BINDIR/iisniper"
echo "Installed $LIBDIR/iisniper.py and winsxs.txt"
echo "Linked $BINDIR/iisniper -> $LIBDIR/iisniper.py"
echo "Run: iisniper -u https://target.com --body --raw -v"
