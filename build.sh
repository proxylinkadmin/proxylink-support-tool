#!/bin/bash
# Build the ProxyLink Support Tool for Windows (amd64).
#
# GUI app (lxn/walk): no CGO needed for the Go build; mingw windres only compiles the
# resource (icon + UAC manifest + Common Controls). Produces dist/ProxyLinkSupport.exe.
#
# Requires: Go 1.22+ and x86_64-w64-mingw32-windres
#   (Debian/Ubuntu:  sudo apt install golang gcc-mingw-w64-x86-64 binutils-mingw-w64)
set -e

DIR="$(cd "$(dirname "$0")" && pwd)"
OUTDIR="$DIR/dist"
mkdir -p "$OUTDIR"

echo "[1/2] Compiling Windows resource (icon + manifest)..."
x86_64-w64-mingw32-windres "$DIR/cmd/plsupport/resource.rc" -O coff -o "$DIR/cmd/plsupport/resource.syso"

# The build's number: sent to the server on every request and shown in the window
# (cmd/plsupport/version.go). One whole number, raised by one for every build that is served.
VERSION="$(tr -d '[:space:]' < "$DIR/VERSION")"
# ASCII digits only, at most five (what the server reads as a number): [!0-9] alone lets
# other alphabets' digits through in some locales.
if ! printf '%s' "$VERSION" | LC_ALL=C grep -Eqx '[0-9]{1,5}'; then echo "VERSION must be one whole number of at most five digits, got '$VERSION'"; exit 1; fi

echo "[2/2] Building version $VERSION..."
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
  go build -trimpath -ldflags="-s -w -H windowsgui -X main.toolVersion=${VERSION}" \
  -o "$OUTDIR/ProxyLinkSupport.exe" "$DIR/cmd/plsupport"

echo "Done: $OUTDIR/ProxyLinkSupport.exe"
