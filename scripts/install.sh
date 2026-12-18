#!/bin/sh
# Don (Dissect On) installer - resolves the latest GitHub release for this machine.
#
# Usage: sh install.sh [--dir DIR] [--version TAG] [--no-gui] [--dry-run] [--help]
# Env:   DON_INSTALL_DIR, DON_VERSION, DON_SHA256, GITHUB_TOKEN
#
# Never hard-codes a release URL: the release and its assets are resolved from
# the GitHub API at run time, then the asset is matched by OS and architecture.

set -eu

REPO="857seif/don-pe-analyzer"
API="https://api.github.com/repos/$REPO/releases"
PROJECT="Don (Dissect On)"
TMPDIR_BASE="${TMPDIR:-/tmp}"

INSTALL_DIR="${DON_INSTALL_DIR:-$HOME/.local/bin}"
WANT_VERSION="${DON_VERSION:-}"
WANT_SHA256="${DON_SHA256:-}"
WITH_GUI=1
DRY_RUN=0

usage() {
    cat <<'USAGE'
Install Don (Dissect On) from its official GitHub releases.

  sh install.sh [options]

Options:
  --dir DIR          Install into DIR (default: $HOME/.local/bin, or $DON_INSTALL_DIR)
  --version TAG      Install a specific release tag (default: the latest release)
  --no-gui           Install the command line only (skip don-gui)
  --dry-run          Resolve the release and print what would be installed, download nothing
  --help             This text

Environment:
  DON_INSTALL_DIR    Same as --dir
  DON_VERSION        Same as --version
  DON_SHA256         Require this exact SHA-256 for the downloaded archive
  GITHUB_TOKEN       Raises the GitHub API rate limit (60 requests/hour without it)
USAGE
}

say()  { printf '%s\n' "$*"; }
warn() { printf '%s\n' "$*" >&2; }
die()  { printf 'install.sh: %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
    case "$1" in
        --dir)      [ $# -ge 2 ] || die "--dir needs a value"; INSTALL_DIR="$2"; shift 2 ;;
        --dir=*)    INSTALL_DIR="${1#--dir=}"; shift ;;
        --version)  [ $# -ge 2 ] || die "--version needs a value"; WANT_VERSION="$2"; shift 2 ;;
        --version=*) WANT_VERSION="${1#--version=}"; shift ;;
        --no-gui)   WITH_GUI=0; shift ;;
        --dry-run)  DRY_RUN=1; shift ;;
        --help|-h)  usage; exit 0 ;;
        *)          die "unknown option '$1' (try --help)" ;;
    esac
done

# ---------------------------------------------------------------- environment

detect_os() {
    case "$(uname -s 2>/dev/null || echo unknown)" in
        Linux*)                 echo linux ;;
        Darwin*)                echo macos ;;
        MINGW*|MSYS*|CYGWIN*)   echo windows ;;
        *)                      echo unknown ;;
    esac
}

detect_arch() {
    case "$(uname -m 2>/dev/null || echo unknown)" in
        x86_64|amd64)   echo x86_64 ;;
        aarch64|arm64)  echo aarch64 ;;
        i386|i486|i586|i686) echo i686 ;;
        armv7l|armv6l)  echo armv7 ;;
        *)              echo unknown ;;
    esac
}

OS="$(detect_os)"
ARCH="$(detect_arch)"

case "$OS" in
    linux|macos|windows) ;;
    *) die "unsupported operating system '$(uname -s 2>/dev/null)'. Build from source: https://github.com/$REPO" ;;
esac

ASSET="don-$OS-$ARCH.zip"

# ------------------------------------------------------------------ fetching

have() { command -v "$1" >/dev/null 2>&1; }

fetch() {
    # fetch URL OUTFILE
    if have curl; then
        if [ -n "${GITHUB_TOKEN:-}" ]; then
            curl -fsSL -H "Authorization: Bearer $GITHUB_TOKEN" -H "Accept: application/vnd.github+json" -o "$2" "$1"
        else
            curl -fsSL -H "Accept: application/vnd.github+json" -o "$2" "$1"
        fi
    elif have wget; then
        if [ -n "${GITHUB_TOKEN:-}" ]; then
            wget -q --header="Authorization: Bearer $GITHUB_TOKEN" -O "$2" "$1"
        else
            wget -q -O "$2" "$1"
        fi
    else
        die "neither curl nor wget is available; install one or download the release by hand (see references/install.md)"
    fi
}

sha256_of() {
    # sha256_of FILE -> hex digest on stdout
    if have sha256sum; then
        sha256sum "$1" | cut -d' ' -f1
    elif have shasum; then
        shasum -a 256 "$1" | cut -d' ' -f1
    elif have openssl; then
        openssl dgst -sha256 "$1" | sed 's/.*= //'
    else
        echo ""
    fi
}

# Print "<tag>" then one "<name> <browser_download_url>" line per asset.
parse_release() {
    # parse_release JSONFILE
    if have python3; then
        python3 - "$1" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
print(d.get("tag_name") or "")
for a in d.get("assets") or []:
    print("%s %s" % (a.get("name"), a.get("browser_download_url")))
PY
    else
        # Minimal fallback: no JSON parser, so walk the pretty-printed JSON line by line.
        sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' "$1" | head -n 1
        awk '
            /"name": *"don[^"]*\.zip"/ {
                line = $0
                sub(/.*"name": *"/, "", line)
                sub(/".*/, "", line)
                name = line
            }
            /"browser_download_url": *"http/ {
                line = $0
                sub(/.*"browser_download_url": *"/, "", line)
                sub(/".*/, "", line)
                if (name != "") { print name, line; name = "" }
            }
        ' "$1"
    fi
}

# --------------------------------------------------------------------- main

WORK="$(mktemp -d "$TMPDIR_BASE/don-install.XXXXXX")" || die "cannot create a temporary directory"
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT INT TERM

if [ -n "$WANT_VERSION" ]; then
    RELEASE_URL="$API/tags/$WANT_VERSION"
    say "resolving release tag $WANT_VERSION ..."
else
    RELEASE_URL="$API/latest"
    say "resolving the latest release ..."
fi

if ! fetch "$RELEASE_URL" "$WORK/release.json"; then
    die "could not read $RELEASE_URL - the tag may not exist, or the network/proxy/GitHub rate limit stopped the request. Check the tag at https://github.com/$REPO/releases, retry with GITHUB_TOKEN set, or download the release by hand."
fi

TAG="$(parse_release "$WORK/release.json" | head -n 1)"
ASSETS="$(parse_release "$WORK/release.json" | tail -n +2)"

if [ -z "$TAG" ]; then
    die "the release response had no tag name; GitHub may have rate-limited the request (set GITHUB_TOKEN) or the tag '$WANT_VERSION' does not exist"
fi

say "release: $TAG"
say "machine: $OS/$ARCH  ->  looking for $ASSET"

DOWNLOAD_URL="$(printf '%s\n' "$ASSETS" | awk -v want="$ASSET" '$1 == want { print $2; exit }')"

if [ -z "$DOWNLOAD_URL" ]; then
    warn ""
    warn "No release asset matches this machine ($OS/$ARCH)."
    warn "This release publishes:"
    printf '%s\n' "$ASSETS" | awk 'NF { printf "  %s\n", $1 }' >&2
    warn ""
    warn "There is no build for $OS/$ARCH yet. Options:"
    warn "  1. Build from source (Rust 1.95+): https://github.com/$REPO"
    warn "     git clone https://github.com/$REPO && cd don-pe-analyzer && cargo build --release"
    warn "  2. Run the released build inside a matching container or VM."
    exit 1
fi

say "asset:   $ASSET"
say "url:     $DOWNLOAD_URL"

if [ "$DRY_RUN" -eq 1 ]; then
    say "dry run: nothing downloaded, nothing installed"
    exit 0
fi

ARCHIVE="$WORK/$ASSET"
say "downloading ..."
fetch "$DOWNLOAD_URL" "$ARCHIVE" || die "download failed: $DOWNLOAD_URL"

SUM="$(sha256_of "$ARCHIVE")"
if [ -z "$SUM" ]; then
    warn "no sha256 tool found; skipping the checksum record"
else
    say "sha256:  $SUM"
    if [ -n "$WANT_SHA256" ] && [ "$SUM" != "$WANT_SHA256" ]; then
        die "checksum mismatch: expected $WANT_SHA256, got $SUM - refusing to install"
    fi
fi

# Verify the archive is intact before unpacking anything.
if have unzip; then
    unzip -tqq "$ARCHIVE" >/dev/null 2>&1 || die "the downloaded archive is corrupt (unzip -t failed); try again"
elif have python3; then
    python3 -c 'import sys, zipfile; z = zipfile.ZipFile(sys.argv[1]); bad = z.testzip(); sys.exit(1 if bad else 0)' "$ARCHIVE" \
        || die "the downloaded archive is corrupt (zip test failed); try again"
else
    die "need unzip or python3 to verify and unpack the archive"
fi

mkdir -p "$WORK/unpacked"
if have unzip; then
    unzip -qq -o "$ARCHIVE" -d "$WORK/unpacked"
else
    python3 -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])' "$ARCHIVE" "$WORK/unpacked"
fi

BIN="$WORK/unpacked/don"
[ -f "$BIN" ] || BIN="$WORK/unpacked/don.exe"
[ -f "$BIN" ] || die "the archive did not contain a don binary; the release layout changed, please report it"

mkdir -p "$INSTALL_DIR" || die "cannot create $INSTALL_DIR"

install_one() {
    # install_one SOURCE DESTNAME
    [ -f "$1" ] || return 0
    cp -f "$1" "$INSTALL_DIR/$2" || die "cannot write $INSTALL_DIR/$2"
    chmod +x "$INSTALL_DIR/$2" 2>/dev/null || true
}

install_one "$BIN" "don"
if [ "$WITH_GUI" -eq 1 ]; then
    GUI="$WORK/unpacked/don-gui"
    [ -f "$GUI" ] || GUI="$WORK/unpacked/don-gui.exe"
    install_one "$GUI" "don-gui"
fi
# Licence and notices travel with the binaries (GPL-2.0-or-later).
install_one "$WORK/unpacked/LICENSE" "LICENSE.don"
install_one "$WORK/unpacked/NOTICE" "NOTICE.don"

DON_BIN="$INSTALL_DIR/don"
[ -f "$DON_BIN" ] || die "install failed: $DON_BIN is missing"

if ! VERSION_OUT="$("$DON_BIN" --version 2>&1)"; then
    warn ""
    warn "Installed to $DON_BIN, but the binary did not start:"
    warn "  $VERSION_OUT"
    warn ""
    warn "The usual cause is a glibc older than 2.35 (Ubuntu 20.04, Debian 11, CentOS 7, Alpine/musl)."
    warn "Check with: ldd --version | head -n 1"
    warn "Options: run it on a glibc 2.35+ system, or build from source: https://github.com/$REPO"
    exit 1
fi

say ""
say "installed: $DON_BIN"
say "version:   $VERSION_OUT"
[ "$WITH_GUI" -eq 1 ] && [ -f "$INSTALL_DIR/don-gui" ] && say "gui:       $INSTALL_DIR/don-gui"

case ":${PATH:-}:" in
    *":$INSTALL_DIR:"*) ;;
    *)
        say ""
        say "$INSTALL_DIR is not on PATH. Add it:"
        say "  export PATH=\"$INSTALL_DIR:\$PATH\""
        say "  # or, permanently, append that line to ~/.profile"
        ;;
esac

say ""
say "try:  don <file> triage"
