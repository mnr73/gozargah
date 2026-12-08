#!/bin/sh
# Install or update Gozargah from the latest GitHub release. Running it again later updates to the newest version.
#
#   curl -fsSL https://raw.githubusercontent.com/mnr73/gozargah/main/scripts/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/mnr73/gozargah/main/scripts/install.sh | sh -s -- --desktop
#
# Options:
#   --desktop        also install gozargah-desktop (tray icon and window); once it is installed it is updated too
#   --version X.Y.Z  install this version instead of the latest
#   --check          only say whether an update is available; change nothing
#   -h, --help       this text
#
# What it does: finds the latest release, picks the package for this distribution (apt / dnf / pacman), checks the
# SHA-256 sums published with the release, installs, and restarts the service if it was running.
# What it never does: start the service, turn capture on, or change any network setting.
#
# Environment (for testing or a fork): GZG_REPO=owner/name, GZG_BASE=https://host/owner/name,
# GZG_FORCE=1 (skip the glibc check).
set -eu

REPO=${GZG_REPO:-mnr73/gozargah}
BASE=${GZG_BASE:-https://github.com/$REPO}
WITH_DESKTOP=0
WANT=""
CHECK=0

say() { printf '%s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
    case "$1" in
        --desktop) WITH_DESKTOP=1 ;;
        --check) CHECK=1 ;;
        --version) shift; WANT=${1:-}; [ -n "$WANT" ] || die "--version needs a value" ;;
        --version=*) WANT=${1#--version=} ;;
        -h|--help) sed -n '2,/^set -eu/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) die "unknown option $1 (try --help)" ;;
    esac
    shift
done
WANT=${WANT#v}

command -v curl >/dev/null 2>&1 || die "curl is needed (install it with your package manager and run this again)"
[ "$(uname -s)" = Linux ] || die "Gozargah runs on Linux only"
case "$(uname -m)" in x86_64|amd64) ;; *) die "only x86_64 packages are published (this machine is $(uname -m))" ;; esac

# ---------------------------------------------------------------- which package manager
if command -v apt-get >/dev/null 2>&1; then PM=deb
elif command -v dnf >/dev/null 2>&1; then PM=rpm
elif command -v pacman >/dev/null 2>&1; then PM=arch
else die "no apt, dnf or pacman found: this distribution has no published package, build from source (see the README)"
fi

SUDO=""
if [ "$(id -u)" -ne 0 ]; then
    command -v sudo >/dev/null 2>&1 || die "run this as root or install sudo"
    SUDO=sudo
fi

# ---------------------------------------------------------------- installed versions
installed() {  # $1 = package; prints the upstream version, or nothing
    case "$PM" in
        deb) dpkg-query -W -f='${Status} ${Version}\n' "$1" 2>/dev/null | sed -n 's/^install ok installed \([^-]*\).*/\1/p' ;;
        rpm) rpm -q --qf '%{VERSION}\n' "$1" 2>/dev/null | grep -v 'not installed' || true ;;
        arch) pacman -Q "$1" 2>/dev/null | sed -n 's/^[^ ]* \([^-]*\)-.*/\1/p' ;;
    esac
}
newer() {  # true when $1 is a higher version than $2
    [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | tail -n 1)" = "$1" ]
}

CUR=$(installed gozargah)
CUR_DESK=$(installed gozargah-desktop)
[ -n "$CUR_DESK" ] && WITH_DESKTOP=1   # an installed desktop package is always kept in step

# ---------------------------------------------------------------- which version
if [ -n "$WANT" ]; then
    VERSION=$WANT; TAG=v$WANT
else
    # the "latest release" address redirects to .../releases/tag/<tag>: no API token and no JSON parsing needed
    LOC=$(curl -fsS -o /dev/null -w '%{redirect_url}' "$BASE/releases/latest" || true)
    TAG=${LOC##*/}
    [ -n "$TAG" ] && [ "$TAG" != latest ] || die "could not find a published release at $BASE/releases (has one been made yet?)"
    VERSION=${TAG#v}
fi

say "Gozargah: installed ${CUR:-none}${CUR_DESK:+ (desktop $CUR_DESK)}, available $VERSION"

# what is missing or old: the main package, and the desktop one when it is wanted
NEED=0
[ "$CUR" = "$VERSION" ] || NEED=1
if [ "$WITH_DESKTOP" = 1 ] && [ "$CUR_DESK" != "$VERSION" ]; then NEED=1; fi
if [ "$NEED" = 0 ]; then
    say "Already up to date."
    exit 0
fi
# never go backwards by accident (an explicit --version may)
if [ -z "$WANT" ] && [ -n "$CUR" ] && newer "$CUR" "$VERSION"; then
    say "The installed version ($CUR) is newer than the latest release ($VERSION): nothing to do."
    exit 0
fi
if [ "$CHECK" = 1 ]; then
    if [ -n "$CUR" ]; then say "Update available: $CUR -> $VERSION"; else say "Not installed; $VERSION is available."; fi
    exit 0
fi

# ---------------------------------------------------------------- the packages of this release
# the binaries are built on Ubuntu 24.04, so they need glibc 2.39 or newer
if [ -z "${GZG_FORCE:-}" ]; then
    G=$(ldd --version 2>&1 | sed -n '1s/.* \([0-9][0-9]*\.[0-9][0-9]*\)$/\1/p')
    if [ -n "$G" ] && newer "2.39" "$G"; then
        die "this system has glibc $G and the packages need 2.39 or newer (Ubuntu 24.04, Debian 13, Fedora 40+, current Arch). Build from source instead, or set GZG_FORCE=1 to try anyway."
    fi
fi

TMP=$(mktemp -d)
chmod 755 "$TMP"                       # the package manager's sandbox user must be able to read the files
trap 'rm -rf "$TMP"' EXIT INT TERM
URL=$BASE/releases/download/$TAG
say "Downloading the checksums of $TAG ..."
curl -fsSL -o "$TMP/SHA256SUMS" "$URL/SHA256SUMS" || die "no SHA256SUMS in release $TAG ($URL)"

pick() {  # $1 = pattern for the file name; prints the matching name from SHA256SUMS
    sed 's/^[0-9a-f]*  *\*\{0,1\}//' "$TMP/SHA256SUMS" | grep -E "$1" | head -n 1 || true
}
case "$PM" in
    deb)  MAIN=$(pick "^gozargah_${VERSION}_amd64\.deb$");                   DESK=$(pick "^gozargah-desktop_${VERSION}_amd64\.deb$") ;;
    rpm)  MAIN=$(pick "^gozargah-${VERSION}-[0-9]+.*\.x86_64\.rpm$");        DESK=$(pick "^gozargah-desktop-${VERSION}-[0-9]+.*\.x86_64\.rpm$") ;;
    arch) MAIN=$(pick "^gozargah-${VERSION}-[0-9]+-x86_64\.pkg\.tar\.zst$"); DESK=$(pick "^gozargah-desktop-${VERSION}-[0-9]+-x86_64\.pkg\.tar\.zst$") ;;
esac
[ -n "$MAIN" ] || die "release $TAG has no package for this system (looked for the $PM package in SHA256SUMS)"
FILES="$MAIN"
if [ "$WITH_DESKTOP" = 1 ]; then
    [ -n "$DESK" ] || die "release $TAG has no desktop package for this system"
    FILES="$MAIN $DESK"
fi

for f in $FILES; do
    say "Downloading $f ..."
    curl -fSL --progress-bar -o "$TMP/$f" "$URL/$f" || die "download failed: $URL/$f"
done
say "Checking SHA-256 ..."
( cd "$TMP" && for f in $FILES; do grep -E "  \*?$f\$" SHA256SUMS | sha256sum -c - ; done ) || die "checksum mismatch: nothing was installed"

# ---------------------------------------------------------------- install
WAS_ACTIVE=0
if [ -d /run/systemd/system ] && systemctl is-active --quiet gozargahd 2>/dev/null; then WAS_ACTIVE=1; fi

PATHS=""
for f in $FILES; do PATHS="$PATHS $TMP/$f"; done
say "Installing (this asks for your password if needed) ..."
case "$PM" in
    deb)  $SUDO apt-get install -y --allow-downgrades $PATHS ;;   # an explicit --version may go back
    rpm)  $SUDO dnf install -y $PATHS ;;
    arch) $SUDO pacman -U --noconfirm $PATHS ;;
esac

if [ "$WAS_ACTIVE" = 1 ]; then
    say "Restarting the service so the new version runs ..."
    $SUDO systemctl restart gozargahd || say "warning: could not restart gozargahd; run: sudo systemctl restart gozargahd"
fi

NEW=$(installed gozargah)
DESK_NOW=$(installed gozargah-desktop)
say ""
say "Done: gozargah ${NEW:-?}${DESK_NOW:+, gozargah-desktop $DESK_NOW}."
if [ -z "$CUR" ]; then
    say ""
    say "First time? Nothing was started and no network setting was changed. Next:"
    say "  sudo usermod -aG gozargah \"\$USER\"        # then log out and in"
    say "  sudo systemctl enable --now gozargahd"
    say "If anything ever goes wrong: sudo /usr/lib/gozargah/panic-reset.sh"
fi
