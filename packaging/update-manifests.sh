#!/bin/sh
# Writes the version, the addresses and the checksums of a published release into the package
# manifests of this directory (Winget, Scoop, Chocolatey, Homebrew).
#
#   sh packaging/update-manifests.sh VERSION
#       Reads the release vVERSION on GitHub: its sha256sums.txt, and the source archive of
#       its tag, whose checksum the Homebrew formula needs. Needs curl.
#
#   sh packaging/update-manifests.sh VERSION SHA256SUMS SOURCE_SHA256
#       Uses a sha256sums.txt that is at hand and the SHA-256 of the source archive, and does
#       not use the network. This is what the tests run.
#
# The checksums always come from what was published, never from a local build. Either every
# manifest is rewritten or none is: each one is prepared and checked before any is replaced.

set -eu

repository="stescobedo92/apppass"
windows_archive="apppass-x86_64-pc-windows-msvc.zip"
here=$(cd "$(dirname "$0")" && pwd)

fail() {
    printf 'update-manifests: %s\n' "$*" >&2
    exit 1
}

usage() {
    printf 'Usage: %s VERSION [SHA256SUMS SOURCE_SHA256]\n' "$0" >&2
    printf '  VERSION        the release to describe, like 2.0.0 (without the v of its tag)\n' >&2
    printf '  SHA256SUMS     the sha256sums.txt of that release; read from GitHub if left out\n' >&2
    printf '  SOURCE_SHA256  the SHA-256 of the source archive of its tag; computed if left out\n' >&2
    exit 2
}

# Whether the argument is a SHA-256 written in hexadecimal.
is_sha256() {
    case $1 in
        *[!0-9a-f]*) return 1 ;;
    esac
    [ "${#1}" -eq 64 ]
}

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1"
    else
        shasum -a 256 "$1"
    fi | awk '{ print $1 }'
}

[ $# -eq 1 ] || [ $# -eq 3 ] || usage

# The version goes into addresses and into sed expressions. Only what a version is made of is
# let through, and a line break is not.
version=$1
case $version in
    '' | *[!0-9A-Za-z.-]*) fail "'$version' is not a version like 2.0.0" ;;
esac
printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$' ||
    fail "'$version' is not a version like 2.0.0"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

if [ $# -eq 3 ]; then
    sums=$2
    source_sha=$3
    [ -f "$sums" ] || fail "there is no file '$sums'"
else
    command -v curl >/dev/null 2>&1 || fail "curl is needed to read the release from GitHub"
    fetch() {
        curl --fail --silent --show-error --location --retry 5 --retry-delay 3 --output "$2" "$1" ||
            fail "could not download $1"
    }
    sums="$work/sha256sums.txt"
    fetch "https://github.com/$repository/releases/download/v$version/sha256sums.txt" "$sums"
    fetch "https://github.com/$repository/archive/refs/tags/v$version.tar.gz" "$work/source.tar.gz"
    source_sha=$(sha256_of "$work/source.tar.gz")
fi

is_sha256 "$source_sha" || fail "'$source_sha' is not the SHA-256 of the source archive"

# A line of sha256sums.txt is the checksum and the name of the file. Some tools put an
# asterisk before the name, and a file written on Windows may end its lines with a return.
windows_sha=$(awk -v wanted="$windows_archive" '
    { name = $2; sub(/\r$/, "", name); sub(/^\*/, "", name) }
    name == wanted { print tolower($1) }
' "$sums")
is_sha256 "$windows_sha" ||
    fail "'$sums' does not give one SHA-256 for $windows_archive: the manifests were left as they were"

# sed reads the manifests as bytes: what it does not replace, a byte order mark and the line
# endings included, goes through as it is. On Windows, GNU sed drops the return at the end of
# each line unless it is told that the file is binary; the sed of macOS has no such option
# and no such habit.
if printf '' | sed -b -e '' >/dev/null 2>&1; then
    as_bytes=-b
else
    as_bytes=
fi

rewrite() {
    file=$1
    shift
    [ -f "$here/$file" ] || fail "packaging/$file is not there"
    mkdir -p "$work/new/$(dirname "$file")"
    # shellcheck disable=SC2086 # empty where sed has no such option, and then it must vanish
    LC_ALL=C sed $as_bytes "$@" "$here/$file" >"$work/new/$file"
}

# A manifest that was rewritten must say this. If it does not, its layout changed and the
# expressions below no longer find what they replace.
expect() {
    LC_ALL=C grep -qF -- "$2" "$work/new/$1" ||
        fail "packaging/$1 would not say '$2': its layout changed, and the manifests were left as they were"
}

a_version='[0-9][0-9A-Za-z.-]*'
a_sha256='[0-9A-Fa-f]\{64\}'
download="releases/download/v$version/$windows_archive"

rewrite winget/apppass.yaml \
    -e "s|^\(PackageVersion: \)$a_version|\1$version|" \
    -e "s|releases/download/v$a_version/|releases/download/v$version/|" \
    -e "s|\(InstallerSha256: \)$a_sha256|\1$windows_sha|"
expect winget/apppass.yaml "PackageVersion: $version"
expect winget/apppass.yaml "$download"
expect winget/apppass.yaml "InstallerSha256: $windows_sha"

# The address under "autoupdate" has $version where a version goes, and is left alone.
rewrite scoop/apppass.json \
    -e "s|\(\"version\": \"\)[^\"]*|\1$version|" \
    -e "s|releases/download/v$a_version/|releases/download/v$version/|" \
    -e "s|\(\"hash\": \"sha256:\)$a_sha256|\1$windows_sha|"
expect scoop/apppass.json "\"version\": \"$version\""
expect scoop/apppass.json "$download"
expect scoop/apppass.json "\"hash\": \"sha256:$windows_sha\""

rewrite chocolatey/apppass/apppass.nuspec \
    -e "s|\(<version>\)[^<]*|\1$version|" \
    -e "s|releases/tag/v$a_version|releases/tag/v$version|"
expect chocolatey/apppass/apppass.nuspec "<version>$version</version>"
expect chocolatey/apppass/apppass.nuspec "releases/tag/v$version<"

rewrite chocolatey/apppass/tools/chocolateyinstall.ps1 \
    -e "s|releases/download/v$a_version/|releases/download/v$version/|" \
    -e "s|\(checksum64 *= *'\)$a_sha256|\1$windows_sha|"
expect chocolatey/apppass/tools/chocolateyinstall.ps1 "$download"
expect chocolatey/apppass/tools/chocolateyinstall.ps1 "'$windows_sha'"

rewrite homebrew/apppass.rb \
    -e "s|archive/refs/tags/v$a_version\.tar\.gz|archive/refs/tags/v$version.tar.gz|" \
    -e "s|\(sha256 \"\)$a_sha256|\1$source_sha|"
expect homebrew/apppass.rb "archive/refs/tags/v$version.tar.gz"
expect homebrew/apppass.rb "sha256 \"$source_sha\""

# Every manifest is ready and says what it should: now they replace the ones that are there.
for file in \
    winget/apppass.yaml \
    scoop/apppass.json \
    chocolatey/apppass/apppass.nuspec \
    chocolatey/apppass/tools/chocolateyinstall.ps1 \
    homebrew/apppass.rb; do
    cat "$work/new/$file" >"$here/$file"
done

printf 'The package manifests describe %s now. See what changed with: git diff -- packaging\n' "$version"
