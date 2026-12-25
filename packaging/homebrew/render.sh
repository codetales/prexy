#!/bin/sh
# Render the Homebrew formula for a release.
#
#   render.sh VERSION CHECKSUMS [URL_BASE] > prexy.rb
#
# VERSION is the release without the leading v, such as 1.2.3. CHECKSUMS is
# GoReleaser's checksums.txt for that release. URL_BASE replaces the GitHub
# release download URL, to test a formula against local archives.
set -eu

if [ $# -lt 2 ] || [ $# -gt 3 ]; then
	echo "usage: $0 VERSION CHECKSUMS [URL_BASE]" >&2
	exit 2
fi
version=$1
checksums=$2
url_base=${3:-}
template=$(dirname "$0")/prexy.rb

case $version in
v* | *[!0-9A-Za-z.+-]* | '')
	echo "$0: bad version '$version' (want 1.2.3, without the v)" >&2
	exit 2
	;;
esac

sum() {
	file=prexy_${version}_$1.tar.gz
	hash=$(awk -v f="$file" '$2 == f || $2 == "*" f { print $1 }' "$checksums")
	case $hash in
	*[!0-9a-f]* | '')
		echo "$0: no sha256 for $file in $checksums" >&2
		exit 1
		;;
	esac
	if [ ${#hash} -ne 64 ]; then
		echo "$0: no sha256 for $file in $checksums" >&2
		exit 1
	fi
	echo "$hash"
}

darwin_arm64=$(sum darwin_arm64)
darwin_amd64=$(sum darwin_amd64)
linux_arm64=$(sum linux_arm64)
linux_amd64=$(sum linux_amd64)

# Drop the template's leading comment, then fill in the placeholders. "|" is
# not allowed in a version, and URL_BASE is only used for local tests.
out=$(sed -e '1,/^class /{/^#/d;}' \
	-e "s|@VERSION@|$version|g" \
	-e "s|@SHA256_DARWIN_ARM64@|$darwin_arm64|" \
	-e "s|@SHA256_DARWIN_AMD64@|$darwin_amd64|" \
	-e "s|@SHA256_LINUX_ARM64@|$linux_arm64|" \
	-e "s|@SHA256_LINUX_AMD64@|$linux_amd64|" \
	"$template")
if [ -n "$url_base" ]; then
	out=$(printf '%s\n' "$out" | sed "s|https://github.com/codetales/prexy/releases/download/v$version|$url_base|")
fi

case $out in
*@[A-Z]*@*)
	echo "$0: placeholders left in the rendered formula" >&2
	exit 1
	;;
esac
printf '# Generated from packaging/homebrew/prexy.rb in codetales/prexy. Do not edit.\n%s\n' "$out"
