#!/bin/sh
# Points the Homebrew formula at a published release of dnsforge. The
# formula builds dnsforge from GitHub's source archive of the release tag, so
# this writes it from release/homebrew.rb with the release's version and the
# checksum of that archive, into a checkout of the tap, and stops there: the
# change is left uncommitted, for a look at its diff, a commit and a push.
# Run it once release/publish.sh has published the release.
#
#   release/homebrew.sh [--tag TAG] TAP
#
#   TAP        a checkout of the tap that holds dnsforge.rb, up to date with
#              its remote
#   --tag TAG  the release to point the formula at (default the latest
#              release on GitHub); a tag without a published release is
#              refused
#
# It needs `gh` signed in and `curl`.
set -eu

ROOT=$( cd "$( dirname "$0" )/.." && pwd )

die() { printf 'error: %s\n' "$*" >&2; exit 1; }

tag='' tap=''
while [ $# -gt 0 ]; do
  case $1 in
    --tag )
      [ $# -ge 2 ] || die "$1 needs a value"
      tag=$2; shift 2 ;;
    -h | --help ) sed -n '1d; /^#/!q; s/^# \{0,1\}//p' "$0"; exit 0 ;;
    -* ) die "unknown argument: $1" ;;
    * )
      [ -z "$tap" ] || die "one tap only, not $tap and $1"
      tap=$1; shift ;;
  esac
done
[ -n "$tap" ] || die "name a checkout of the tap: release/homebrew.sh TAP"

for tool in gh curl git sha256sum tar; do
  command -v "$tool" >/dev/null || die "this needs $tool"
done

top=$( git -C "$tap" rev-parse --show-toplevel 2>/dev/null ) || die "$tap is not a git checkout"
formula=''
for path in Formula/dnsforge.rb HomebrewFormula/dnsforge.rb dnsforge.rb; do
  if [ -f "$top/$path" ]; then
    formula=$path
    break
  fi
done
[ -n "$formula" ] || die "$top holds no dnsforge.rb: is it the tap?"
[ -z "$( git -C "$top" status --porcelain -- "$formula" )" ] ||
  die "$top/$formula has uncommitted changes"
if upstream=$( git -C "$top" rev-parse --abbrev-ref --symbolic-full-name '@{upstream}' 2>/dev/null ); then
  git -C "$top" fetch --quiet
  [ "$( git -C "$top" rev-list --count "HEAD..$upstream" )" = 0 ] || die "$top is behind $upstream: pull first"
fi

template=$ROOT/release/homebrew.rb
repo=$( sed -n 's|^  homepage "https://github.com/\([^/"]*/[^/"]*\)"$|\1|p' "$template" )
[ -n "$repo" ] || die "$template names no GitHub repository as its homepage"

release=$( gh release view ${tag:+"$tag"} --repo "$repo" --json tagName,isDraft,isPrerelease \
  --jq '"\(.tagName) \(.isDraft) \(.isPrerelease)"' ) ||
  die "${tag:-the latest release} is not a release of $repo on GitHub: publish it first"
case $release in
  *' false false' ) tag=${release%% *} ;;
  * ) die "${release%% *} is a draft or a prerelease on GitHub, not a published release" ;;
esac
printf '%s\n' "$tag" | grep -Eq '^v[0-9]+\.[0-9]+$' ||
  die "$tag is not a release numbered N.B, the only ones that the formula builds"
version=${tag#v}

current=$( sed -n 's|^  url ".*/archive/refs/tags/v\([^"]*\)\.tar\.gz"$|\1|p; s|^  version "\([^"]*\)"$|\1|p' \
  "$top/$formula" | head -n 1 )
if [ -n "$current" ] && [ "$current" != "$version" ] &&
  [ "$( printf '%s\n%s\n' "$current" "$version" | sort -V | tail -n 1 )" = "$current" ]; then
  die "the tap has dnsforge $current, which is newer than $version"
fi

tmp=$( mktemp -d )
trap 'rm -rf "$tmp"' EXIT

sed "s/@VERSION@/$version/g" "$template" >"$tmp/formula"
url=$( sed -n 's/^  url "\(.*\)"$/\1/p' "$tmp/formula" )
[ -n "$url" ] || die "$template has no url"
printf 'downloading %s\n' "$url"
curl --fail --silent --show-error --location --output "$tmp/source.tar.gz" "$url" ||
  die "could not download $url"
tar -tzf "$tmp/source.tar.gz" >"$tmp/files" || die "$url is not a gzipped tar archive"
grep -qx "${repo#*/}-$version/Cargo.lock" "$tmp/files" ||
  die "$url holds no ${repo#*/}-$version/Cargo.lock"
sha256=$( sha256sum "$tmp/source.tar.gz" | cut -d ' ' -f 1 )
sed "s/@SHA256@/$sha256/g" "$tmp/formula" >"$tmp/written"
! grep -q '@[A-Z0-9_]*@' "$tmp/written" || die "$template has a placeholder that this doesn't fill in"
cp "$tmp/written" "$top/$formula"

if git -C "$top" diff --quiet -- "$formula"; then
  printf '%s points at dnsforge %s already\n' "$top/$formula" "$version"
  exit 0
fi
git -C "$top" --no-pager diff -- "$formula"
printf '\nwrote %s for dnsforge %s: look at the diff above, then\n\n' "$top/$formula" "$version"
printf '  git -C %s commit -m "dnsforge %s" -- %s\n  git -C %s push\n' "$top" "$version" "$formula" "$top"
