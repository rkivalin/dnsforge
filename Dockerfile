# syntax=docker/dockerfile:1

# The release build of dnsforge. `release/publish.sh` builds the `dist`
# target, the default, into the files of a release. The stages that build run
# on the build machine and cross-compile for the target platform, so no
# platform is emulated.
#
#     docker buildx build --platform linux/amd64,linux/arm64 --target dist \
#       --build-arg DNSFORGE_VERSION=1.240 \
#       --output type=local,dest=dist,platform-split=false .

ARG DNSFORGE_VERSION=

# Debian bookworm's glibc is the oldest that the binary needs.
FROM --platform=$BUILDPLATFORM rust:1.100-bookworm AS build
ARG TARGETARCH BUILDARCH DNSFORGE_VERSION
RUN <<EOF
set -eu
case $TARGETARCH in
  amd64 ) arch=x86_64 ;;
  arm64 ) arch=aarch64 ;;
  * ) printf 'no build for %s\n' "$TARGETARCH" >&2; exit 1 ;;
esac
printf '%s-unknown-linux-gnu\n' "$arch" >/target
if [ "$TARGETARCH" != "$BUILDARCH" ]; then
  apt-get update
  apt-get install --yes --no-install-recommends \
    "gcc-$( printf '%s\n' "$arch" | tr _ - )-linux-gnu" "libc6-dev-$TARGETARCH-cross"
  rm -rf /var/lib/apt/lists/*
  rustup target add "$arch-unknown-linux-gnu"
fi
EOF
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
COPY examples examples
COPY doc doc
# The platforms build at the same time, and cargo's lock on its registry is
# outside of what BuildKit mounts, so each has a registry cache of its own.
RUN --mount=type=cache,target=/usr/local/cargo/registry,id=dnsforge-cargo-registry-$TARGETARCH \
    --mount=type=cache,target=/src/target,id=dnsforge-target-$TARGETARCH <<EOF
set -eu
target=$( cat /target )
arch=${target%%-*}
linker=$arch-linux-gnu-gcc
export "CARGO_TARGET_$( printf '%s\n' "$target" | tr a-z- A-Z_ )_LINKER=$linker"
export "CC_$( printf '%s\n' "$target" | tr - _ )=$linker"
cargo build --release --locked --target "$target"
if [ "$TARGETARCH" = "$BUILDARCH" ]; then
  cargo test --release --locked --target "$target" --bins
fi
mkdir /out
cp "target/$target/release/dnsforge" /out/dnsforge
EOF
# What the packages depend on: the libraries the binary loads, and the newest
# version of glibc's symbols that it uses.
RUN <<EOF
set -eu
needed=$( readelf --dynamic --wide /out/dnsforge | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p' | sort )
for library in $needed; do
  case $library in
    libc.so.6 | libm.so.6 | libgcc_s.so.1 | ld-linux-* ) ;;
    * ) printf "the binary loads %s, which the packages don't depend on\n" "$library" >&2; exit 1 ;;
  esac
done
readelf --version-info --wide /out/dnsforge | grep -o 'GLIBC_[0-9][0-9.]*' \
  | sed 's/GLIBC_//' | sort -u -V | tail -n 1 >/out/glibc
EOF

FROM --platform=$BUILDPLATFORM goreleaser/nfpm:v2.49.2 AS packages
ARG TARGETARCH DNSFORGE_VERSION SOURCE_DATE_EPOCH
WORKDIR /src
COPY --from=build /out out
COPY examples examples
COPY release release
COPY LICENSE README.md ./
RUN <<EOF
set -eu
: "${DNSFORGE_VERSION:?the build needs DNSFORGE_VERSION}"
case $TARGETARCH in
  amd64 ) arch=x86_64 ;;
  arm64 ) arch=aarch64 ;;
esac
export ARCH=$TARGETARCH GLIBC=$( cat out/glibc )
mkdir /dist
nfpm package --config release/nfpm.yaml --packager deb --target /dist/
nfpm package --config release/nfpm.yaml --packager archlinux --target /dist/
name=dnsforge-$DNSFORGE_VERSION-$arch-linux
mkdir "/tmp/$name"
cp out/dnsforge examples/example.rhai LICENSE README.md "/tmp/$name/"
tar -C /tmp -czf "/dist/$name.tar.gz" "$name"
EOF

FROM scratch AS dist
COPY --from=packages /dist/ /
