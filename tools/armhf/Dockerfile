# The C preprocessor and the C library headers for the 32-bit ARM model of the proofs (ARCH=arm in
# tools/run-modular.sh): Alpine Linux 3.21 for armhf (ARMv6 hard float, musl 1.2.5) with gcc 14.2.0, the compiler line
# the board program is built with. Only the preprocessor (gcc -E) and the headers are used.
# Build:  docker build --platform linux/arm/v6 -t exp4060-armhf-cpp:3.21 tools/armhf
# Needs qemu-user binfmt for 32-bit ARM on a host of another architecture
# (for example: docker run --privileged --rm tonistiigi/binfmt --install arm).
#
# Pins: the base image is alpine 3.21.10 for linux/arm/v6, by the digest of its platform manifest; the 4 packages by
# the versions of the image the proofs of version 1.3.0 were run with, as build arguments with these defaults.
# Alpine keeps only the latest build of each package in a branch, so a pinned build fails once one of the 4 is
# replaced. Then build without the pins (each argument empty: apk takes the version it serves):
#   docker build --platform linux/arm/v6 --build-arg GCC_VERSION= --build-arg MUSL_DEV_VERSION= \
#       --build-arg OPENSSL_DEV_VERSION= --build-arg LINUX_HEADERS_VERSION= -t exp4060-armhf-cpp:3.21 tools/armhf
# and compare the sha256 of the preprocessed files with those of the recorded run: tools/run-modular.sh writes them
# into each <row>.steps.log and, for an arm table, into results/<folder>/preprocessed.sha256 (one line per file:
# sha256, then <id>[.sanity]/<n>.i). Each sha256 is taken over the preprocessed text with the folder prefixes of the
# tree and of the source replaced by @TREE@ and @SRC@, so it does not depend on where the tree lies. Equal hashes mean
# that CBMC read the same C text.
FROM alpine:3.21@sha256:d856fc949e41297738add58cff8e7d0f9f782c5907a2f942901a0452c8e0afc4
ARG GCC_VERSION=14.2.0-r4
ARG MUSL_DEV_VERSION=1.2.5-r12
ARG OPENSSL_DEV_VERSION=3.3.7-r2
ARG LINUX_HEADERS_VERSION=6.6-r1
RUN apk add --no-cache "gcc${GCC_VERSION:+=$GCC_VERSION}" "musl-dev${MUSL_DEV_VERSION:+=$MUSL_DEV_VERSION}" \
        "openssl-dev${OPENSSL_DEV_VERSION:+=$OPENSSL_DEV_VERSION}" "linux-headers${LINUX_HEADERS_VERSION:+=$LINUX_HEADERS_VERSION}"
