#!/bin/bash
# armhf-cpp.sh <out dir> <mount>... -- <cpp flag>... -- <file.c>...
# Preprocesses each C file for armhf with the gcc of the image exp4060-armhf-cpp (tools/armhf/Dockerfile) and writes
# <out dir>/1.i, 2.i, ... in the order of the files. Every <mount> is a folder that holds the files, the include
# folders or the out dir; it is mounted at the same path. One container start per call, no network in the container.
# Another preprocessor for the same target can take the place of this script: set ARM_CPP for tools/run-modular.sh.
#   ARMHF_IMAGE=<tag>         the image to run (default exp4060-armhf-cpp:3.21), for example an image built without
#                             the version pins of tools/armhf/Dockerfile
#   armhf-cpp.sh --describe   prints 1 line for the header of RESULTS.md: the image tag, the local image id and the
#                             top line of "gcc --version" in the image
set -eu
IMAGE=${ARMHF_IMAGE:-exp4060-armhf-cpp:3.21}
if [ "${1:-}" = --describe ]; then
    id=$(docker image inspect --format '{{.Id}}' "$IMAGE")
    gv=$(docker run --rm --platform linux/arm/v6 --network none "$IMAGE" gcc --version | sed -n 1p)
    echo "image $IMAGE, local image id $id, gcc: $gv"
    exit 0
fi
out=$1; shift
mounts=(); seen=" "
while [ "$1" != -- ]; do case $seen in *" $1 "*) ;; *) mounts+=(-v "$1:$1"); seen="$seen$1 ";; esac; shift; done; shift
flags=(); while [ "$1" != -- ]; do flags+=("$1"); shift; done; shift
[ $# -gt 0 ] || { echo "armhf-cpp.sh: no files" >&2; exit 2; }
# inside: <out> <n> <file 1> ... <file n> <flags>...   (busybox sh: no arrays, so the files go into f1 ... fn)
exec docker run --rm --platform linux/arm/v6 --network none --user "$(id -u):$(id -g)" "${mounts[@]}" "$IMAGE" sh -c '
    out=$1; n=$2; shift 2
    i=0; while [ "$i" -lt "$n" ]; do i=$((i+1)); eval "f$i=\$1"; shift; done
    i=0; while [ "$i" -lt "$n" ]; do i=$((i+1)); eval "f=\$f$i"; gcc -E "$@" "$f" -o "$out/$i.i" || exit 1; done
' sh "$out" "$#" "$@" "${flags[@]}"
