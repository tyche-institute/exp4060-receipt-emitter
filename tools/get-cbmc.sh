#!/bin/bash
# get-cbmc.sh <file.deb> <dest-folder> -- check a CBMC package against the pinned SHA-256 and unpack it WITHOUT
# installing (dpkg-deb -x), for a shared machine. Prints the environment lines: LD_LIBRARY_PATH for both runners, PATH
# for tools/run-modular.sh (it takes cbmc, goto-cc and goto-instrument from PATH, or from CBMC_DIR), CBMC for
# tools/run-proofs.sh.
# Bet B05, 06.12.2026. Pinned values (the source of each in brackets):
#   ubuntu-24.04-cbmc-6.11.0-Linux.deb   b3721aa541038384d7801ea3aeabbcddc3e8845ac8f1cbff637cf8dec7481ac8  (GitHub release page)
#   cbmc_5.95.1-4ubuntu1_amd64.deb       3fb00df334463066b8e5a20435197c20c31de6476feb04c47f63170039006be1  (Ubuntu 24.04 index)
#   minisat_2.2.1-8build1_amd64.deb      5a5b0ca60d614caf9ab4c788e80358c95ce5f14277742f9f0a4e1305cae964ef  (needed by 5.95.1)
#   cadical_1.7.4-1_amd64.deb            3d2a5a3b5285efb4ed5145bfb50415e1e0fe7d8b0a52e0c8d6022fedf3cdb562  (optional)
set -eu
deb=$1; dest=$2
sum=$(sha256sum "$deb" | cut -d' ' -f1)
case "$sum" in
  b3721aa541038384d7801ea3aeabbcddc3e8845ac8f1cbff637cf8dec7481ac8|3fb00df334463066b8e5a20435197c20c31de6476feb04c47f63170039006be1|5a5b0ca60d614caf9ab4c788e80358c95ce5f14277742f9f0a4e1305cae964ef|3d2a5a3b5285efb4ed5145bfb50415e1e0fe7d8b0a52e0c8d6022fedf3cdb562) ;;
  *) echo "REFUSED: $deb has sha256 $sum, not a pinned value" >&2; exit 1 ;;
esac
mkdir -p "$dest"
dpkg-deb -x "$deb" "$dest"
echo "unpacked $deb ($sum) into $dest"
echo "export LD_LIBRARY_PATH=$(cd "$dest" && pwd)/usr/lib"
echo "export PATH=$(cd "$dest" && pwd)/usr/bin:\$PATH"
echo "export CBMC=$(cd "$dest" && pwd)/usr/bin/cbmc"
