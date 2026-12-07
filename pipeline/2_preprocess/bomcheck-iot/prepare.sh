#!/bin/sh
# Optional: unpack an image and print what the evidence layer sees, without checking any BOM.
#   sh prepare.sh <image> <outdir>
set -eu
bomcheck generate --image "$1" --out "$2"
