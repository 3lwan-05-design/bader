#!/bin/sh
cd "$(dirname "$0")" || exit 1
echo "BADER Store — one site, all devices"
echo "Close this window = stop the site."
node bader-server.js
