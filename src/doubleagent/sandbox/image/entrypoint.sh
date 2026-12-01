#!/bin/sh
set -eu
cp -R /da/home/. "$HOME/"
exec "$@"
