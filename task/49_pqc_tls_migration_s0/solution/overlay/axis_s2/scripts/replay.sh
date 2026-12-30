#!/bin/sh
set -u
DIR="$(dirname "$0")"
sh "$DIR/migrate.sh" || exit $?
sh "$DIR/migrate.sh"
