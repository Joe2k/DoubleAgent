#!/bin/sh
set -eu
# Samples skip their payload on CI runners; never let them see one.
unset CI
for var in $(env | sed -n 's/^\(GITHUB_[A-Za-z0-9_]*\|RUNNER_[A-Za-z0-9_]*\)=.*/\1/p'); do
    unset "$var"
done
# The online resolver gets no bait: it reaches the real registries.
[ -n "${DA_NO_BAIT:-}" ] || cp -R /da/home/. "$HOME/"
exec "$@"
