#!/bin/sh
# Test fixture: lists the DA_* env keys the sample can see.
echo "SECOND_RAN"
env | sed -n 's/^\(DA_[A-Za-z0-9_]*\)=.*/SEEN \1/p' | sort
