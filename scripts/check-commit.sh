#!/bin/bash
set -e
set -x
echo Testing $(git log -1 --oneline)

# Compile imported packages and type-check leaf and unit-test packages without
# linking throwaway test binaries or running extra vet analyzers on each commit.
make unit-compile
