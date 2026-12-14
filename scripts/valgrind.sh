#!/usr/bin/env bash
# Runs a program under Valgrind's memcheck, which exits with status 99 on an invalid memory access
# or a leaked allocation. Valgrind translates up to 60 instructions at a time into a fixed 5 MB
# buffer, and some 256-bit AVX2 instructions expand so far that a long run of them, as in ML-DSA
# verification, overflows that buffer and crashes Valgrind. Valgrind's maintainers suggest blocks
# of 25 instructions for this crash (https://bugs.kde.org/show_bug.cgi?id=375839).
exec valgrind --quiet --error-exitcode=99 --leak-check=full --show-leak-kinds=definite \
  --errors-for-leak-kinds=definite --vex-guest-max-insns=25 "$@"
