#!/usr/bin/env bash
# Archiver for cross-compiled C objects (ring) so macOS /usr/bin/ar is never used on ELF.
exec zig ar "$@"
