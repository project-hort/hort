#!/bin/sh
case "${0##*/}" in
    fake-trivy-flood)
        exec head -c 1048576 /dev/zero
        ;;
    fake-trivy-report)
        # Each invocation appends one line — the subcommand, the directory
        # it was pointed at (the last argument), and the regular files
        # under that directory — so a test can assert which targets ran and
        # that they read one tree. A per-subcommand report wins over the
        # shared one, which is how one test answers `fs` and `rootfs`
        # differently over the same bytes.
        here=$(dirname "$0")
        for arg in "$@"; do last=$arg; done
        files=$(cd "$last" && find . -type f | sort | tr '\n' ' ')
        printf '%s %s %s\n' "$1" "$last" "$files" >>"$here/invocations.log"
        if [ -f "$here/report-$1.json" ]; then
            exec cat "$here/report-$1.json"
        fi
        exec cat "$here/report.json"
        ;;
    fake-trivy-hang)
        exec sleep 30
        ;;
    *)
        printf 'unknown fake Trivy mode: %s\n' "$0" >&2
        exit 2
        ;;
esac
