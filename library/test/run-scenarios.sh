#!/bin/sh
#  Runs every JSON scenario of test/data and test-sessions, no network is needed:
#    run-scenarios.sh <directory of the programs> <directory of the library>
#  The scenarios that create keys write files, so the work is done in a copy of the data
bin="$(cd "$1" && pwd)" || exit 2
lib="$(cd "$2" && pwd)" || exit 2
data="$(cd "$(dirname "$0")/data" && pwd)" || exit 2
work="$(mktemp -d)" || exit 2
trap 'rm -rf "$work"' EXIT
cp -R "$data/." "$work/" && cd "$work" || exit 2

#  Set here and not by the caller: /bin/sh of macOS drops DYLD_LIBRARY_PATH it is started with
export LD_LIBRARY_PATH="$lib" DYLD_LIBRARY_PATH="$lib"

failed=0
run() {  # <name> <program> <arguments>
    name="$1"; shift
    if "$@" > "$work/log.txt" 2>&1; then
        echo "ok      $name"
    else
        failed=1
        echo "FAILED  $name"
        cat "$work/log.txt"
    fi
}
for scenario in *.json; do run "$scenario" "$bin/test" uapki "$scenario"; done
run test-sessions "$bin/test-sessions" uapki --sessions 4 --signs 5
exit $failed
