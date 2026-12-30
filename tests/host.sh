#!/bin/sh
set -eu
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
hash=$(printf '%064d' 0)
touch "$root/main.atto"
cat > "$root/.atto.pkg.toml" <<END
schema_version="1"
[project]
root="."
name="app"
version="1"
[entrypoints]
main="main.atto"
[native]
math="$hash"
END
cat > "$root/helper" <<'END'
#!/bin/sh
set -eu
test "$1 $2 $3 $6 $7 $8 $9" = 'regular math math call maximum 42 6'
touch "$5/called"
echo 42
END
chmod 700 "$root/helper"
invoke() {
    target/debug/atto-package "$root/.atto.pkg.toml" --profile "$1" --allow-native math "$hash" --host "$root/helper" "$root" call maximum 42 6
}
if invoke tenant; then exit 1; fi
test ! -e "$root/called"
test "$(invoke regular)" = 42
test -f "$root/called"

# The launcher must become the helper. A timeout sent to its PID must
# terminate the active operation, including when it ignores SIGTERM.
cat > "$root/helper" <<'END'
#!/bin/sh
trap '' TERM
echo "$$" > "$5/pid"
exec sleep 15
END
target/debug/atto-package "$root/.atto.pkg.toml" --profile regular --allow-native math "$hash" --host "$root/helper" "$root" call maximum 1 2 &
pid=$!
for i in $(seq 1 100); do
    if test -s "$root/pid"; then break; fi
    sleep 0.02
done
actual=$(cat "$root/pid")
kill -KILL "$pid"
status=0
wait "$pid" || status=$?
test "$status" = 137
test "$actual" = "$pid"

cat > "$root/helper" <<'END'
#!/bin/sh
set -eu
touch "$5/entered"
test "$#" = 8
test "$1 $2 $3 $6 $7 $8" = 'regular math math call-bytes sum 4'
cat > "$5/received"
END
bytes() {
    target/debug/atto-package "$root/.atto.pkg.toml" --profile "$1" --allow-native math "$hash" --host "$root/helper" "$root" call-bytes sum "$2"
}
printf '\000\377\200\012' > "$root/input"
if bytes tenant 4 < "$root/input"; then exit 1; fi
for n in 04 +4 -1 16777217 4294967296; do
    if bytes regular "$n" < "$root/input"; then exit 1; fi
done
test ! -e "$root/entered"
bytes regular 4 < "$root/input"
cmp "$root/input" "$root/received"

# The first argument of a host request must always identify a manifest.
# Subcommands belong exclusively to normal CLI dispatch.
rm "$root/entered"
for command in lock deps why install verify-binary build-plan verify-receipts compile-pinned; do
    status=0
    target/debug/atto-package "$command" --profile regular --allow-native math "$hash" --host "$root/helper" "$root" call-bytes sum 4 < "$root/input" 2>"$root/error" || status=$?
    test "$status" = 2
    grep -Fxq 'expected .atto.pkg.toml' "$root/error"
    test ! -e "$root/entered"
done

# The service consumes its framed input directly. The manager must forward
# the two action arguments verbatim, without a per-call length or stdin reads.
cat > "$root/helper" <<'END'
#!/bin/sh
set -eu
touch "$5/entered"
test "$#" = 7
test "$1 $2 $3 $6 $7" = 'regular math math serve-bytes sum'
test "$4" = "$(printf '%064d' 0)"
exec cat
END
service() {
    profile=$1
    package=$2
    digest=$3
    shift 3
    target/debug/atto-package "$root/.atto.pkg.toml" --profile "$profile" \
        --allow-native "$package" "$digest" --host "$root/helper" "$root" serve-bytes "$@"
}
reject_service() {
    status=0
    service "$@" < "$root/input" > "$root/out" 2> "$root/error" || status=$?
    test "$status" = 2
    test ! -s "$root/out"
    test ! -e "$root/entered"
}
reject_service tenant math "$hash" sum
reject_service regular math "$hash"
reject_service regular math "$hash" sum 4
reject_service regular other "$hash" sum
reject_service regular math "$(printf '%064d' 1)" sum
reject_service regular math bad sum
for symbol in '' '9sum' 'Sum' 'bad-name' '../sum' 'sum other' "$(printf '%064d' 0 | tr 0 a)"; do
    reject_service regular math "$hash" "$symbol"
done
service regular math "$hash" sum < "$root/input" > "$root/out"
test -e "$root/entered"
cmp "$root/input" "$root/out"
