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
