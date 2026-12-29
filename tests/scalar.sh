#!/usr/bin/env bash
# Linux, trusted native oresc and atto-package binaries, system C linker.
set -euo pipefail
compiler=$(realpath "${1:?oresc}")
pkg=$(realpath "${2:?atto-package}")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
name=@org.project.math
dir=vendor/org.project.math
mkdir -p "$dir"
printf '[package]\nname="@org.project.app"\nversion="1.0.0"\n[dependencies]\n"%s"="1.0.0"\n' "$name" >.atto.pkg.toml
printf '[package]\nname="%s"\nversion="1.0.0"\n' "$name" >"$dir/.atto.pkg.toml"
echo 'pub fnc main(): int { return bump(41); }' >app.atto
deny() {
    if "$pkg" compile-pinned "$compiler" "$1" "$2" app.atto denied "${@:4}" 2>err; then exit 1; fi
    grep -Fq "$3" err
    test ! -e denied
}
link_test() {
    cc -Wl,-z,text "$1/app.o" "$2/library.o" -o app
    result=0
    ./app || result=$?
    test "$result" = "$3"
}
hash() { sha256sum "$1" | cut -d' ' -f1; }
for i in 1 2 3; do
    echo "pub fnc bump(int x): int { return x + $i; }" >dep.atto
    if [[ $i == 3 ]]; then echo 'pub fnc bump(): int { return 42; }' >dep.atto; fi
    "$compiler" --emit-library pkg "$name" dep.atto "v$i" >"pin$i"
    rm dep.atto
    cp "v$i"/library.* "$dir/"
    pin=$(printf 'atto-native-pair-v1:%s:%s' "$(hash "$dir/library.atto.h")" "$(hash "$dir/library.o")" | sha256sum | cut -d' ' -f1)
    test "$pin" = "$(cat "pin$i")"
    if [[ $i != 1 ]]; then
        if "$pkg" lock --check; then exit 1; fi
    fi
    "$pkg" install --refresh
    deny "$name@1.0.1" "$pin" 'direct locked dependency'
    if [[ $i == 3 ]]; then
        deny "$name@1.0.0" "$pin" 'consumer inputs' --reuse checked1 "$lock1"
        deny "$name@1.0.0" "$pin" call_arity
        break
    fi
    if [[ $i == 2 ]]; then
        deny "$name@1.0.0" "$(cat pin1)" 'pin mismatch' --reuse checked1 "$lock1"
        deny "$name@1.0.0" "$pin" 'frozen build inputs' --frozen "$lock1"
        "$pkg" compile-pinned "$compiler" "$name@1.0.0" "$pin" app.atto reused --reuse checked1 "$lock1" | grep ' reused '
        cmp checked1/app.o reused/app.o
        cmp "$dir/library.o" reused/library.o
        link_test reused reused 43
    fi
    "$pkg" compile-pinned "$compiler" "$name@1.0.0" "$pin" app.atto "checked$i"
    cmp "$dir/library.o" "checked$i/library.o"
    link_test "checked$i" "checked$i" "$((41+i))"
    if [[ $i == 1 ]]; then
        cp checked1/.atto.build.lock .
        lock1=$(hash .atto.build.lock)
        "$pkg" compile-pinned "$compiler" "$name@1.0.0" "$pin" app.atto frozen --frozen "$lock1"
        cmp checked1/app.o frozen/app.o
        deny "$name@1.0.0" "$pin" 'build lock pin mismatch' --reuse frozen "$pin"
        echo bad >frozen/app.o
        deny "$name@1.0.0" "$pin" 'cached object changed' --reuse frozen "$lock1"
        cp app.atto backup
        echo changed >app.atto
        deny "$name@1.0.0" "$pin" 'consumer inputs' --reuse checked1 "$lock1"
        mv backup app.atto
    else
        cmp checked2/.atto.build.lock reused/.atto.build.lock
    fi
done
cmp v1/library.atto.h v2/library.atto.h
link_test checked1 checked2 43
echo 'SC-01 consumer, replacement, relink and rejection checks passed'
