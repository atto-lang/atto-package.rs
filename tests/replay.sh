#!/usr/bin/env bash
# Linux integration fixture for the experimental APB0 checker. Pass a trusted
# experiments directory from atto-formal-verification and a built atto-package.
set -euo pipefail
source_dir=$(realpath "${1:?path to trusted experiments directory}")
pkg=$(realpath "${2:?path to atto-package binary}")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
for file in verify_zed_v0 package_bound_receipt_v0 disjoint_bound_receipt_v0 rup_receipt_replay_v0 rup_kernel_v0 receipt_envelope_v0; do
  cp "$source_dir/$file.rs" .
done
rustc --edition=2021 verify_zed_v0.rs -o verifier
# Use the upstream test-only producer with synthetic ranges and MIR.
cp verify_zed_v0.rs producer.rs
cat >> producer.rs <<'RUST'

#[test]
fn make_fixture() {
    let dir = Path::new("snapshot");
    let inputs = load(dir).unwrap();
    let policy = Policy { epoch: 7, target: b"model", required_properties: pkg::DISJOINT_BYTES, fuel_per_node: 100000 };
    std::fs::write("proof.apb", pkg::tests::emit(&nodes(&inputs), &policy)).unwrap();
}
RUST
rustc --edition=2021 --test producer.rs -o producer
mkdir snapshot archives
printf 'version = 1\n' >.zpkg.lock
printf '[package]\nname = "@example.test.app"\nversion = "1.0.0"\n[dependencies]\n"@example.test.root" = "1.2.3"\n' >.atto.pkg.toml
for i in 0 1; do
  name=base
  if ((i)); then name=root; fi
  dir=vendor/example.test.$name
  mkdir -p "$dir"
  printf '[package]\norg = "example"\nname = "%s"\nversion = "1.2.3"\n' "$name" >"$dir/.zpkg.toml"
  printf '[package]\nname = "@example.test.%s"\nversion = "1.2.3"\n' "$name" >"$dir/.atto.pkg.toml"
  if ((i)); then
    printf '[dependencies]\n"example/base" = "=1.2.3"\n' >>"$dir/.zpkg.toml"
    printf '[dependencies]\n"@example.test.base" = "1.2.3"\n' >>"$dir/.atto.pkg.toml"
  fi
  archive=snapshot/$i.tar.gz
  tar --format=ustar -czf "$archive" -C "$dir" .atto.pkg.toml .zpkg.toml
  sha=$(sha256sum "$archive" | cut -d' ' -f1)
  cp "$archive" "archives/$sha.tar.gz"
  for ext in build mir artifact; do printf '%s' "$ext" >"snapshot/$i.$ext"; done
  cat >>.zpkg.lock <<LOCK

[[package]]
org = "example"
name = "$name"
version = "1.2.3"
sha256 = "$sha"
size = $(stat -c %s "$archive")
format = "tar.gz"
vcs_tag = "v1.2.3"
vcs_commit = "artifact-sha256:$sha"
source = "file:///trusted"
LOCK
done
cp .zpkg.lock snapshot/
printf 'example/base 8 0 4 4 8 -\nexample/root 8 0 4 4 8 0\n' >snapshot/consumer.plan
"$pkg" lock project >.atto.lock
./producer --exact make_fixture
replay(){ "$pkg" verify-receipts "$PWD/verifier" snapshot proof.apb "$@"; }
reject(){
  local code=0
  replay "$@" >out 2>err || code=$?
  [[ $code == 2 && ! -s out && -s err ]]
}
[[ $(replay 7 model) == "HOST_MODEL disjoint-bytes-v0 nodes=2" ]]
reject 8 model
reject 7 different
printf changed >snapshot/0.mir
reject 7 model
printf mir >snapshot/0.mir
sed -i 's/ 8 0$/ 8 -/' snapshot/consumer.plan
reject 7 model
grep -q 'proof dependency mismatch' err
printf '\n' >>snapshot/.zpkg.lock
reject 7 model
grep -q 'proof lock differs' err
echo 'PASS APB0 replay and rejection of stale epoch, target, MIR, edges and lock'
