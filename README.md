# Atto package validation and offline installation

Read a canonical .atto.pkg.toml and resolve its declared main source within the project directory. Reject absolute paths, traversal and symlink escapes.

## Input

Pass the path to the package manifest. This validator supports schema_version 1 with project name, version, root set to ".", and entrypoints.main.

## Run

```sh
cargo run --locked -- examples/demo/.atto.pkg.toml </dev/null
```

Expected stdout:

```text
example 0.1.0
main src/main.atto
```

Run the tests with `cargo test --locked`.

## Native host manifest validation
Local graph preview accepts [dependencies] entries mapping names to strict subdirectories containing .atto.pkg.toml. Maximum 32 levels and 128 manifests. Unknown top-level sections fail closed. Use a read-only project snapshot.

A [native] entry maps one package name to its lowercase SHA-256 string. The default and --profile tenant deny native declarations throughout the graph. A host may pass MANIFEST --profile regular --allow-native NAME SHA256 with an independently trusted digest. Every declaration must match. This validates declarations only. The ABI installer verifies artifact bytes.

## Offline package graphs

Build with `cargo build --locked` using Rust 1.89 or later for file locking.
Run `atto-package` from a stable, trusted project directory. The
[package dependencies v1 target](https://github.com/atto-lang/atto-spec/blob/main/language/package-dependencies-v1.md)
uses `.atto.pkg.toml` with a `[package]` name such as `@acme.bar.app` and
an exact version such as `1.0.0`. This differs from the older `[project]`
entry-point example above. The library exports `run`, `install`, `verify_binary`, `verify_receipts`, `compile_pinned` and `build_plan`.
The original `cargo run --example lock --` read-only commands remain available.

| atto-package arguments | Behavior |
| --- | --- |
| `lock print` | Print a candidate vendor-only lock |
| `lock project` | Compare prevalidated Zed archives with existing vendor folders and print a candidate lock |
| `lock --check` or `lock check` | Verify canonical bytes, exact closure, manager binding and tree contents |
| `deps` | Verify and list dependencies before consumers |
| `why @acme.net.http` | Verify and show a shortest path from the root |
| `install` or `install --offline` | Publish a missing vendor lock or verify the existing selection |
| `install --zed /absolute/path/to/zed` | Run Zed validation and install the local archive selection |
| `install --locked` or `install --frozen` | Require an existing lock. May restore missing cached objects without changing lock bytes |
| `install --refresh` | Explicitly regenerate a lock. Include `--zed` or `--trust` for a Zed selection |
| `verify-binary TARGET LOCK.json ARCHIVE.zip` | Check a binary archive without executing it |
| `build-plan CONFIG [BASELINE_DIR BASELINE_CONFIG]` | Compare verified input graphs and report reasons for rechecking packages |

All operations are offline. Commands print results on stdout. Errors go to
stderr with status 2. The installed executable is `atto-package`. A top-level
`atto` launcher is outside this change.

### Installation and trust

For vendor-only generation declare `"@acme.net.http" = "1.4.2"` in
`[dependencies]` and put that package in `vendor/acme.net.http/`.
Local path dependencies remain live, including explicitly declared sibling
directories. Their reachable versioned dependencies must still be locked.

For Zed, supply a trusted `.zpkg.toml`, a package-only v1 `.zpkg.lock` and
`archives/<sha256>.tar.gz` for each package. The Rust adapter uses
`zed-interfaces` to parse the manager manifest and lock, and `zed-lib` to
check direct SemVer requirements. Atto still requires exact versions. Workspaces,
build dependencies and non-package lock extensions are outside this profile.
The adapter uses the same library revisions as
[zed-cli](https://github.com/zed-pkg/zed-cli/tree/1515f641a44991a1dc6e16df518cdaa684361681).

New or refreshed manager installations require at least one of the following
options. They can be combined.

- `--zed /absolute/path/to/zed` runs the trusted executable with
  `validate --manifest .zpkg.toml --lock .zpkg.lock --require-lock`.
  This path assumes trusted publishers and registry mappings.
- `--trust /absolute/path/to/policy.toml` requires the caller's independent
  publisher policy and signed metadata for every selected package. Pass this
  option on every invocation requiring signature checks, including frozen
  installs. The option is never inferred from project files.

The policy contains one entry per approved Atto identity. Replace the example
key with the independently verified multibase Ed25519 public key.

```toml
[package."@acme.net.http"]
coordinate = "acme/http"
registry = "https://registry.example.org"
key_id = "release-1"
public_key = "zREPLACE"
```

Supply a TOML serialization of Zed's `SignedVersionV1` at
`archives/<sha256>.signed.toml`. This staging convention is local to Atto.
The policy pins the manager coordinate, registry string, key ID and public
key. Zed's signature covers the version attestation, including the archive
digest, size, format, revision, tag and mirrors. The archive binds the Atto
identity through its manifest. The registry string is checked separately.
Key distribution, revocation updates and the policy's own integrity remain
the caller's responsibility. Plain `lock check` verifies the existing lock
and tree bytes only.

For rotation, replace the two single-key fields with a list in the same
package table. Supply distinct verified public keys for each key ID.

```toml
keys = [
  { key_id="release-1", algorithm="ed25519", public_key_multibase="zOLD", state="retired" },
  { key_id="release-2", algorithm="ed25519", public_key_multibase="zNEW", state="active" }
]
```

With `--trust`, active keys can sign new selections. Retired keys can
only restore an existing matching lock without `--refresh`. Revoked keys
are denied even on warm installs. Use a trusted prior lock and current
policy on every install. The installer cannot detect policy rollback.

### Shared archives

Pass `--archive-store /absolute/existing/directory` to reuse compressed
archives across projects within one trust domain. The installer verifies
size and digest on each hit. A miss reads the project archive and publishes
a verified copy without overwriting existing files. A corrupt hit fails
closed. Signatures remain project inputs. Sharing is opt-in and only applies
to compressed archives. Extracted objects and locks remain project-local.
A failed installation may leave verified but unreferenced archives.

The installer checks each archive's size and digest before staging regular
files in a private temporary directory. It verifies the Atto tree digest and
publishes objects in `.atto/objects/<tree_sha256>`. Commit the project lock
files and keep this local cache out of source control. Cooperating writers
serialize on `.atto/install.lock`. A same-directory atomic replacement of
`.atto.lock` commits the selection after graph verification. Failed installations
can leave unreferenced objects. Existing corrupt objects are rejected.
A Zed refresh rejects changed contents for a retained name and version.
This comparison covers adjacent locks only. Always review manager and Atto
lock changes together. A changed manager file invalidates the previous pair.

Inputs must remain stable against external writers. The lock does not protect
against a hostile filesystem or guarantee power-loss durability. Limits include
64 KiB per file or compressed archive, 8 MiB expanded per archive, 4,096 tree
entries, 255 bytes per tree path, 512 packages and 64 levels including the root.
The archive reader accepts simple tar.gz files with portable relative names.
Source ZIPs, extended tar headers, mixed ecosystems and wrapper directories are unsupported.

### Binary archive verification

`atto-package verify-binary TARGET LOCK.json ARCHIVE.zip` checks a Zed
binary package against the current verified project and an independently
trusted `BinaryArtifactLockV1` JSON file. It requires the exact manager
coordinate, version, registry, tag, revision and target. It verifies archive
size and digest before reading members, then checks the canonical Zed
descriptor, sibling manifest, repository, entry points, file hashes and
executable modes. This command accepts ordinary single-volume ZIP files
without archive comments, explicit directory entries or symlinks. It limits
archives to 4,096 members, 32 MiB compressed and 32 MiB expanded.

The binary lock itself must be obtained through a trusted channel. This
command does not validate attachment signatures or proof receipts, extract
files, load code, inspect machine instructions or establish ABI compatibility.
The result applies only to the inspected bytes. A compiler must separately
approve its target, toolchain and execution contracts before linking.

### Offline APB0 replay

```sh
atto-package verify-receipts /absolute/verifier snapshot proof.apb 7 model
```

Use an independently trusted [APB0 verifier](https://github.com/atto-lang/atto-formal-verification/commit/a55748f85a4b38d153f5c0fd2f11df16adfb2aee)
and stable inputs. Supply the epoch and target from consumer policy.
The snapshot must contain the exact project `.zpkg.lock`, numbered archives
and MIR files, and a dependency-first `consumer.plan` with explicit edges
in column seven (sorted comma-separated prior indices or `-`). The adapter
matches 1–32 packages to the locked trees and checks every dependency edge.
Live path dependencies are unsupported. Only the verifier executes.
Success establishes the disjoint-bytes host model for the supplied inputs.
It does not prove that MIR came from a compiler or establish ownership safety.
Run `bash tests/replay.sh /path/to/experiments target/debug/atto-package`
on Linux with the linked revision to exercise a synthetic two-package proof.

### Native scalar consumer

```sh
atto-package compile-pinned /absolute/oresc @org.project.math@1.0.0 "$PAIR_SHA256" app.atto checked
```

Use a trusted [native compiler](https://github.com/atto-lang/atto-source.rs/commit/f95b1820c78f3fc780e398239d2b475adb968749)
and an independently authenticated pair pin for this release. The pin is
the lowercase SHA-256 of `atto-native-pair-v1:HEADER_HASH:OBJECT_HASH`,
using lowercase hex SHA-256 values and no newline. An exact direct locked
package must contain `library.atto.h` and `library.o` at its root.
The adapter checks the Zed identity and SC-01 v2 ABI. The compiler checks
canonical encoding, native target and scalar calls via `--use-pinned`.
On success the output directory contains `app.o`, the original `library.o`
and a candidate `.atto.build.lock`. The command prints its SHA-256. Keep
the project, compiler, cache and output parent stable. Each package input,
application source, record and object is limited to 64 KiB. The compiler
executable is hashed separately. This command never links or runs the objects.

#### Frozen builds and consumer reuse

This experimental build lock covers one SC-01 v2 direct dependency and
one target per output directory. It records both package identities, target,
compiler executable, application source, header, source lock, pair pin and
consumer object. It does not replace `.atto.lock`.

- To reproduce a reviewed build, copy its record to the project root and
  append `--frozen "$BUILD_LOCK_SHA256"`. The command checks inputs before
  execution and compares the entire output record before publication.
- To reuse a previously compiled consumer, append
  `--reuse previous-output "$PREVIOUS_LOCK_SHA256"`. Supply the current
  dependency's independent pair pin as usual. The previous build record
  and cached app object are verified before use. No compiler process runs.
  A changed library implementation can be relinked with the same consumer
  when the header, identities, source, target and compiler are unchanged.
  The resulting record binds the current graph and replacement pair.
- Combine the options in that order to enforce the current build lock
  during reuse. A mismatch fails without publishing an output directory.

Take both expected hashes from a trusted build or release channel. Never
derive trust from the cache itself. Only use this path with the linked
SC-01 compiler contract in a fixed native environment. Dynamic toolchain
dependencies and final linker output are outside the record. The scalar
consumer compiles from a single header and application source. General
generic, inline and multi-package reuse require separate compiler support.

The Linux test `bash tests/scalar.sh /absolute/oresc target/debug/atto-package`
links and runs locally generated examples after removing dependency source.
For the full Linux suite, set `ATTO_TEST_ORESC` and `ATTO_TEST_ZED` to
absolute executable paths and run
`cargo test --locked --all-targets -- --include-ignored`.

### Build comparison

Provide a TOML config with nonempty string fields `target`, `compiler`,
`backend`, `linker`, `runtime`, `profile` and `linkage`. Config paths are
relative to the caller's working directory. The entire file is hashed.
The comparison reports source-tree changes, changed manager bindings, live
path packages, removals and downstream effects. Optional `interface.oresi`
files inside locked trees are fingerprinted as bytes after a v1 header check.
Native `library.atto.h` files get a separate byte fingerprint. A changed object
with a stable header still triggers downstream rechecks.
The tests use the [LLVM scalar fixture](https://github.com/atto-lang/atto-source.llvm/pull/2270)
and [JS digest vectors](https://github.com/atto-lang/atto-source.js/pull/1132).
The report is advisory. It never authorizes ABI compatibility or binary reuse.

Run `cargo test --locked --all-targets -- --nocapture` for the graph, CLI,
concurrency and timing tests. The default suite includes a Zed invocation test double and
the pinned Rust libraries. To exercise a compiled Zed executable separately,
run `ATTO_TEST_ZED=/absolute/path/to/zed cargo test --locked external_zed_validation -- --ignored`.

## CLI contract

Standalone source invocation: `cargo run --locked -- examples/demo/.atto.pkg.toml </dev/null`. Validates local project entrypoint admission, not dependency resolution or package distribution. The project manifest and CLI packaging descriptor are distinct. No qualified launcher route is established.

### Specification and qualification

Follow candidate v1 [command inventory](https://github.com/atto-lang/atto-cli-spec.md/blob/35de2dfed406db2ad4b74a78ce99ae7b6ff81362/spec/commands-v1.md), [dispatch](https://github.com/atto-lang/atto-cli-spec.md/blob/35de2dfed406db2ad4b74a78ce99ae7b6ff81362/spec/dispatch-v1.md), [Rust layout](https://github.com/atto-lang/atto-cli-spec.md/blob/35de2dfed406db2ad4b74a78ce99ae7b6ff81362/spec/repository-layout-v1.md), [distribution](https://github.com/atto-lang/atto-cli-spec.md/blob/35de2dfed406db2ad4b74a78ce99ae7b6ff81362/spec/cli-manifest-v1.md) and [conformance](https://github.com/atto-lang/atto-cli-spec.md/blob/35de2dfed406db2ad4b74a78ce99ae7b6ff81362/spec/conformance-v1.md). The [recovered command reference PR](https://github.com/atto-lang/atto-cli-spec.md/pull/6) is a separate draft inventory. Source invocation above is README evidence, not a complete parser audit or executed qualification. Component-specific arguments belong to the Rust component; document all options, defaults, input/output and exit contracts before release. A descriptor or a help response alone is not managed release admission; direct and launcher-mediated real operations require executed positive and negative fixtures. Unsupported/not-executed are not passes.

<!-- atto-cli-bootstrap:begin -->

## AttoLang CLI component

AttoLang package management CLI.

### Responsibilities

Package manifests, dependency resolution and reproducible package builds.

### Command-line interface

Target launcher interface:

```bash
atto package --help
```

Command availability depends on implementation,
launcher registration and release qualification.

### Architecture requirements

- All user-facing executables must be written in Rust.
- Use flags-2-env for command-line argument parsing.
- Maintain a versioned .cli-flags.toml.
- Use atto-cli-core.rs for shared CLI infrastructure.
- Support independent installation and versioning.
- Support delegation from the canonical atto launcher.
- Preserve argument ordering, boundaries and exit codes.
- Do not require Python for CLI execution.
- Preserve explicit error handling.
- Reject unsupported operations instead of silently succeeding.

### Installation and distribution

Qualified components should support:

- Atto managed component catalogs.
- Versioned HTTPS release archives.
- Homebrew, where an approved package exists.
- Local Rust source builds.

Installation instructions must distinguish available
release channels from planned distribution methods.

### Testing and conformance

Maintain appropriate:

- Rust unit tests.
- Integration tests.
- CLI argument parsing tests.
- Positive and negative acceptance tests.
- Property-based tests.
- Direct executable conformance tests.
- Launcher-mediated conformance tests.
- Cross-backend equivalence tests.
- Formal models and verification where applicable.

Tests must distinguish:

- PASSED
- FAILED
- UNSUPPORTED
- NOT_EXECUTED
- INCONCLUSIVE

A source-only check, skipped test or zero-step CI
workflow does not establish executable conformance.

### Repository metadata

| Property | Desired value |
| --- | --- |
| Repository | atto-lang/atto-package.rs |
| Language | Rust |
| Category | package-manager |
| Homepage | https://atto-lang.github.io |
| Topics | atto-lang, rust, cli, developer-tools, package-manager |

### Related repositories

- [AttoLang](https://github.com/atto-lang)
- [atto-cli](https://github.com/atto-lang/atto-cli)
- [atto-cli-core.rs](https://github.com/atto-lang/atto-cli-core.rs)
- [atto-spec](https://github.com/atto-lang/atto-spec)
- [atto-cli-spec.md](https://github.com/atto-lang/atto-cli-spec.md)
- [atto-cli-conformance](https://github.com/atto-lang/atto-cli-conformance)
- [atto-platform-conformance](https://github.com/atto-lang/atto-platform-conformance)
- [atto-tooling-conformance](https://github.com/atto-lang/atto-tooling-conformance)
- [atto-formal-verification](https://github.com/atto-lang/atto-formal-verification)
- [flags-2-env](https://github.com/flags-2-env/flags-2-env)

### Implementation status

Consult the repository implementation, exact-commit
test evidence and qualified release catalog.

This documentation does not independently establish
feature availability or backend parity.

<!-- atto-cli-bootstrap:end -->

### Trusted Linux host

After building atto-native-deps-abi.c PR 1, use its absolute build/pinned
path and a private absolute store path. The host controls all command arguments.
Never let a tenant invoke this command. Use a trusted digest for the current
target. An immutable project graph is checked again before each invocation.

```sh
atto-package .atto.pkg.toml --profile regular --allow-native math "$hash" --host "$helper" "$store" install build/math.so
atto-package .atto.pkg.toml --profile regular --allow-native math "$hash" --host "$helper" "$store" call maximum 42 6
```

Linux native dispatch replaces the launcher with the admitted helper using
exec. The supervising caller can cancel the active helper by PID and must
wait for termination. This does not undo side effects or manage independent
processes created by a library. Other systems reject this host mode.

For a borrowed byte input, replace the final call arguments with
`call-bytes SYMBOL LENGTH` and pipe exactly LENGTH bytes followed by EOF.
The canonical decimal count ranges from 0 to 16777216. The manager admits the
graph before passing stdin to the pinned helper, which checks the frame
before loading the library. Apply a host deadline across the whole process.

For a persistent worker, use `serve-bytes SYMBOL` after the same trusted
`--host HELPER STORE` arguments. The manager admits the manifest and grant
once per worker, then replaces itself with the helper. Keep inputs immutable
until shutdown. Revoke by stopping the process and require fresh admission
for any replacement. Only regular hosts can start a worker. Use the updated
atto-native-deps-abi.c helper and its length-prefixed byte protocol.

### Linux buffer-returning modules

For an ABI 1.2 one-shot buffer call the trusted regular host supplies an
absolute, immutable native lock, separate from the vendor dependency lock.
Keep the manifest, lock and store under host control. The manifest still
needs the exact digest under [native]. The lock has exactly six strings.
Use the current host architecture (x86_64 or aarch64 in the test matrix).

```toml
package = "reverse"
target = "linux-x86_64"
abi = "1.2"
sha256 = "REPLACE_WITH_APPROVED_LOWERCASE_SHA256"
symbol = "reverse_blocking"
signature = "bytes->bytes"
```

```sh
native_host() {
  atto-package "$manifest" --profile regular --allow-native reverse "$digest" \
    --host "$helper" "$store" --native-lock "$lock" "$@"
}
native_host install "$image"
printf abc | native_host call-buffer reverse_blocking 3 | od -An -tx1
# 03 00 00 00 63 62 61
```

Both operations validate the lock and dependency graph before exec. Only
the regular host chooses executables and permissions. A raw call-buffer
without a lock is rejected. Supply exactly 0 through 16777216 input bytes
and EOF. Require successful exit and a single little-endian u32 length
followed by exactly that many bytes (up to 1048576). Apply a host deadline
and reap the process on cancellation. This is separate from serve-bytes.

### Multiple locked buffer packages

For two through 128 modules the same operator lock can contain a version
and a list of full records. Each record has the six fields above.

```toml
schema_version = "1"

[[modules]]
package = "reverse"
target = "linux-x86_64"
abi = "1.2"
sha256 = "REPLACE_WITH_REVERSE_DIGEST"
symbol = "reverse_blocking"
signature = "bytes->bytes"

[[modules]]
package = "bits_codec"
target = "linux-x86_64"
abi = "1.2"
sha256 = "REPLACE_WITH_CODEC_DIGEST"
symbol = "invert_blocking"
signature = "bytes->bytes"
```

Every package must appear exactly once in the lock. Its digest must agree
with every declaration across the root and local dependencies. Missing or
unused records, conflicting pins and malformed records reject the entire
request. For each install or call, supply only the selected package and
digest to --allow-native. The worker receives just that grant. Switching
exports or packages requires a new admission. Legacy calls and the
single-record lock keep the original single-package restriction. A tenant
cannot use either lock format.
