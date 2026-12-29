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

## Offline package graphs

Build with `cargo build --locked` using Rust 1.89 or later for file locking.
Run `atto-package` from a stable, trusted project directory. The
[package dependencies v1 target](https://github.com/atto-lang/atto-spec/blob/main/language/package-dependencies-v1.md)
uses `.atto.pkg.toml` with a `[package]` name such as `@acme.bar.app` and
an exact version such as `1.0.0`. This differs from the older `[project]`
entry-point example above. The library exports `run`, `install` and `build_plan`.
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
| `install --refresh` | Explicitly regenerate a lock. Include `--zed` for a Zed selection |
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
`archives/<sha256>.tar.gz` for each package. This local staging layout belongs
to this tool. For new or refreshed manager installations the specified
executable runs `validate --manifest .zpkg.toml --lock .zpkg.lock --require-lock`.
The read-only `lock project` assumes the caller already validated that selection.
The adapter reads Atto identities from archive root manifests and requires exact
version agreement and graph closure. It assumes trusted registry selection,
publisher authorization and coordinate mapping. It does not verify signatures.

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
ZIP, extended tar headers, mixed ecosystems and wrapper directories are unsupported.

### Build comparison

Provide a TOML config with nonempty string fields `target`, `compiler`,
`backend`, `linker`, `runtime`, `profile` and `linkage`. Config paths are
relative to the caller's working directory. The entire file is hashed.
The comparison reports source-tree changes, changed manager bindings, live
path packages, removals and downstream effects. Optional `interface.oresi`
files inside locked trees are fingerprinted as bytes after a v1 header check.
The tests use the [LLVM scalar fixture](https://github.com/atto-lang/atto-source.llvm/pull/2270)
and [JS digest vectors](https://github.com/atto-lang/atto-source.js/pull/1132).
The report is advisory. It never authorizes ABI compatibility or binary reuse.

Run `cargo test --locked --all-targets -- --nocapture` for the graph, CLI,
concurrency and timing tests. Zed invocation tests use a local test double.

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
