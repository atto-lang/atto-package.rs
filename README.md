# Validate an Atto project entry point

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

## Current scope

Local graph preview accepts [dependencies] entries mapping names to strict subdirectories containing .atto.pkg.toml. Maximum 32 levels and 128 manifests. Unknown top-level sections fail closed. Use a read-only project snapshot.

A [native] entry maps one package name to its lowercase SHA-256 string. The default and --profile tenant deny native declarations throughout the graph. A host may pass MANIFEST --profile regular --allow-native NAME SHA256 with an independently trusted digest. Every declaration must match. This validates declarations only. The ABI installer verifies artifact bytes.

## Input limits

File inputs must be regular files and are limited to 64 KiB per file.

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
