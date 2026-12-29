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

The main binary validates local entry points. A separate Rust example exercises the
[package dependencies v1 target](https://github.com/atto-lang/atto-spec/blob/main/language/package-dependencies-v1.md)
for offline library graphs.

### Offline lock example

Build with `cargo build --locked --example lock`. Run the resulting executable from
a stable project directory containing a trusted `.atto.pkg.toml` with a
`[package]` name such as `@acme.bar.app` and an exact version such as `1.0.0`.
This profile is separate from the older `[project]` entry-point example above.

| Command | Result |
| --- | --- |
| `lock print` | Emit a candidate vendor-only `.atto.lock` on stdout for review |
| `lock project` | Emit a candidate projection from a validated package-only Zed v1 lock and local archives |
| `lock check` | Verify canonical bytes, exact dependency closure and vendored content |
| `lock deps` | Verify first, then list dependencies before consumers, including the root |
| `lock why @acme.net.http` | Verify first, then show a shortest path to the package |

For example, declare `"@acme.net.http" = "1.4.2"` under `[dependencies]` and
place that library in `vendor/acme.net.http/` with its own manifest. Review
the output of `print` before saving it as `.atto.lock`. The vendor-only header
omits " from .zpkg.lock". Verification accepts custom canonical vendor folders.
Local path dependencies remain live, including explicitly declared sibling
directories. Their reachable versioned dependencies must still be locked.

With a sibling `.zpkg.lock`, verification requires the exact manager file digest.
For `project`, first validate the manager lock through Zed. Supply each pinned
archive as `archives/<sha256>.tar.gz` and its corresponding vendor directory
as above. The example checks each archive size and digest before reading its
contents in memory. It obtains Atto names from the root manifests, checks
versions and compares the resulting file tree digests with the vendored files.
Every selected package must be reachable. Only simple tar.gz archives with
normal files and directories are supported, up to 64 KiB compressed and
8 MiB expanded. ZIP, extended tar headers, mixed ecosystems and wrapper
directories are outside this profile. The archive staging layout is local
to this example.

Review the mapping and emitted lock before trusting it. The example assumes
trusted manager inputs and does not verify publisher authority or signatures.
Subsequent `check` calls verify the manager digest and vendor graph without
requiring the archives again.

Use a stable, trusted checkout. Filesystem checks assume no concurrent changes.
Limits include 64 KiB per file, 4,096 entries per vendor tree, 255 bytes per tree
path, 512 packages and 64 levels including the root. Folder components use the
portable ASCII tree alphabet. No downloads, installation, compilation or
modification of project files occur. Run `cargo test --locked` for the example
and entry-point tests.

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
