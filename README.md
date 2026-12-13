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

This is local package admission. Dependency resolution, registries and lockfiles are future work.

## Input limits

File inputs must be regular files and are limited to 64 KiB per file.

## CLI contract

Standalone source invocation: `cargo run --locked -- examples/demo/.atto.pkg.toml </dev/null`. Validates local project entrypoint admission, not dependency resolution or package distribution. The project manifest and CLI packaging descriptor are distinct. No qualified launcher route is established.

### Specification and qualification

Follow candidate v1 [command inventory](https://github.com/atto-lang/atto-cli-spec.md/blob/35de2dfed406db2ad4b74a78ce99ae7b6ff81362/spec/commands-v1.md), [dispatch](https://github.com/atto-lang/atto-cli-spec.md/blob/35de2dfed406db2ad4b74a78ce99ae7b6ff81362/spec/dispatch-v1.md), [Rust layout](https://github.com/atto-lang/atto-cli-spec.md/blob/35de2dfed406db2ad4b74a78ce99ae7b6ff81362/spec/repository-layout-v1.md), [distribution](https://github.com/atto-lang/atto-cli-spec.md/blob/35de2dfed406db2ad4b74a78ce99ae7b6ff81362/spec/cli-manifest-v1.md) and [conformance](https://github.com/atto-lang/atto-cli-spec.md/blob/35de2dfed406db2ad4b74a78ce99ae7b6ff81362/spec/conformance-v1.md). The [recovered command reference PR](https://github.com/atto-lang/atto-cli-spec.md/pull/6) is a separate draft inventory. Source invocation above is README evidence, not a complete parser audit or executed qualification. Component-specific arguments belong to the Rust component; document all options, defaults, input/output and exit contracts before release. A descriptor or a help response alone is not managed release admission; direct and launcher-mediated real operations require executed positive and negative fixtures. Unsupported/not-executed are not passes.
