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
