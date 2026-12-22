# Testing wazuh-rs

## Local tests

Run from the repository root. The tests use local HTTP and TLS servers, so you don't need a Wazuh deployment or credentials.

```sh
cargo test --locked --all-targets --all-features
cargo test --locked --doc
```

## Read-only test against your deployment

Set the [manager and indexer credentials](../examples/README.md#credentials). Replace `001` with an enrolled agent ID, including any leading zeros.

```sh
WAZUH_TEST_AGENT=001 cargo test --locked --test live -- --ignored
```

This test reads the agent's identity, OS and packages, then searches for alerts and vulnerabilities. Empty search results are valid, so a pass does not confirm ingestion.

**Keep `--test live` in the command.** The other ignored tests change configuration, run commands and upgrade agents. Run them only on disposable deployments.

## Compatibility tests

[CI results](https://github.com/nestyy1337/wazuh-rs/actions/workflows/test.yml) cover a Linux manager, indexer and enrolled agent for each [tested version](compatibility.md). All versions use seeded documents to test searches. Only 4.14.11 also tests native inventory indexing, vulnerability detection with a synthetic feed and an agent upgrade from 4.13.1. The macOS and Windows jobs test the Rust client only.
