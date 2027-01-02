# Contributing to resctl-demo
We want to make contributing to this project as easy and transparent as
possible.

## Pull Requests
We actively welcome your pull requests.

1. Fork the repo and create your branch from `main`.
2. If you've added code that should be tested, add tests.
3. If you've changed APIs, update the documentation.
4. Ensure the test suite passes.
5. Make sure your code lints.
6. If you haven't already, complete the Contributor License Agreement ("CLA").

## Running tests during development

Cargo links each integration test target separately. Related tests share
one binary under `tests/<suite>/main.rs`. Use the suite name to build just
that integration target and a module or test name to narrow the run.

```bash
cargo test --lib                         # library unit tests
cargo test --test cpp                    # all C++ modules
cargo test --test cpp typed_member_calls::
cargo test --test database schema_version::
cargo test --test calls_handover         # standalone integration target
cargo test                                # full suite, including doctests
```

For example, to add a C++ test module, create `tests/cpp/operators.rs`
and add `mod operators;` to `tests/cpp/main.rs`. Tests within a suite can
run concurrently in the same process. Use independent temporary directories
and set environment variables on child commands. Keep a standalone
`tests/<name>.rs` target when a suite needs process isolation.

Before committing, run `cargo fmt`, `cargo clippy --all-targets -- -D warnings`
and the full `cargo test` suite.

## Kernel Style DCO contributions
This project is aimed at the kernel community, and they use the developer 
certificate of origin instead of CLAs like the one described below.

The DCO is defined here:
https://developercertificate.org/

If you'd like to use a DCO instead of completing the CLA, please
send your pull request through:

https://github.com/rikvanriel/semcode

## Contributor License Agreement ("CLA")
In order to accept your pull request, we need you to submit a CLA. You only need
to do this once to work on any of Facebook's open source projects.

Complete your CLA here: <https://code.facebook.com/cla>

## Issues
We use GitHub issues to track public bugs. Please ensure your description is
clear and has sufficient instructions to be able to reproduce the issue.

Facebook has a [bounty program](https://www.facebook.com/whitehat/) for the safe
disclosure of security bugs. In those cases, please go through the process
outlined on that page and do not file a public issue.

## Coding Style

* We follow the standard rust style. Please run `cargo fmt` without any
  formatting configurations before submitting pull requests.

## License
By contributing to resctl-demo, you agree that your contributions will be
licensed under the LICENSE file in the root directory of this source tree.
