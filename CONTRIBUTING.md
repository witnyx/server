# Contributing

Thank you for your interest. This is a small project with one maintainer, so please open an issue before you start on anything larger than a fix, and we can agree on the approach first. Replies come when the maintainer can give them; no response time is promised.

## Before you open a pull request

- One change per pull request, with its tests. Write the test first. Code without tests is not merged.
- Follow [AGENTS.md](AGENTS.md): it has the build commands, the checks and the naming rules. `mvn -q verify` must pass, with Docker running. The first run fetches the core library from Maven Central or the Witnyx Maven repository; after that, `-o` works.
- Start each commit message with a conventional prefix: `feat:`, `fix:`, `docs:`, `build:`, `ci:`, `test:` or `refactor:`.
- Never claim that the server meets a law for anyone or protects anyone from liability. It records evidence and points to gaps.

## Licence

By contributing, you agree that your contribution is licensed under this repository's licence, the Apache License 2.0.

## Security problems

Never report a vulnerability in an issue or a pull request. See [SECURITY.md](SECURITY.md).
