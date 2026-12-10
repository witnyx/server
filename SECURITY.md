# Security policy

Please report a weakness in this server's code privately. Do not open a public issue.

- **On GitHub:** open this repository's Security tab and choose "Report a vulnerability":
  <https://github.com/witnyx/server/security/advisories/new>.
- **By email:** write to security@witnyx.dev.

Please include what you found, the version (`APP_VERSION`), and the steps to reproduce it. We keep you informed while we work on a fix and credit you in the advisory unless you ask us not to. This is a small project with one maintainer, and we promise no response time.

## What is in scope

A weakness in the code of this repository, in the image published from it, or in the files that start it (`compose.yaml`, `compose.demo.yaml`, `deploy/`).

## What is not

A problem with an instance run by someone else, such as a weak password, an open port or a missing update, is for whoever runs it. This project fixes vulnerabilities in the code; it does not run, and does not answer for, servers that other people operate.

The known limits of each release are listed in [docs/self-host.md](docs/self-host.md).
