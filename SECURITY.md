# Security policy

The Archive Gateway serves archived database records to authorized users, so
we treat security reports as a priority.

## Reporting a vulnerability

Please do **not** open a public issue for a security problem. Report it
privately through GitHub: go to the repository's **Security** tab and choose
**Report a vulnerability**. Include the version, your configuration (with
secrets removed), steps to reproduce and the impact you expect.

We aim to acknowledge reports within three working days and to agree a fix
and disclosure timeline with you. Please give us a reasonable chance to
release a fix before disclosing publicly.

## Scope

In scope: the `coldctl-archive` Gateway in this repository, including
authentication (OIDC sessions, bearer users), tenant, dataset and column
authorization, signed-manifest verification, exports and downloads, and the
container image.

Out of scope: vulnerabilities in your own identity provider, storage or
network configuration, and findings that require an already compromised host
or administrator account.

## Supported versions

Security fixes are released for the latest published version.

## Handling secrets

Never include real credentials, tokens, signing seeds or customer records in
issues, pull requests or test fixtures. The keys in `tests/` and the CI
emulator settings are disposable fixtures; see `.gitleaksignore`.
