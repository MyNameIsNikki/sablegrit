# Security policy

Sablegrit is a local-first workstation for your own data. It ships no telemetry,
no accounts, no cloud calls except the passive network tools you invoke.

## What the tool will not do

- log in to any service, solve a CAPTCHA, or bypass a paywall;
- download or execute binaries, archives or documents during a crawl;
- touch private address space unless you pass `--allow-private` explicitly;
- upload a photo anywhere unless you ask for it (`engines --upload`);
- write outside the paths you give it.

## Reporting

Open a private security advisory on the repository, or email the maintainer.
Please include the version (`sablegrit --version`), the command, and the smallest
input that reproduces the problem. Do not attach real dumps or personal data.

## Legal

Running this against a real person requires a lawful basis where you live. Use
`sablegrit subject set` to record it before you start; `--strict` refuses to run
without one. The authors ship the engine, not a permission slip.
