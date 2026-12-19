# Security Policy

## Supported versions

SimpleGo Bitchat is pre-release software. Only the latest commit on `main` is supported.

## Reporting a vulnerability

Please report vulnerabilities **privately** through GitHub Private Vulnerability Reporting: https://github.com/IT-and-MORE-Systems/simplego-app-bitchat/security/advisories/new

Never open a public issue for a security problem.

- We acknowledge a report within 72 hours.
- You get a status update within 7 days.
- We follow coordinated disclosure: please give us time to fix before you publish.

## What to include

- The affected file, function or protocol step
- Steps to reproduce, or a proof of concept
- The impact you expect
- Your name or handle if you want to be credited

Do not include real keys, device identities, private captures or other people's data in a report.

## Scope

In scope: the service component (packet parsing, Noise sessions, media handling), the S3 bridge and USB console protocol, the Windows application, and the P4 adapter in this repository.

Out of scope: vulnerabilities in third-party components (report them upstream).
