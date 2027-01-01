# Security Policy

## Overview

FutureProof is an experimental open-source project involving cryptographic operations and time-locked data protection.

Security is an important consideration in its development. However, the project should not be considered independently audited or production-ready unless explicitly stated otherwise.

## Supported Versions

FutureProof is currently under active development.

Version| Security Support
Latest development version ("main")| Best-effort security fixes
Older revisions| Not guaranteed

Users are encouraged to use the latest version and review relevant changes before upgrading.

## Reporting a Vulnerability

If you discover a potential security vulnerability in FutureProof, please report it responsibly.

Please do not disclose exploitable vulnerabilities through public GitHub issues or discussions.

Use GitHub's private vulnerability reporting feature, if enabled for this repository, to submit your report.

Your report should include:

- A clear description of the vulnerability.
- The affected component or file.
- Steps to reproduce the issue.
- Potential security impact.
- Any suggested mitigation or fix.
- Relevant screenshots, logs, or proof-of-concept material, where appropriate.

Avoid including real encryption keys, passwords, or sensitive user data in reports.

## Areas of Security Interest

The following areas are particularly relevant to FutureProof:

- Encryption and decryption operations.
- AES-GCM implementation and nonce management.
- BLS12-381 cryptographic operations.
- Drand randomness and beacon verification.
- Key generation, storage, and handling.
- Time-lock enforcement and validation.
- Input validation and malformed vault files.
- Sensitive data exposure through browser storage, logs, or application errors.
- Third-party dependencies and external service interactions.

## Responsible Disclosure

Please allow the maintainer reasonable time to investigate and address a reported vulnerability before publicly disclosing technical details.

The maintainer will make reasonable efforts to:

1. Review the submitted report.
2. Determine the validity and impact of the issue.
3. Develop and test an appropriate fix where possible.
4. Communicate relevant updates to the reporter.
5. Publish security-related updates when appropriate.

There is currently no guaranteed response timeframe or bug bounty programme.

## Security Limitations

FutureProof is experimental software. Its use of established cryptographic algorithms does not guarantee that the complete application is free from vulnerabilities.

Users should not rely on it as the sole protection for highly sensitive or irreplaceable information.

## Scope

This policy applies to the FutureProof repository and its officially maintained application components.

Vulnerabilities in independently operated third-party services should be reported to their respective maintainers.

---

Thank you for helping make FutureProof safer.

Responsible security research and disclosure are appreciated.