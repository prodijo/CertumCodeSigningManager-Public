# Security Policy

## Reporting

Please report suspected security vulnerabilities privately to the maintainer. Do not publish private signing material, authentication tokens, smart-card PINs, or unredacted signing logs in an issue.

## Operational notes

- The application must not store private keys, smart-card PINs, SimplySign passwords, or authentication tokens.
- Review every file before signing it. A valid Authenticode signature identifies the signer and detects subsequent modification; it does not establish that the signed program is safe.
- A certificate visible in the Windows Personal certificate store does not guarantee that its private key is currently accessible.
- SimplySign process and component detection is diagnostic only. Confirm cloud signing with an active account and a successful signing operation.


## Input and settings validation

- Validate certificate SHA-1 thumbprints and timestamp service URLs at every trust boundary: interactive input, settings loaded from the per-user registry, and immediately before signing.
- Treat registry values as untrusted input. Persisted settings must not bypass validation performed on text entered in the UI.
- Reject malformed values before constructing or launching signing commands. Do not rely only on edit-control length limits or visual input restrictions.
- Preserve unrelated valid settings when rejecting an invalid certificate thumbprint or timestamp URL. Do not suppress genuine registry write failures.
- Do not interpret a successful CardManager installation-registration check as proof that the middleware is running or that the card's private key is usable.
- A failed silent private-key access check is not equivalent to a failed interactive signing attempt. The provider may require a user PIN prompt; never log the PIN or other authentication material.

## Logging and privacy

- Apply bounded size, rotation, retention, and aggregate archive limits independently to the technical log and per-file result log.
- Review logs before sharing: they may contain local paths, Windows account names, certificate thumbprints, provider names, and operational details. Never include PINs, OTPs, passwords, authentication tokens, or private-key material.
