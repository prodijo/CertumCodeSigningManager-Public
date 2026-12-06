# Security Policy

## Reporting

Please report suspected security vulnerabilities privately to the maintainer. Do not publish private signing material, authentication tokens, smart-card PINs, or unredacted signing logs in an issue.

## Operational notes

- The application must not store private keys, smart-card PINs, SimplySign passwords, or authentication tokens.
- Review every file before signing it. A valid Authenticode signature identifies the signer and detects subsequent modification; it does not establish that the signed program is safe.
- A certificate visible in the Windows Personal certificate store does not guarantee that its private key is currently accessible.
- SimplySign process and component detection is diagnostic only. Confirm cloud signing with an active account and a successful signing operation.
