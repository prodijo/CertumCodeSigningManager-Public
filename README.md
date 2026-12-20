# Certum Code Signing Manager

<p align="center">
  <img src="images/certum-code-signing-manager.png"
       alt="Certum Code Signing Manager"
       width="850">
</p>

A native Windows desktop application for Authenticode signing and signature verification using code-signing certificates available to the current Windows user.

**Version:** 1.1.7-dev  
**Status:** Development build. Debug x64 and Release x64 Rebuilds have succeeded after the stack-usage fix. Physical-card EXE signing and post-sign Verify, and SimplySign Cloud signing and verification, have also been reported successful. The remaining regression tests are still pending.

## Documentation

- [User Guide](USER_GUIDE.md) – setup, physical smart-card signing, SimplySign signing, Auto Detect, verification, logs, and troubleshooting.
- [Testing and Validation Plan](TESTING.md) – Windows build and runtime test checklist.
- [Security Policy](SECURITY.md) – vulnerability reporting and operational security notes.
- [Documentation and GitHub Readiness Audit](DOCUMENTATION_AUDIT.md) – repository review findings and publication checklist.
- [Changelog](CHANGELOG.md) – development history.

## Downloads

Pre-built Windows binaries and source packages will be available in the [GitHub Releases](../../releases) section.

- **Windows x64:** Pre-built application package.
- **Source code:** Visual Studio C project and related resources.

See the User Guide for installation, configuration, and usage instructions.

## Features

- Sign and verify supported Windows binary formats using Microsoft SignTool.
- Sign and verify PowerShell `.ps1` scripts using Windows PowerShell Authenticode cmdlets.
- Process multiple files in a batch.
- Discover SignTool from installed Windows SDK versions or select it manually.
- Configure a certificate SHA-1 thumbprint and timestamp service URL.
- Select an expected certificate provider: Auto Detect, Physical Card, or SimplySign (Cloud).
- Inspect certificate, smart-card reader, card-presence, CardManager installation registration, and SimplySign component diagnostics.
- Highlight missing or unavailable signing components in Technical Details; distinguish warnings from blocking requirements.
- Refresh technical diagnostics and the main-window signing-readiness state.
- Verify signatures after signing and check the signer thumbprint where supported.
- Check certificate validity before signing; expired and not-yet-valid certificates are rejected before the signing tool is launched.
- Distinguish a valid signature from a match with the configured certificate.
- Handle Unicode file names and paths.
- Show a direct user warning when SignTool reports that a file is locked or in use by another process.

## Provider and diagnostic behavior

The provider selection expresses the expected provider and is used for diagnostics and pre-sign checks. It does not migrate a certificate between providers or independently activate SimplySign. Windows must expose the certificate and its private-key provider to the current user.

A certificate being present in the Windows certificate store does not by itself prove that its private key is currently accessible. A physical smart card may require insertion and a PIN. SimplySign may require an authenticated desktop session.

Process, DLL, and provider-registration checks are informational; successful signing with the intended certificate is the definitive end-to-end technical test.

For supported binary formats, the application launches the installed Microsoft SignTool after the user initiates the operation. Windows uses the CSP/KSP associated with the selected certificate. The application does not automate SimplySign OTP authentication or access authentication secrets.

The SimplySign provider selector is a validation/preference check. It does not convert or migrate certificates between providers.

### Certificate settings

Certificate SHA-1 fingerprints are stored separately for Physical Card and SimplySign Cloud modes. SHA-1 input and timestamp URLs are validated when entered, when settings are loaded, and before signing. Invalid values are rejected rather than being accepted from persisted settings.

Existing installations using the legacy `CertificateSHA1` setting migrate that value to the currently selected certificate source on first startup.

## Certum policy note

Certum has confirmed in writing that it does not restrict customers' use of Code Signing certificates in their own environments. Certum does not provide support for configuring such environments and recommends signing with SignTool or JarSigner according to its instructions.

Certum's response does not explicitly address whether launching Microsoft SignTool from a third-party application after a user-initiated action is covered by its recommended manual-signing procedure. Technical success alone is not confirmation of policy approval. Users should follow Certum's current instructions and terms.

## PowerShell script signing

PowerShell `.ps1` files are handled through Windows PowerShell Authenticode cmdlets rather than SignTool.

The application checks an existing script signature before signing and performs a post-sign verification.

SimplySign mode intentionally does not use this PowerShell signing path; its documented workflow in this application is limited to file types handled through SignTool.

Review script contents before signing: a valid signature confirms publisher integrity, not that a script is safe to execute.

## Requirements

- Windows 10 or Windows 11.
- Visual Studio with the Desktop development with C++ workload and a compatible Windows SDK.
- Windows PowerShell 5.1 for `.ps1` signing and verification.
- Microsoft SignTool from the Windows SDK for supported binary formats.
- A code-signing certificate available to the current Windows user.

## Build

1. Open `CertumCodeSigningManager.sln` in Visual Studio.
2. Select `Debug` or `Release` and `x64`.
3. Ensure that the required platform toolset is installed.
4. Build the solution.
5. Test with a controlled certificate and non-production files before signing release artifacts.

The project currently specifies the Visual Studio `v145` platform toolset. Use a Visual Studio installation that provides this toolset, or change the project toolset deliberately for another environment.

## Testing and validation

The application is a development build. After the stack-usage fix, the user reported:

- Successful Debug x64 Rebuild with the previous MSVC C6262 warning no longer present.
- Successful Release x64 Rebuild.
- Successful physical-card EXE signing and post-sign Verify.
- Successful SimplySign Cloud signing and verification.

The following validation remains outstanding:
- Remaining Auto Detect and provider-diagnostic tests.
- File-in-use notification tests.
- SimplySign session-expiry tests.
- Invalid registry-value and other negative/preflight tests.

Before treating a build as production-ready:

- Complete the checks in [TESTING.md](TESTING.md).
- Verify signing and signature verification with the intended certificate.
- Test the supported certificate providers and their expected authentication requirements.
- Test relevant error and cancellation scenarios.
- Confirm that no private keys, credentials, authentication tokens, or sensitive signing logs are included in the repository.

Successful compilation alone does not establish that all signing providers and runtime environments work correctly.

## Security

- SHA-1 thumbprints and timestamp URLs are validated at the input, settings-load, and pre-sign boundaries. Invalid persisted values must not bypass validation.
- Invalid certificate or timestamp settings must not be written back as valid settings; unrelated settings should still be saved.
- A failed silent smart-card private-key check is diagnostic only when interactive provider access may still succeed; the card PIN may be requested during signing.
- Never commit private keys, `.pfx`/`.p12` files, smart-card PINs, SimplySign passwords, authentication tokens, or signing credentials.
- Do not publish real signing logs without checking them for personal paths and certificate details.
- The certificate thumbprint identifies a certificate; it is not a private key. Avoid hard-coding personal certificate defaults.
- See [SECURITY.md](SECURITY.md) for security reporting and operational notes.

## Known limitations

- File-in-use detection is best-effort. It recognizes common SignTool/Windows sharing- and lock-violation messages and HRESULTs; localized or provider-specific errors may not be classified as a file lock.
- When a lock is recognized, the application displays an actionable warning and retains the detailed diagnostic output in the results/log.
- A failed signing operation should be followed by a signature check before retrying; do not assume that a failed process left the file unchanged.
- Compatibility with all Windows versions, SDK releases, smart-card middleware, and certificate providers has not been established. See `TESTING.md` for the validation checklist.

## License

This project is distributed under the MIT License. See [LICENSE](LICENSE).

## Author

Jorma Rodionoff