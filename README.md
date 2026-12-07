# Certum Code Signing Manager

A native Windows desktop application for Authenticode signing and signature verification using code-signing certificates available to the current Windows user.

**Version:** 1.1.3-dev  
**Status:** Development version; validate on the target Windows environment before production use.

## Features

- Sign and verify supported Windows binary formats using Microsoft SignTool.
- Sign and verify PowerShell `.ps1` scripts using Windows PowerShell Authenticode cmdlets.
- Process multiple files in a batch.
- Discover SignTool from installed Windows SDK versions or select it manually.
- Configure a certificate SHA-1 thumbprint and timestamp service URL.
- Select an expected certificate provider: Auto Detect, Physical Card, or SimplySign (Cloud).
- Inspect certificate, smart-card reader, card-presence, and SimplySign component diagnostics.
- Refresh technical diagnostics while the details window is open.
- Verify signatures after signing and check the signer thumbprint where supported.
- Handle Unicode file names and paths.

## Provider and diagnostic behavior

The provider selection expresses the expected provider and is used for diagnostics and pre-sign checks. It does not migrate a certificate between providers or independently activate SimplySign. Windows must expose the certificate and its private-key provider to the current user.

A certificate being present in the Windows certificate store does not by itself prove that its private key is currently accessible. A physical smart card may require insertion and a PIN. SimplySign may require an authenticated desktop/mobile session. Process, DLL, and provider-registration checks are informational; successful signing with the intended certificate is the definitive end-to-end test.

Live SimplySign behavior must be tested with an active Certum SimplySign account and client. Do not treat component detection alone as proof of cloud signing support.

## PowerShell script signing

PowerShell `.ps1` files are handled through Windows PowerShell Authenticode cmdlets rather than SignTool. The application checks an existing script signature before signing and performs a post-sign verification. Review script contents before signing: a valid signature confirms publisher integrity, not that a script is safe to execute.

## Screenshot

### Certum Code Signing Manager

Graphical interface for managing code-signing certificates, 
selecting files, signing executables and verifying digital signatures.

<p align="center">
  <img src="images/certum-code-signing-manager.png"
       alt="Certum Code Signing Manager"
       width="850">
</p>

## Requirements

- Windows 10 or Windows 11.
- Visual Studio with the Desktop development with C++ workload and a compatible Windows SDK.
- Windows PowerShell 5.1 for `.ps1` signing and verification.
- Microsoft SignTool from the Windows SDK for supported binary formats.
- A code-signing certificate available to the current Windows user.

## Build

1. Open `CertumCodeSigningManager.sln` in Visual Studio.
2. Select `Debug` or `Release` and `x64`.
3. Build the solution.
4. Test with a controlled certificate and non-production files before signing release artifacts.

The project currently specifies the Visual Studio `v145` platform toolset. Use a Visual Studio installation that provides this toolset, or change the project toolset deliberately for another environment.

## Security

- Never commit private keys, `.pfx`/`.p12` files, smart-card PINs, SimplySign passwords, authentication tokens, or signing credentials.
- Do not publish real signing logs without checking them for personal paths and certificate details.
- The certificate thumbprint identifies a certificate; it is not a private key. Avoid hard-coding personal certificate defaults.
- See [SECURITY.md](SECURITY.md) for security reporting and operational notes.

## License

This project is distributed under the MIT License. See [LICENSE](LICENSE).

## Author

Jorma Rodionoff
