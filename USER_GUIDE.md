# Certum Code Signing Manager – User Guide

**Version:** 1.1.7-dev  
**Platform:** Windows 10 / Windows 11 (x64)

This guide describes the main workflow for signing and verifying files with a Certum code-signing certificate available to the current Windows user. The application is a front end for Windows certificate providers and Microsoft's SignTool; it does not contain or export your private key.

> **Release-candidate status:** Complete the Windows build and runtime validation checklist for this exact source revision before using the application for production signing.
> **Validation update:** The user has reported a successful Debug x64 rebuild after the stack-usage fix, plus successful physical-card EXE signing/verification and SimplySign Cloud signing/verification after that change. Release x64 and remaining regression checks are still pending; see `TESTING.md`.

## 1. What you need

- A Windows 10 or Windows 11 x64 computer.
- Certum code-signing certificate configured for the current Windows user.
- Either a supported physical smart-card/token setup or Certum SimplySign Desktop, depending on the certificate you intend to use.
- Microsoft SignTool from a Windows SDK for supported executable/binary formats. The application can search installed Windows SDK locations or use a manually selected SignTool path.
- Windows PowerShell 5.1 for `.ps1` Authenticode signing and verification in Physical Card or Auto Detect operation modes.
- A valid timestamp service URL. The application supplies a default URL; confirm that it is reachable and suitable for your signing policy.

The application is x64. Smart-card middleware, certificate provider, SignTool, and certificate must be compatible with the target Windows environment.

## 2. Prepare the certificate

The certificate must be visible in the **Current User\Personal** certificate store and associated with the intended private-key provider.

1. For a physical card, connect the reader and insert the card. Install the card middleware/driver required by the card if Windows does not recognize it.
2. For SimplySign, start SimplySign Desktop and complete its sign-in/OTP procedure using Certum's current instructions.
3. Open the Windows certificate store (`certmgr.msc`) and locate the intended code-signing certificate under **Personal\Certificates**.
4. Copy the certificate's SHA-1 thumbprint. Enter the thumbprint in the application without spaces; the application normalizes the input.

A certificate appearing in the store does not prove that its private key is currently accessible. A physical card may need to be inserted and unlocked. SimplySign may require an active authenticated session and access to the cloud key.

## 3. Choose the certificate provider

The **Expected provider** selector offers three choices:

### Auto Detect

Auto Detect makes its certificate-source decision when signing starts. It uses the separately configured Physical Card and SimplySign certificate thumbprints and Windows provider information. If both distinct sources are available and the source cannot be determined reliably from the current state, the application asks which certificate to use for that signing operation.

The choice made in that prompt applies to the current operation; it does not change the saved Auto Detect preference. The main-window message is intentionally general. Open **Technical details** for diagnostic information.

### Physical Card

Choose this when you intend to use the certificate on a connected physical smart card/token. The main window reports whether a reader/card is detected. Connect the reader and insert the card before signing. Windows or the card middleware may request a PIN or other confirmation during signing.

### SimplySign (Cloud)

Choose this when you intend to use the SimplySign certificate. Start SimplySign Desktop and sign in before signing. The main window reports whether the SimplySign Desktop process is detected; this is only an availability hint. It does **not** prove that the user is signed in, that the cloud connection is working, or that the private key can be opened. Those conditions are checked when the signing operation accesses the key.

The application does not automate OTP authentication and does not store SimplySign passwords, OTPs, or authentication tokens.

## 4. Configure and select files

1. Select the expected provider.
2. Enter the SHA-1 thumbprint belonging to that provider. Physical Card and SimplySign have separate saved thumbprint settings.
3. Confirm the SignTool path. Automatic discovery searches installed Windows SDK locations; use manual selection if discovery does not find the intended SignTool.
4. Review the timestamp service URL.
5. Add files using the file/folder controls or Explorer drag-and-drop. Folder scanning is limited to the selected folder level; subfolders are not traversed.
6. Review the file list before signing. Only supported file types are accepted.

For supported binary formats, the application invokes the installed Microsoft SignTool after the user initiates signing. Windows uses the CSP/KSP associated with the selected certificate. The application does not switch a certificate from one provider to another.

## 5. Sign files

1. Confirm the selected provider and certificate thumbprint.
2. Confirm that the intended files are listed.
3. Start the signing operation. Before signing begins, the application checks that the selected certificate is currently within its validity period.
4. If the certificate is expired or not yet valid, signing is stopped before SignTool or the PowerShell signing path is launched. Select a currently valid certificate; timestamping does not permit a new signature to be created with an expired certificate.
5. Complete any Windows certificate-provider prompt, smart-card PIN prompt, or SimplySign verification required by the provider.
6. Wait for the operation and post-sign verification to finish.
7. Review each file's result. A successful signing result should include successful signature verification and the expected signer identity where supported.

If Windows reports that a file is in use, close the application that is using it or wait for the build/update/security scan to finish. Retry only after checking the file's current signature state. File-lock detection is best-effort and may not recognize every localized or provider-specific error.

## 6. Verify an existing signature

Use the application's verification operation to check Authenticode status and signer information. The result distinguishes signature validity from the configured-certificate identity:

- **[SUCCESS]** (green): Windows Authenticode verification succeeded and the signer matches the configured certificate.
- **[VALID - OTHER SIGNER]** (green): Windows Authenticode verification succeeded, but the signer is a different certificate (for example, a Microsoft-signed Windows component). This is not a signature failure.
- **[VALID - IDENTITY UNVERIFIED]** (orange): Windows Authenticode verification succeeded, but the application could not compare the signer with the configured certificate (for example, signer details or a valid configured thumbprint were unavailable).
- **[FAILED]** (red): Windows Authenticode verification did not succeed.

A green result does not mean that the signer matches your configured Certum certificate unless the label is **[SUCCESS]**. A valid Authenticode signature establishes publisher identity and detects changes covered by the Authenticode digest. It does not prove that the file is safe, benign, or free of vulnerabilities. Review the file before signing or running it.

## 7. PowerShell scripts (`.ps1`)

PowerShell scripts are handled through Windows PowerShell Authenticode cmdlets, not SignTool. In the current application, `.ps1` signing is not supported in **SimplySign (Cloud)** mode. Use the documented SignTool-supported file workflow for SimplySign. Physical Card and Auto Detect may use the PowerShell Authenticode path, subject to provider and Windows behavior.

Always inspect a script's contents before signing it. A signature is not a security review.

## 8. Technical details and logs

Open **Technical details** to inspect certificate presence, provider information, reader/card state, proCertum CardManager installation registration, SimplySign component detection, SignTool validation, and private-key diagnostic results. Missing required components are highlighted separately from informational or warning conditions. Use **Refresh** to request a fresh diagnostic snapshot and update the main-window readiness state.

The SimplySign process indicator only confirms that a recognized SimplySign Desktop process is running. It cannot confirm authentication or cloud-key availability. A silent private-key check may fail even when an interactive signing operation can still succeed, for example when a PIN or provider interaction is required. The diagnostic may state that the PIN is required during signing. This is a warning, not by itself proof that signing is unavailable. Complete the Windows/card PIN prompt if one appears.

The application validates the certificate SHA-1 thumbprint and timestamp URL when entered, when settings are loaded, and again before signing. Invalid values loaded from the registry are rejected; they must not bypass the same validation applied to interactive input. A rejected invalid value should not prevent unrelated valid settings from being saved.

The application writes technical and per-file result logs. Before sharing logs publicly, review them for Windows user names, local file paths, certificate thumbprints, organization details, and other identifying information. Never share PINs, OTPs, passwords, authentication tokens, or private-key files.

## 9. Troubleshooting

| Symptom | Checks |
|---|---|
| Certificate not found | Confirm the SHA-1 thumbprint and that the certificate is in Current User\Personal. Check the selected provider's saved thumbprint. |
| Physical reader not detected | Reconnect the reader, check Device Manager and the smart-card service, and verify the card middleware/driver. |
| proCertum CardManager not detected | Install/start proCertum CardManager as required by the physical-card setup, then use Refresh. The diagnostic detects installation registration; it does not prove that the middleware is functioning. |
| PIN/private key silent check warning | A silent key-open check can be unavailable even when interactive signing works. Continue only if the expected Windows/card PIN prompt appears and the provider completes the operation. |
| Card detected but signing fails | Confirm the correct certificate is selected and complete any PIN/provider prompt. Check the technical log for the Windows/provider status. |
| SimplySign Desktop not detected | Start SimplySign Desktop. Confirm the expected process is running. |
| SimplySign Desktop detected but signing fails | Detection does not prove sign-in or cloud-key access. Sign in again, check the certificate in Current User\Personal, confirm its SHA-1/provider, and retry. |
| SignTool not found | Install a Windows SDK containing SignTool or select the correct `signtool.exe` manually. |
| File is locked/in use | Close the application using the file or wait for build/update/security activity. Check the signature before retrying. |
| Signature verification fails | Review the SignTool output, certificate identity, timestamp URL/connectivity, and provider status. Do not assume a failed operation left the file unchanged. |

## 10. Certum workflow and policy

Certum has confirmed in writing that it does not restrict customers' use of Code Signing certificates in their own environments. Certum does not provide support for configuring such environments and recommends signing with SignTool or JarSigner according to its instructions.

This application launches the installed Microsoft SignTool following an explicit user action and does not automate SimplySign authentication. Certum's written response does not explicitly address whether this third-party application launch method is covered by its recommended manual-signing procedure. Technical success alone is not confirmation of policy approval. Always check Certum's current instructions and terms before using this application with a production certificate. Do not use the application to bypass provider authentication or certificate controls.

## 11. Safe operating practices

- Test first with disposable files and a controlled certificate.
- Keep private keys and authentication credentials under the provider's control; never export or commit them for this application.
- Do not sign files you have not reviewed.
- Verify the signer identity and signature after signing.
- Keep backups of important release artifacts. Do not assume a failed signing process left the original file unchanged.
- Treat logs and screenshots as potentially sensitive until reviewed and redacted.
