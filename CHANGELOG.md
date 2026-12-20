# Changelog

## 1.1.7-dev (provider diagnostics, input validation, and UI refinement)

- Added proCertum CardManager installation-registration detection to Technical Details and the physical-card requirements summary. This detects registration only; it does not prove that CardManager is running or that the card operation will succeed.
- Clarified provider-specific requirements: CardManager is required for Physical Card and is not a missing requirement in SimplySign Cloud mode.
- Updated Auto Detect diagnostics to distinguish missing reader/card/CardManager components from certificate and SignTool status.
- Connected Technical Details Refresh to a fresh main-window signing-readiness evaluation so newly installed middleware can be recognized without restarting the application.
- Improved the private-key diagnostic wording to explain that a PIN may be required during signing; the silent-access status remains available for troubleshooting.
- Refined Technical Details highlighting so only the intended warning heading is emphasized while its explanatory text and status code remain unhighlighted.
- Tightened SHA-1 thumbprint and timestamp URL validation, including validation of settings loaded from the per-user registry and a final pre-sign check.
- Changed settings-save handling so rejected invalid certificate/timestamp text does not cause a misleading generic close-time warning, while genuine registry write failures remain reportable.
- Reduced stack usage in the function previously reported by MSVC warning C6262 by moving the large temporary SignTool-path buffer to heap allocation.
- Updated application version metadata to 1.1.7 / 1.1.7.0.
- After the stack-usage change, the user reported successful Debug x64 and Release x64 Rebuilds. The previous Debug-build MSVC C6262 warning no longer appeared. Physical-card EXE signing and post-sign Verify, as well as SimplySign Cloud signing and verification, were also reported successful after this change.
- Additional user-reported validation on the modified source: Visual Studio Code Analysis completed with no findings; a three-file batch test was performed; both SimplySign Cloud and physical Certum-card signing routes were exercised; a working timestamp URL succeeded; and an intentionally incorrect timestamp URL produced the expected validation warning. The warning text was corrected to specify `http://` only, matching the production validator.
- Auto Detect edge cases, file-in-use notification, SimplySign session-expiry, invalid persisted registry values, and the other detailed negative/preflight checks remain outstanding unless separately recorded as completed in `TESTING.md`.

## 1.1.6 (release candidate – signing validation and UI refinement)

- Added a pre-sign certificate validity check. Signing is stopped when the selected certificate is expired or not yet valid; Verify-only operations remain available.
- Distinguished valid Authenticode signatures from configured-certificate identity matching: `[SUCCESS]`, `[VALID - OTHER SIGNER]`, `[VALID - IDENTITY UNVERIFIED]`, and `[FAILED]` have separate meanings and display colors.
- Valid signatures from a different signer are counted as successful verification, not as signature failures.
- Reserved two wrapped status rows below the action buttons and set a minimum main-window client size so status messages remain visible in a compact window.
- Added an operation-local choice dialog when Auto Detect finds two configured certificates from distinct provider sources and cannot determine the intended source reliably. The saved Auto Detect preference is not changed by this prompt.
- Kept the Auto Detect main-window status general to avoid stale device/provider predictions.
- Added manual Physical Card readiness messaging based on reader/card detection.
- Added SimplySign Desktop process-presence polling for the manual SimplySign status hint; process detection does not prove sign-in or cloud-key availability.
- Replaced TaskDialog-based certificate selection with a native Win32 window to avoid the TaskDialog/Common Controls activation-context dependency.
- Configured static C runtime linkage for Debug and Release builds.
- Windows rebuild and runtime validation of this exact release-candidate source package remain required.

## 1.1.6-dev (Auto Detect virtual-card diagnostics)

- Improved Auto Detect diagnostics for the ambiguous case where the selected certificate is bound to Microsoft's generic Smart Card Key Storage Provider, SimplySign Desktop and its KSP are present, and Windows reports no physical smart-card reader.
- The status now identifies this only as a possible SimplySign virtual smart-card case and advises the user to sign in and retry.
- No automatic CSP/KSP switching was added: the certificate's Windows provider association remains authoritative, avoiding accidental routing of a physical-card certificate to SimplySign.
- No changes to SignTool arguments, private-key handling, or physical-card/SimplySign signing flows.
- Windows rebuild and runtime tests are required.

## 1.1.6-dev (settings and message refinement)

- Store separate certificate SHA-1 fingerprints for Physical Card and SimplySign Cloud modes.
- Restore the matching fingerprint automatically when the certificate-source selection changes.
- Migrate an existing legacy `CertificateSHA1` value to the currently selected source on first load, while retaining the legacy value for compatibility with older builds.
- Clarify the result reason for `.ps1` signing skipped in SimplySign mode; no PowerShell Authenticode signing is attempted in that mode.
- No version number change. Windows rebuild and runtime tests are required.

## 1.1.6-dev (file-in-use diagnostics and Certum clarification)

- Added a user-facing warning when SignTool output indicates that a file is in use or locked by another process.
- The warning identifies the first affected file (or reports the affected-file count), explains what to close/wait for, and directs users to check the file signature before retrying.
- Added best-effort detection for common Windows sharing/lock violation messages and HRESULTs; localized/provider-specific errors may not be recognized.
- Updated documentation to reflect Certum's written response: use of Code Signing certificates in customer environments is not restricted, while support for configuring such environments is not provided. The response does not explicitly address a third-party application launching SignTool after a user action.
- No pre-emptive file-lock probe was added, avoiding false positives from temporary readers such as antivirus scanners.
- Windows rebuild and runtime validation are required.

## 1.1.5-dev

- Fixed CryptoAPI CSP provider-name retrieval: `CryptGetProvParam(PP_NAME)` returns an ANSI string, which is now converted to UTF-16 before provider detection and display.
- This fixes corrupted provider text (for example, the SimplySign CSP name) and allows the existing SimplySign provider check to evaluate the actual provider name.
- Kept the physical-card signing path and existing SignTool invocation unchanged.
- Windows rebuild and runtime validation are still required.

## 1.1.4-dev (preliminary)

- Added a pre-sign diagnostic block to the technical log with certificate source, SHA-1, Windows provider, key type, silent private-key access status, SignTool path validation, and timestamp URL.
- Clarified SimplySign provider mismatch guidance without broadening the provider acceptance rule.
- Added a Windows validation checklist covering physical-card regression, SimplySign, Auto Detect, preflight checks, logging, and build configurations.
- No changes to the SignTool command line, physical-card signing path, or SimplySign provider acceptance criteria.
- Windows build and runtime validation remain pending.

## 1.1.3-dev

- Added SimplySign and certificate-provider diagnostics.
- Added Windows smart-card reader and card-presence detection.
- Added a technical-details window with automatic diagnostics on open and manual refresh.
- Improved certificate and private-key status messages.
- Made SimplySign provider-name detection case-insensitive and token-boundary aware.
- Added the Windows status code from silent private-key access checks to diagnostics and confirmation prompts; a failed silent check does not by itself block interactive signing.
- Continued development of PowerShell Authenticode signing and verification.

This is a development version. SimplySign cloud signing requires end-to-end validation with an active SimplySign account and client.