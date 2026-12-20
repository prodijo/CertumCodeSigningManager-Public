# Certum Code Signing Manager – validation plan

This checklist is intended for Windows/Visual Studio validation. No test below is considered passed until it has been run on the target Windows system.

## 1. Physical smart-card regression

- Select **Physical Card**.
- Insert the known-working physical smart card and enter its SHA-1 thumbprint.
- Sign a disposable test executable or other supported PE file.
- Complete the card/provider prompt if Windows displays one.
- Confirm signing succeeds and the post-sign certificate thumbprint matches the configured certificate.
- Run Verify and confirm Windows Authenticode verification succeeds.
- Repeat with the card removed; confirm the operation fails safely and reports the provider/key-access problem.

## 1A. Verify result classification

- Verify a disposable file signed by the configured Certum certificate; expect green **[SUCCESS]**.
- Verify a known-good Microsoft-signed Windows executable; expect green **[VALID - OTHER SIGNER]**, with Authenticode verification successful and configured-certificate match **NO**.
- Verify a validly signed file when signer details or the configured thumbprint cannot be compared; expect orange **[VALID - IDENTITY UNVERIFIED]**.
- Verify an unsigned or modified test file; expect red **[FAILED]**.
- Confirm that a valid other-signer result is counted as successfully verified, not as a failed verification.

## 2. SimplySign certificate selection

- Sign in to SimplySign Desktop using the Certum-provided OTP flow.
- Confirm the virtual certificate appears in Current User\Personal.
- Use that certificate's SHA-1 thumbprint, not the physical card's thumbprint.
- Select **SimplySign (Cloud)** and refresh diagnostics.
- Confirm the diagnostic report records the provider actually returned by Windows.
- Confirm a physical-card certificate is rejected in SimplySign mode.

## 3. SimplySign signing

- **Initial end-to-end test passed on 2026-12-09:** the user signed `ConsoleApp1.exe` with the SimplySign certificate; SignTool returned exit code 0, Authenticode verification returned exit code 0, and the signer SHA-1 matched the configured certificate.
- Repeat with a disposable DLL and a second independent EXE.
- Repeat after the SimplySign session expires; confirm the user receives a useful provider/session error and can sign in again.
- Do not use PKCS#11 or PowerShell Set-AuthenticodeSignature for SimplySign signing.
- Certum has confirmed that it does not restrict customers' use of Code Signing certificates in their own environments and recommends SignTool or JarSigner. Its response does not explicitly address launching SignTool from a third-party application after a user-initiated action; see the policy note in README.

## 4. Auto Detect

- Select **Auto Detect** and configure the appropriate source-specific SHA-1 thumbprint(s).
- With only one distinct source available, confirm the matching configured certificate is selected when the signing operation starts.
- With both distinct sources available and no reliable automatic distinction, confirm the named source-choice dialog is shown.
- Confirm the choice applies only to the current operation and the saved Auto Detect preference remains selected.
- Verify the signature and signer identity, and confirm the existing SignTool path is unchanged.

## 4A. Provider status updates and Auto Detect selection

- Select **Physical Card** with the reader disconnected; confirm the main window reports that no reader is detected.
- Connect the reader and insert the card; confirm the main-window status updates. Remove the card and disconnect the reader; confirm the status updates again without changing the selected provider.
- Select **SimplySign (Cloud)**. Sign in, sign out, close SimplySign Desktop, and restart it. Confirm the main-window process-presence hint updates within the configured polling interval. Do not interpret process detection as proof of authentication or cloud-key availability.
- Select **Auto Detect** with both distinct certificates configured. Exercise the physical-only, SimplySign-only, both-available, and neither-available cases. When the source is ambiguous, confirm the named choice dialog appears and Cancel aborts the operation.
- Confirm choosing a source in the Auto Detect prompt does not change the saved provider preference or overwrite the separate certificate thumbprints.
- Confirm Auto Detect's main-window status remains general and does not show stale reader/SimplySign predictions.

## 5. Preflight diagnostics and logs

- Start a signing attempt and inspect `CertumTechnicalLog.txt`.
- Confirm the `[PRE-SIGN DIAGNOSTICS]` block records source, SHA-1, certificate presence, provider, key type, silent key-access result/status, SignTool path validation, and timestamp URL.
- Confirm no PIN, OTP, password, authentication token, or private-key material is written to the log.
- Test an invalid SignTool path and invalid timestamp URL; confirm signing is stopped before the signing operation starts.
- Confirm per-file result logs still contain signing and verification outcomes.

## 5A. Input validation and persisted settings

- Enter a valid 40-hex-character SHA-1 thumbprint; confirm it is accepted. Test supported separators and confirm normalization is consistent.
- Paste source code, non-ASCII characters, invalid punctuation, too-short values, and overlong values into the SHA-1 field; confirm invalid input cannot be used for signing.
- Test valid HTTP and HTTPS timestamp URLs, including a path and query string. Test malformed schemes, missing host names, invalid ports, whitespace, quotes, control characters, and malformed percent escapes; confirm invalid URLs are rejected.
- Manually place invalid SHA-1 and timestamp values in the application's per-user registry settings, then restart the application. Confirm invalid persisted values are rejected and do not reach signing.
- Confirm valid previously saved values remain available and invalid values are not written back. Confirm unrelated settings (for example SignTool path and window placement) are still saved when a certificate or timestamp field contains invalid text.
- Attempt signing with invalid settings loaded from the registry; confirm the operation is blocked before SignTool or the PowerShell signing path is launched.

## 5B. CardManager diagnostics and readiness

- With Physical Card selected, test CardManager installed and not installed. Confirm the installation-registration row reports the observed state and missing CardManager is treated as a physical-card requirement.
- Install CardManager while the application is already running. Press Refresh and confirm Technical Details updates; confirm the main-window readiness state and Sign + Verify availability are recalculated without restarting the application.
- Disconnect the reader and remove the card independently. Confirm only the corresponding reader/card rows are marked unavailable.
- Select SimplySign (Cloud) with CardManager absent. Confirm CardManager absence is not reported as a missing SimplySign requirement and does not block cloud signing.
- In Auto Detect, test physical-card, SimplySign-only, both-available, and neither-available states. Confirm the correct source requirements are applied and no stale readiness state remains after Refresh.
- Confirm the CardManager diagnostic means installation registration detected; do not treat it as proof that the service/process or card middleware is operational.

## 5C. Technical Details row coloring and PIN warning

- Confirm missing required component rows are highlighted without coloring adjacent rows or wrapped continuation text incorrectly.
- Confirm the private-key PIN-required heading is orange while the explanatory text and status code remain black.
- Resize the Technical Details window and refresh repeatedly; confirm coloring remains attached to the intended character range rather than line positions.
- Confirm a silent private-key check failure alone does not disable signing when interactive provider access is available. Complete a physical-card signing test and record whether the expected PIN prompt appears.

## 5D. Log size management

- Generate enough technical and per-file log output to cross the configured active-log size threshold. Confirm each log rotates independently and the new active log is created.
- Confirm month-boundary rotation, archive retention, and aggregate archive-size cleanup.
- Confirm concurrent or rapid log writes do not corrupt the active log or archive set.
- Record actual configured limits from the source; do not infer them from this checklist.

## 6. File-in-use user notification

- Use a disposable test executable in a controlled test folder.
- Keep the file open with an exclusive write/delete lock from a separate test process, then attempt Sign + Verify.
- Confirm the application reports the file as in use/locked when SignTool returns a recognized sharing/lock error.
- Confirm the user-facing warning names the affected file and advises closing the application or waiting for build/update/security activity to finish.
- Confirm the result window and technical log retain the raw SignTool output and error category.
- Confirm a normal unlocked test executable still signs and verifies successfully.
- Repeat on a non-English Windows installation if available; file-in-use classification is best-effort and may depend on SignTool/provider output.

## 6A. Compact-window status layout

- Resize the main window down to its minimum permitted size; confirm both status rows remain visible below the action buttons.
- Trigger a short configuration-status message and a longer operation-status message; confirm text is not clipped and wraps within the available width.
- Resize the window wider and taller again; confirm the file list and action buttons retain their correct positions and remain usable.
- Repeat at the Windows display scaling settings used on the target machine. Record any clipping or overlap; do not assume DPI behavior is validated until tested on Windows.

## 7. Build and static checks

- Open `CertumCodeSigningManager.sln` in the intended Visual Studio version.
- Rebuild **Debug x64** and **Release x64**.
- Resolve compiler errors before runtime testing; review warnings separately.
- Run the above tests on a Windows machine with the required Windows SDK, SignTool, smart-card middleware, and SimplySign Desktop installed.
- Record Visual Studio Code Analysis separately from compiler warnings and runtime tests; a clean Code Analysis result does not replace the runtime checklist.

## Current status (updated 2026-12-20, after the latest message-text correction)

The following additional checks have now been reported by the user on the modified source:

- Visual Studio Code Analysis was run and reported no findings.
- A three-file signing/batch test was performed.
- Both signing routes were exercised: SimplySign Cloud and the physical Certum card.
- A working timestamp URL was tested successfully.
- An intentionally incorrect timestamp URL was tested; the application displayed the expected validation warning.
- The wording of that warning was corrected to state `http://` only, matching the production URL validator. The user reports that the tests were performed with this modified source.

These results are user-reported. The exact per-file results and whether every one of the three files was signed separately through each provider are not specified here, so no more detailed coverage is claimed.

The following end-to-end signing tests and build checks had also been reported successful by the user on Windows:

- **Debug x64 Rebuild after the stack-usage fix:** succeeded; the previous MSVC C6262 warning (76,220 bytes of stack) no longer appeared.
- **Release x64 Rebuild:** succeeded.
- **Physical Certum card + EXE after the stack-usage fix:** signing and post-sign Verify succeeded.
- **SimplySign Cloud signing after the stack-usage fix:** signing and verification succeeded.
- SimplySign + DLL: signing and verification passed in an earlier test.
- Physical Certum card + PowerShell `.ps1`: signing and verification passed in an earlier test.

The following validation remains outstanding unless separately completed. The latest provider-status and Auto Detect changes require the additional tests in section 4A. The newly reported batch/provider/timestamp tests do not by themselves complete these separate diagnostic and negative-test cases:

- Auto Detect behavior with both certificate sources available, including confirmation of which certificate is selected.
- Windows runtime test of the file-in-use notification.
- SimplySign session-expiry behavior and the remaining negative/preflight tests listed above.
- If needed, obtain a separate clarification from Certum on whether launching the official SignTool from this third-party application after an explicit user action is covered by its recommended manual-signing procedure. The existing written response confirms no general restriction on use in customer environments but does not expressly answer this implementation detail.

The reported Debug x64 and Release x64 rebuilds and the physical-card and SimplySign tests provide confirmation after the stack-usage change. They do not establish that every remaining diagnostic, Auto Detect, and negative test has passed. The assistant environment did not run MSVC, SignTool, a physical smart card, or SimplySign Desktop; the Windows results above were reported by the user.

### Signing certificate validity pre-check

- Configure a certificate whose `NotAfter` date is in the past. Start a signing operation and confirm that the application displays **Certificate expired**, does not launch SignTool or the PowerShell signing path, and records the stopped operation in the status area.
- Configure a certificate whose `NotBefore` date is in the future. Confirm that signing is stopped with **Certificate not yet valid**.
- Configure a currently valid certificate and confirm that the existing signing workflow continues normally.
- Confirm that Verify-only operations are not blocked by this signing-certificate pre-check.


### 1.1.7-dev changes and validation status

The 1.1.7-dev development work includes stricter SHA-1 and timestamp URL validation, validation of persisted settings, CardManager installation diagnostics, refreshed signing-readiness state, Technical Details row highlighting, clearer PIN-required guidance, and reduced stack usage. The user reports that both Debug x64 and Release x64 Rebuilds after the heap-allocation change succeeded. The previous Debug-build C6262 warning disappeared. Physical-card EXE signing plus Verify and SimplySign Cloud signing plus verification were also reported successful after that change.

The remaining Auto Detect, file-in-use, session-expiry, and negative/preflight tests remain outstanding. See the status above and the individual checklist items; do not infer that every checklist item has passed.
