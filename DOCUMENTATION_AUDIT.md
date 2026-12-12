# Documentation and GitHub Readiness Audit

**Reviewed source package:** `CertumCodeSigningManager-1.1.6-Status-Area-Layout.zip`  
**Review date:** 2026-12-12  
**Scope:** source inventory, Visual Studio project configuration, documentation consistency, repository hygiene, and obvious secret/personal-data patterns. This is not a Windows build, penetration test, or certification of signing behavior.

## Summary

The package contains the native Win32 C source, Visual Studio solution/project, resource script, application icon, MIT license, README, changelog, user guide, testing plan, and security policy. The application version is consistently `1.1.6` in the C source and user-facing documentation. The project is configured for x64 Debug and Release using the `v145` toolset and static CRT linkage.

The current source includes certificate-validity pre-checking before signing, separate Authenticode/signing-identity result classifications, and two status rows below the action buttons. The exact package still requires a Windows rebuild and runtime validation.

## Findings and publication checks

### Required before treating this as a release

1. Rebuild the exact source package in Visual Studio using Debug x64 and Release x64.
2. Run the tests in `TESTING.md`, including expired/not-yet-valid certificates, result classification, Auto Detect, provider status updates, and compact-window layout.
3. Retain Certum's written response with project records. It confirms that Certum does not restrict customers' use of Code Signing certificates in their own environments and recommends SignTool or JarSigner, but it does not explicitly address launching SignTool from a third-party application after a user-initiated action. Keep this distinction clear; technical success is not policy approval.
4. Review the final Git staging area for real signing logs, local paths, certificate details, screenshots, private keys, and credentials.

### Repository/privacy notes

5. `README.md`, `LICENSE`, and the About dialog contain the maintainer's full name. Confirm that this is intended public attribution before pushing.
6. The supplied application screenshot displays a certificate SHA-1 thumbprint and depicts an earlier UI layout. It is not referenced by the README. Do not publish it as a current screenshot; replace it with a current, redacted image if a screenshot is desired.
7. `.gitignore` excludes common build output, user-specific Visual Studio files, logs, certificate/private-key formats, and temporary exports. Still inspect `git status` and the staged diff before every push; ignore rules do not remove files already tracked.

### Build configuration

8. `CertumCodeSigningManager.sln` defines Debug x64 and Release x64 only.
9. `CertumCodeSigningManager.vcxproj` uses `PlatformToolset` `v145`, C17, Unicode, and static CRT settings (`MultiThreadedDebug` for Debug and `MultiThreaded` for Release). Build on a Visual Studio installation that provides this toolset.
10. `CertumCodeSigningManager1.rc` is the resource script referenced by the project. The zero-byte `CertumCodeSigningManager.rc` is not referenced and is unnecessary.

## Checks performed on the supplied package

- ZIP inventory inspected; source, project, resource, and documentation files are present.
- `.gitignore` reviewed for build output, user settings, logs, and signing material exclusions.
- Source searched for common private-key headers, credential assignments, and obvious embedded SHA-1 values; no such source matches were found.
- No `.pfx`, `.p12`, `.pem`, `.key`, `.cer`, `.crt`, `.log`, `.pdb`, `.exe`, `.dll`, `.user`, or `.aps` files were present in the package inventory.
- `APP_VERSION` is `1.1.6`; the project resource version is `1.1.6.0`.
- The empty unreferenced resource file and unused `.gitkeep` marker are excluded from the cleaned publication package.

## Not verified

- No MSVC build was run in this environment.
- No application startup or UI/DPI test was run on Windows.
- No SignTool, timestamp service, physical smart card, or SimplySign Desktop operation was run.
- No exhaustive static analysis, dependency audit, malware scan, or cryptographic review was performed.
- No Git commit, push, pull request, or merge was performed.

Use `TESTING.md` for the required Windows validation. Keep this package as a development/release-candidate branch until the outstanding checks are complete.
