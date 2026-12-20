# Documentation and GitHub Readiness Audit

**Reviewed source package:** Certum Code Signing Manager 1.1.7-dev working files supplied on 2026-12-20  
**Review date:** 2026-12-20  
**Scope:** Documentation consistency and development-change coverage. This is not a Windows build, penetration test, or certification of signing behavior.

## Summary

The supplied working files include the native Win32 C source, Visual Studio resource script, README, changelog, user guide, testing plan, and security policy. The C source reports application version `1.1.7`; the resource script reports FileVersion and ProductVersion `1.1.7.0`. The documentation has been updated to identify the work as `1.1.7-dev` and to describe the recent provider-diagnostic, input-validation, settings-persistence, and UI changes.

The project remains a development build. After the heap-allocation stack-usage change, the user reported successful Debug x64 and Release x64 Rebuilds. The previous MSVC C6262 warning no longer appeared in the Debug build. The user also reported successful physical-card EXE signing and post-sign Verify, and successful SimplySign Cloud signing and verification after that change.

## 1.1.7-dev documentation coverage

- README: development version/status, provider diagnostics, input validation, and security notes.
- User Guide: CardManager diagnostic scope, PIN-required warning interpretation, and invalid persisted settings behavior.
- Testing Plan: registry tampering/restart tests, malformed input tests, CardManager install/refresh behavior, provider separation, row coloring, PIN prompts, and log rotation.
- Security Policy: trust-boundary validation, registry values treated as untrusted input, safe settings persistence, and log privacy.
- Changelog: summary of the 1.1.7-dev changes and outstanding validation.

## Findings and publication checks

1. Debug x64 and Release x64 Rebuilds after the stack-usage change are reported successful; C6262 is reported resolved in the Debug build. Review any remaining compiler warnings in the final source.
2. Physical-card EXE signing/Verify and SimplySign Cloud signing/verification after the stack-usage change are reported successful. Run the remaining tests in `TESTING.md`, especially Auto Detect, invalid registry values, and Refresh after installing CardManager while the application is open.
3. Confirm that SimplySign mode is not blocked by missing proCertum CardManager and that physical-card mode does require the middleware.
4. Confirm the Technical Details highlighting colors only the intended text ranges after refresh and resizing.
5. Confirm both logs rotate independently and enforce the configured retention/aggregate limits by testing actual log growth.
6. Retain Certum's written response with project records. It confirms no general restriction on use of Code Signing certificates in customer environments and recommends SignTool or JarSigner, but it does not explicitly address a third-party application launching SignTool after a user-initiated action.
7. Review the final Git staging area for real signing logs, local paths, certificate details, screenshots, private keys, and credentials.

## Repository/privacy notes

- Confirm that public maintainer attribution is intentional before pushing.
- Do not publish screenshots that expose real certificate thumbprints, local user paths, or other identifying information.
- Inspect `git status` and the staged diff before every push; ignore rules do not remove files already tracked.

## Not verified

- The Debug x64 and Release x64 rebuilds and physical-card/SimplySign tests are user-reported results; this documentation update did not independently execute those tests.
- CardManager installation-registration detection does not prove process/service health or successful private-key access.
- No exhaustive static analysis, dependency audit, malware scan, penetration test, or cryptographic review was performed.
- A documentation-consolidation commit was created and pushed to the development branch. The GitHub compare/PR preparation was reviewed; no merge to `master` has been performed.

Keep this package on the development branch until the outstanding checks are complete.