# Documentation and GitHub Readiness Audit

**Reviewed source package:** Certum Code Signing Manager 1.1.7-dev working files supplied on 2026-12-20  
**Review date:** 2026-12-20  
**Scope:** documentation consistency and development-change coverage. This is not a Windows build, penetration test, or certification of signing behavior.

## Summary

The supplied working files include the native Win32 C source, Visual Studio resource script, README, changelog, user guide, testing plan, and security policy. The C source reports application version `1.1.7`; the resource script reports FileVersion and ProductVersion `1.1.7.0`. The documentation has been updated to identify the work as `1.1.7-dev` and to describe the recent provider-diagnostic, input-validation, settings-persistence, and UI changes.

The project remains a development build. After the heap-allocation stack-usage change, the user reported a successful Debug x64 Rebuild with the previous MSVC C6262 warning no longer present. The user also reported successful physical-card EXE signing and post-sign Verify, and successful SimplySign Cloud signing and verification after that change. Release x64 Rebuild remains outstanding.

## 1.1.7-dev documentation coverage

- README: development version/status, provider diagnostics, input validation, and security notes.
- User Guide: CardManager diagnostic scope, PIN-required warning interpretation, and invalid persisted settings behavior.
- Testing Plan: registry tampering/restart tests, malformed input tests, CardManager install/refresh behavior, provider separation, row coloring, PIN prompts, and log rotation.
- Security Policy: trust-boundary validation, registry values treated as untrusted input, safe settings persistence, and log privacy.
- Changelog: summary of the 1.1.7-dev changes and outstanding validation.

## Findings and publication checks

1. Debug x64 Rebuild after the stack-usage change is reported successful and C6262 is reported resolved. Rebuild the exact final source in Release x64 and review all remaining warnings.
2. Physical-card EXE signing/Verify and SimplySign Cloud signing/verification after the stack-usage change are reported successful. Run the remaining tests in `TESTING_1.1.7-dev.md`, especially Auto Detect, invalid registry values, and Refresh after installing CardManager while the application is open.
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

- Release x64 rebuild of the exact final 1.1.7-dev source has not been reported.
- The Debug x64 rebuild and physical-card/SimplySign tests are user-reported results; this documentation update did not independently execute those tests.
- CardManager installation-registration detection does not prove process/service health or successful private-key access.
- No exhaustive static analysis, dependency audit, malware scan, penetration test, or cryptographic review was performed.
- No Git commit, push, pull request, or merge was performed.

Keep this package on the development branch until the outstanding checks are complete.
