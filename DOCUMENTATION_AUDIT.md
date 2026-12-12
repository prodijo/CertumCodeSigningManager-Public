# Documentation and GitHub Readiness Audit

**Reviewed source package:** `CertumCodeSigningManager-1.1.6-dev-English-Only-Documentation.zip`  
**Review date:** 2026-12-12  
**Scope:** repository files, user-facing documentation, project configuration, source comments, and public-repository hygiene. This is a source/documentation review, not a Windows build, penetration test, or certification of signing behavior.

## Summary

The repository already contains a useful README, changelog, testing plan, security policy, and MIT license. A separate `USER_GUIDE.md` is appropriate and has been added. The README should remain a concise project overview; the user guide should explain operational workflows.

The source contains explanatory comments around provider decisions, key access, thread ownership, diagnostics, and signing flow. The December 12 language cleanup translated the Finnish comments identified in the prior review. This language pass did not change executable C statements or signing behavior.

## Findings and recommended actions

### High priority before public GitHub publication

1. **Validate the exact final source on Windows.** The current package has not been rebuilt and tested as a whole after the latest UI/status changes in this environment. Run Debug x64 and Release x64 Rebuild All and execute the test matrix in `TESTING.md`.
2. **Resolve Certum policy clarification.** README and user guide correctly state that technical success does not establish permission for a third-party application to launch SignTool. Obtain and retain written clarification or keep the limitation prominent.
3. **Review the source for secrets and personal data before pushing.** No obvious credentials or private-key files were identified in the file inventory, but logs, screenshots, local paths, certificate thumbprints, and personal details must be reviewed separately. Do not publish real signing logs or diagnostic captures without redaction.
4. **Review attribution/privacy.** The README and About dialog include the maintainer's full name. Confirm that this is the intended public attribution before publishing.

### Medium priority

5. **Update CHANGELOG.md.** It currently describes earlier Auto Detect virtual-card diagnostics as the latest change, while the current source also includes operation-local certificate choice, manual-provider status reporting, SimplySign process polling, and the native Win32 selection dialog. Add an accurate current entry and clearly label older entries as historical.
6. **Update TESTING.md.** Its status section is dated 2026-12-09 and predates the latest Auto Detect selection prompt and live status updates. Add explicit tests for manual Physical Card removal/insertion, SimplySign Desktop start/exit/logout, polling refresh, ambiguous Auto Detect choice/cancel, and ensuring the saved Auto Detect preference is unchanged.
7. **Source comment language.** The identified Finnish source comments have been translated into English. Recheck comments when making future source changes; this does not establish that every comment is technically current.
8. **Document dependencies accurately.** The project uses the `v145` toolset and static CRT settings (`MultiThreaded` Release, `MultiThreadedDebug` Debug). README now identifies the toolset requirement. Confirm the intended Visual Studio release/toolset availability on a clean build machine.
9. **Add a release packaging procedure.** Document how to build, sign, verify, and package the EXE, and how to verify that the package contains no PDBs, logs, user settings, or credentials.

### Low priority / cleanup

10. `.gitattributes` is the Visual Studio-generated default and contains stale comments referring to C# and many unrelated project types. It can be simplified to line-ending normalization plus explicit binary treatment for `.ico` and `.png`.
11. `CertumCodeSigningManager.vcxproj.user` is user-specific and should not be committed. It is already covered by `*.user` in `.gitignore`.
12. `CertumCodeSigningManager1.aps` is generated and should not be committed. It is covered by `*.aps` in `.gitignore`.
13. `CertumCodeSigningManager.rc` is a zero-byte file and appears redundant beside `CertumCodeSigningManager1.rc`; confirm it is not referenced, then remove it from the repository if unused.
14. `images/.gitkeep` is unnecessary if the screenshot is retained in the same folder; it may be removed.
15. README's author field and About-dialog attribution should be kept consistent. Add repository URL, support/contact route, and release/download instructions once the public GitHub URL and release process are finalized.

## Source-comment review

The inspected `main.c` includes explanatory comments in these areas:

- certificate-source preference vs. effective operation source;
- settings migration and non-secret registry storage;
- worker-thread/UI-thread ownership;
- certificate provider and private-key diagnostics;
- SimplySign process/component detection and its limitations;
- Auto Detect's operation-local choice;
- file-in-use classification and safe reporting;
- signing/verification flow and PowerShell-specific behavior.

The identified Finnish comments around certificate/private-key lookup, SimplySign component checks, smart-card reader checks, and related helpers were translated in the December 12 language cleanup. The translation was limited to comments; executable statements were not intentionally changed.

No literal `TODO`, `FIXME`, `HACK`, or `XXX` markers were found in the inspected `main.c` excerpt/search.

## Repository inventory notes

The reviewed ZIP contains the source, Visual Studio project and solution, resource script, icon, documentation, and application screenshot. The current reviewed package inventory does not include the previously observed generated `.aps` or user-specific `.vcxproj.user` files.

- `main.c`, Visual Studio solution/project, resource files, and icon;
- `README.md`, `CHANGELOG.md`, `TESTING.md`, `SECURITY.md`, and `LICENSE`;
- a large application screenshot under `images/`;
- an empty `CertumCodeSigningManager.rc` file.

The `.gitignore` already excludes `*.aps` and `*.user`, build output, logs, and common certificate/private-key formats. That is good baseline hygiene, but ignore rules do not replace a pre-push review of staged files.

## Not verified in this audit

- No MSVC build was run.
- No EXE startup test was run on a clean Windows machine.
- No physical smart card, SimplySign Desktop, SignTool, or timestamp service was exercised.
- No exhaustive static-analysis, dependency, malware, or cryptographic review was performed.
- No GitHub push or repository settings were changed.

See `TESTING.md` for the required Windows validation before tagging a public release.


## English-language cleanup and release version update (December 12, 2026)

The Finnish-language comments identified in `main.c` during the previous review have been translated into English. The change is limited to comments; executable C statements and signing behavior were not modified. The Markdown documentation and repository text files were scanned for Finnish-language text. The application version is now set to `1.1.6` in the source, README, and user guide. The Windows resource script uses numeric `FILEVERSION` and `PRODUCTVERSION` values of `1,1,6,0`, with matching string values `1.1.6.0`.

This is a language consistency pass, not a proof of technical correctness or a complete security audit.


## Release-candidate version consistency

The application display version is `1.1.6`. The Windows resource script reports numeric file and product versions `1.1.6.0`. Historical changelog entries retain their original `-dev` labels; these identify earlier development milestones and are not the current application version. This package remains a release candidate until the Windows build and runtime checklist has been completed.
