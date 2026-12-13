# Release Procedure

This project publishes from version-matched Git tags through
`.github/workflows/publish.yml`. The workflow runs CI before publication,
checks that the tag version matches `package.json`, and chooses the npm
distribution tag from the package version.

## Pre-release candidate

This repository uses npm trusted publishing through GitHub Actions OIDC.
Before the first prerelease publish, enable **Allow npm dist-tag** for this
workflow in the package's npm trusted-publisher configuration. npm documents
this as a separate permission from direct publishing in its
[dist-tag publishing guide](https://docs.npmjs.com/getting-started/using-tags/).
The workflow installs npm CLI 12.2.3 before publishing so its OIDC dist-tag
support is available.


1. Merge the implementation and documentation PRs into `main`.
2. Select a SemVer prerelease such as `2.0.0-rc.1`.
3. Update both `package.json` and `package-lock.json` using npm's version
   command, then commit that version change:

   ~~~bash
   npm version 2.0.0-rc.1 --no-git-tag-version
   git add package.json package-lock.json
   git commit -m "chore(release): prepare v2.0.0-rc.1"
   ~~~

4. Create and push the matching tag from that commit:

   ~~~bash
   git tag v2.0.0-rc.1
   git push origin main --follow-tags
   ~~~

5. The publish workflow validates that the tag suffix and package version
   match exactly. A prerelease package version (containing a SemVer prerelease
   suffix) is published with the npm `next` dist-tag, not `latest`.
6. Install the candidate for validation with:

   ~~~bash
   npm install @majikah/majik-universal-id@next
   ~~~

Do not reuse a published name/version combination. Every candidate must have
a unique SemVer prerelease version, such as rc.1, rc.2, and so on.

## Stable 2.0.0 release

After the release candidate is accepted:

1. Update `package.json` and `package-lock.json` to `2.0.0` and commit the
   version change.
2. Ensure `CHANGELOG.md` reflects the final release scope and date.
3. Create and push the exact matching tag:

   ~~~bash
   git tag v2.0.0
   git push origin main --follow-tags
   ~~~

4. The publish workflow publishes a stable version without an explicit
   non-default tag, so npm's `latest` tag is updated.

## Pre-publish checklist

- [ ] Node.js 24 clean install with `npm ci`.
- [ ] `npm run typecheck`.
- [ ] `npm test` and all V1/V2 protocol suites.
- [ ] `npm run build`.
- [ ] Review `npm pack --dry-run` and confirm the package contains the
      generated `dist` files and required package metadata.
- [ ] Confirm package exports and declaration files for root, `/v1`,
      `/v2`, `/protocol/v1`, and `/protocol/v2`.
- [ ] Verify V1 fixture loading, opt-in migration with the correct unlocked
      key, and rejection of locked or mismatched keys.
- [ ] Verify the final Git tag matches the version in both package manifests.

The CI workflow is the automated gate. This checklist covers package and
release-specific checks that should be completed before creating the tag.
