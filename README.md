# Previgila SBOM action

Uploads the SBOM of every release of your product to [Previgila](https://www.previgila.com), which checks its
components for known vulnerabilities, flags actively exploited ones and keeps the EU Cyber Resilience Act
(Article 14) reporting deadlines in view.

It has no dependencies and no build step: `action.yml` runs `src/main.mjs` on Node 24. The source of truth is
`integrations/sbom-action` in Previgila's main repository; this repository is published from it.

## Use it

1. In Previgila, open the product and add your repository as a **Trusted repository** (product page).
2. Add `.github/workflows/previgila.yml`:

```yaml
name: Previgila SBOM
on:
  release:
    types: [published] # drafts never; pre-releases arrive as versions not on the market
  workflow_dispatch:
permissions:
  contents: read
  id-token: write # GitHub's OIDC token: no secret to store or rotate
jobs:
  sbom:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      # Build the release and its SBOM here (Yocto create-spdx, Zephyr west spdx, ...)
      - uses: previgila/sbom-action@v1
        with:
          product: <product ID from Previgila>
          sbom-path: build/sbom.spdx.json
```

No trusted repository? Create an API token for the product in Previgila, store it as the secret
`PREVIGILA_TOKEN` and add `token: ${{ secrets.PREVIGILA_TOKEN }}`.

## Inputs

| Input | Default | |
|---|---|---|
| `product` | (required) | Previgila product ID |
| `version` | release tag without a leading `v`; `development` for branch pushes | product version |
| `mode` | `upload` | `upload` the SBOM your build wrote (preferred), or `generate` one |
| `sbom-path` | | the SBOM file (CycloneDX or SPDX JSON) |
| `scan-path` | `.` | what to scan in `generate` mode: a directory, a built root file system or an image |
| `generator` | `syft` | `syft` (v1.18.1) or `cdxgen` (11.0.3) in `generate` mode |
| `token` | | a Previgila API token; empty = GitHub OIDC with a trusted repository |
| `fail-on` | `none` | `exploited`, `critical` or `none` |
| `api-url` | `https://www.previgila.com` | your Previgila address (partners use their own domain) |

Outputs: `version-url` (link to the version) and `known-exploited` (count).

Pin the action to a commit if your security policy asks for it: `previgila/sbom-action@<commit SHA> # v1`.

The workflow's `on:` must match the trigger the repository is trusted for in Previgila (published releases,
version tags or pushes to the default branch): Previgila refuses runs of other events. The product page shows the
matching workflow and the product ID.

## What counts as a release

- `release: published` uploads the release tag as the version; drafts are never uploaded. GitHub pre-releases
  and tags like `v1.2.3-rc1`, `-beta`, `-alpha` arrive as versions **not on the market** (switch them on in
  Previgila when you sell them).
- A tag push uploads only semver tags (`v1.2.3`). Tags with a prefix (`gateway-v4.2.0`, common in monorepos)
  are not versions: set `version:` yourself, for example `version: ${{ github.ref_name }}` after stripping the
  prefix in an earlier step, and trust the repository for published releases or the default branch.
- A branch push never creates a version per commit: it replaces one rolling `development` version, not on the
  market.
- Pull requests are not uploaded.

## Failing the job

`fail-on` defaults to `none`: when a release is published it already exists, so failing the job blocks nothing.
The action always writes a job summary and a warning annotation when a known-exploited vulnerability is found.

To be stopped **before** the final release, publish your release candidates as GitHub pre-releases (they arrive in
Previgila as versions not on the market) and set `fail-on: exploited`: the candidate's run fails when it contains
an actively exploited component, before you publish the final release. `exploited` = listed by CISA KEV or ENISA
EUVD, or marked by your team; `critical` = that, or any vulnerability rated critical (CVSS 9.0 or higher). With
`fail-on` set, the action waits for Previgila's check of large SBOMs (up to 10 minutes).

## Yocto, Zephyr and other firmware builds

Firmware builds rarely fit on `ubuntu-latest`: run the build on your own runner (`runs-on: self-hosted`) and add
this step after it, or attach the SBOM to the release and fetch it in this workflow (`gh release download`).
Previgila reads one JSON document per upload:

- Yocto Styhead (5.1) and later write SPDX 3.0 as one file, `tmp/deploy/images/<machine>/<image>.spdx.json`:
  upload that.
- Older Yocto (SPDX 2.2) writes an archive of one document per recipe (`<image>.spdx.tar.zst`) plus an index;
  Previgila does not read the archive yet. Use a CycloneDX or SPDX 2.3 export of the image if you have one.
- Zephyr: `west spdx` writes several documents in `build/spdx/`; upload `app.spdx` (the application with its
  modules). It is tag-value SPDX, which Previgila does not read yet: convert it to JSON first.

## Generated SBOMs

An SBOM from your build system (Yocto `create-spdx`, Zephyr `west spdx`) covers more than a scan afterwards,
especially C libraries copied into the source tree. Previgila shows how many components it can and cannot check.
