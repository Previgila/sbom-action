// Pure rules of the action (tested): which runs upload, which version and whether it is on the market
// (Previgila ADR 0015, decisions 6 and 7), and what the job summary says.

const SEMVER = /^v?(\d+\.\d+\.\d+)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$/;

/** "v1.2.3-rc1" → { version: "1.2.3-rc1", prerelease: true }; null when not semver. */
export function parseTag(tag) {
  const m = SEMVER.exec(tag);
  if (!m) return null;
  return { version: tag.replace(/^v/, ""), prerelease: Boolean(m[2]) };
}

/**
 * What to upload for this run, or why not. `event` is the parsed GITHUB_EVENT_PATH; `ref` is GITHUB_REF.
 * Returns { skip: reason } or { version, prerelease, releasedAt }.
 */
export function resolveRun({ eventName, event = {}, ref = "", versionInput = "" }) {
  const override = versionInput.trim();
  if (eventName === "pull_request" || eventName === "pull_request_target")
    return { skip: "Pull requests are not uploaded: only releases change what is on the market." };
  if (eventName === "release") {
    const release = event.release ?? {};
    if (event.action && event.action !== "published")
      return { skip: `Release ${event.action}: only published releases are uploaded.` };
    if (release.draft) return { skip: "Draft releases are never uploaded." };
    const tag = release.tag_name ?? "";
    const parsed = parseTag(tag);
    return {
      version: override || tag.replace(/^v/, ""),
      prerelease: Boolean(release.prerelease) || Boolean(parsed?.prerelease),
      releasedAt: release.published_at ?? null,
    };
  }
  if (ref.startsWith("refs/tags/")) {
    const tag = ref.slice("refs/tags/".length);
    const parsed = parseTag(tag);
    if (!parsed && !override) return { skip: `Tag ${tag} is not a version like v1.2.3: not uploaded.` };
    return {
      version: override || parsed.version,
      prerelease: parsed ? parsed.prerelease : false,
      releasedAt: null,
    };
  }
  // Branch pushes and manual runs on a branch: one rolling version, never on the market.
  return { version: override || "development", prerelease: true, releasedAt: null };
}

/** Why the job should fail, or null (fail-on defaults to none: the release already exists). */
export function failReason(result, failOn) {
  if (failOn === "exploited" || failOn === "critical") {
    if (result.knownExploited > 0) return `${result.knownExploited} known-exploited vulnerabilities found`;
  }
  if (failOn === "critical" && result.matches?.critical > 0)
    return `${result.matches.critical} critical vulnerabilities found`;
  return null;
}

/** Markdown for $GITHUB_STEP_SUMMARY. */
export function summary(result, { version, prerelease }) {
  const m = result.matches ?? {};
  const c = result.coverage ?? {};
  const lines = [
    `### Previgila: ${version}${prerelease ? " (pre-release, not on the market)" : ""}`,
    "",
    result.unchanged ? "The same SBOM was already uploaded for this version: nothing changed." : "",
    `| Components | Can be checked | Cannot be checked | Vulnerabilities | Known exploited |`,
    `|---|---|---|---|---|`,
    `| ${result.componentCount ?? 0} | ${c.checkable ?? 0} | ${(c.notCheckable ?? 0) + (c.unidentified ?? 0)} | ${m.total ?? 0} (critical ${m.critical ?? 0}, high ${m.high ?? 0}) | ${result.knownExploited ?? 0} |`,
    "",
    result.status === "checking"
      ? "Previgila is still checking this large SBOM; results and alerts follow in the app."
      : "",
    (c.notCheckable ?? 0) + (c.unidentified ?? 0) > 0
      ? "Components that cannot be checked have no PURL or CPE Previgila can look up: an SBOM from your build system (Yocto create-spdx, Zephyr west spdx) usually has more."
      : "",
    result.versionUrl ? `[Open in Previgila](${result.versionUrl})` : "",
  ];
  return lines.filter((l, i) => l !== "" || lines[i - 1] !== "").join("\n") + "\n";
}

/** Query string for the intake. With OIDC the server reads repository, ref and commit from GitHub's token. */
export function intakeQuery({ product, version, prerelease, releasedAt, fileName, env, oidc }) {
  const q = new URLSearchParams({ productId: product, version, prerelease: String(prerelease), fileName });
  if (releasedAt) q.set("releasedAt", releasedAt);
  if (!oidc) {
    q.set("repo", env.GITHUB_REPOSITORY ?? "");
    q.set("ref", (env.GITHUB_REF ?? "").replace(/^refs\/(tags|heads)\//, ""));
    q.set("commit", env.GITHUB_SHA ?? "");
    q.set("runUrl", `${env.GITHUB_SERVER_URL}/${env.GITHUB_REPOSITORY}/actions/runs/${env.GITHUB_RUN_ID}`);
  }
  return q.toString();
}
