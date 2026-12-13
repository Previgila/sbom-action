import { describe, expect, it } from "vitest";
import { failReason, intakeQuery, parseTag, resolveRun, summary } from "./lib.mjs";

describe("which runs upload, as which version (ADR 0015, decision 6)", () => {
  it("uploads published releases, never drafts, and marks pre-releases", () => {
    expect(
      resolveRun({
        eventName: "release",
        event: { action: "published", release: { tag_name: "v4.3.0", published_at: "2026-12-01T10:00:00Z" } },
      }),
    ).toEqual({ version: "4.3.0", prerelease: false, releasedAt: "2026-12-01T10:00:00Z" });
    expect(
      resolveRun({ eventName: "release", event: { action: "created", release: { tag_name: "v1.0.0" } } })
        .skip,
    ).toMatch(/published/);
    expect(
      resolveRun({
        eventName: "release",
        event: { action: "published", release: { tag_name: "v1.0.0", draft: true } },
      }).skip,
    ).toMatch(/Draft/);
    expect(
      resolveRun({ eventName: "release", event: { release: { tag_name: "v1.0.0", prerelease: true } } })
        .prerelease,
    ).toBe(true);
    expect(
      resolveRun({ eventName: "release", event: { release: { tag_name: "v2.0.0-rc1" } } }),
    ).toMatchObject({ version: "2.0.0-rc1", prerelease: true });
  });

  it("uploads semver tags only, and branch pushes as one rolling development version", () => {
    expect(resolveRun({ eventName: "push", ref: "refs/tags/v1.2.3" })).toMatchObject({
      version: "1.2.3",
      prerelease: false,
    });
    expect(resolveRun({ eventName: "push", ref: "refs/tags/1.2.3-beta.2" })).toMatchObject({
      prerelease: true,
    });
    expect(resolveRun({ eventName: "push", ref: "refs/tags/nightly" }).skip).toMatch(/not a version/);
    expect(resolveRun({ eventName: "push", ref: "refs/heads/main" })).toMatchObject({
      version: "development",
      prerelease: true,
    });
    expect(resolveRun({ eventName: "workflow_dispatch", ref: "refs/heads/main" }).version).toBe(
      "development",
    );
    expect(resolveRun({ eventName: "pull_request", ref: "refs/pull/3/merge" }).skip).toMatch(/Pull requests/);
    expect(resolveRun({ eventName: "push", ref: "refs/heads/main", versionInput: "5.0" }).version).toBe(
      "5.0",
    );
  });

  it("parses tags", () => {
    expect(parseTag("v1.2.3+build.5")).toEqual({ version: "1.2.3+build.5", prerelease: false });
    expect(parseTag("release-7")).toBeNull();
  });
});

describe("result handling (decision 7)", () => {
  const result = {
    componentCount: 10,
    coverage: { checkable: 7, notCheckable: 1, unidentified: 2 },
    matches: { total: 3, critical: 1, high: 1 },
    knownExploited: 1,
    versionUrl: "https://x/products/p?v=v",
  };
  it("never fails by default; fails on exploited or critical only when asked", () => {
    expect(failReason(result, "none")).toBeNull();
    expect(failReason(result, "exploited")).toMatch(/known-exploited/);
    expect(failReason({ ...result, knownExploited: 0 }, "exploited")).toBeNull();
    expect(failReason({ ...result, knownExploited: 0 }, "critical")).toMatch(/critical/);
  });
  it("summarises with coverage and the cannot-be-checked count", () => {
    const md = summary(result, { version: "4.3.0", prerelease: false });
    expect(md).toContain("| 10 | 7 | 3 |");
    expect(md).toContain("[Open in Previgila](https://x/products/p?v=v)");
    expect(md).toContain("cannot be checked");
  });
  it("sends repository details itself only with a token (OIDC carries them signed)", () => {
    const env = {
      GITHUB_REPOSITORY: "a/b",
      GITHUB_REF: "refs/tags/v1.0.0",
      GITHUB_SHA: "abc1234",
      GITHUB_SERVER_URL: "https://github.com",
      GITHUB_RUN_ID: "5",
    };
    const base = {
      product: "p",
      version: "1.0.0",
      prerelease: false,
      releasedAt: null,
      fileName: "sbom.json",
      env,
    };
    expect(new URLSearchParams(intakeQuery({ ...base, oidc: true })).has("repo")).toBe(false);
    const q = new URLSearchParams(intakeQuery({ ...base, oidc: false }));
    expect(q.get("ref")).toBe("v1.0.0");
    expect(q.get("runUrl")).toBe("https://github.com/a/b/actions/runs/5");
  });
});
