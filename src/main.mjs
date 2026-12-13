// previgila/sbom-action: a thin client of Previgila's upload API (M5.8-812). No dependencies: the logic stays
// on the server; this file only finds the SBOM, authenticates and reports.
import { execFileSync } from "node:child_process";
import { appendFileSync, mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { failReason, intakeQuery, resolveRun, summary } from "./lib.mjs";

/** Pinned generator versions (update deliberately; Dependabot watches the action repo). */
export const SYFT_VERSION = "v1.18.1";
export const CDXGEN_VERSION = "11.0.3";

const env = process.env;
const input = (name) => (env[`INPUT_${name.toUpperCase()}`] ?? "").trim();
const command = (name, message) => console.log(`::${name}::${message.replace(/\r?\n/g, "%0A")}`);
const output = (name, value) => env.GITHUB_OUTPUT && appendFileSync(env.GITHUB_OUTPUT, `${name}=${value}\n`);

function fail(message) {
  command("error", message);
  process.exitCode = 1;
}

/** GitHub's OIDC token for the Previgila address (needs `permissions: id-token: write`), or null. */
async function oidcToken(audience) {
  if (!env.ACTIONS_ID_TOKEN_REQUEST_URL || !env.ACTIONS_ID_TOKEN_REQUEST_TOKEN) return null;
  const url = `${env.ACTIONS_ID_TOKEN_REQUEST_URL}&audience=${encodeURIComponent(audience)}`;
  const res = await fetch(url, {
    headers: { authorization: `Bearer ${env.ACTIONS_ID_TOKEN_REQUEST_TOKEN}` },
  });
  if (!res.ok) throw new Error(`GitHub did not give an OIDC token (${res.status})`);
  return (await res.json()).value;
}

function generate(generator, scanPath) {
  const dir = join(env.RUNNER_TEMP ?? "/tmp", "previgila");
  mkdirSync(dir, { recursive: true });
  const file = join(dir, "sbom.cdx.json");
  if (generator === "cdxgen") {
    execFileSync("npx", ["--yes", `@cyclonedx/cdxgen@${CDXGEN_VERSION}`, "-r", "-o", file, scanPath], {
      stdio: "inherit",
    });
  } else {
    const installer = execFileSync("curl", [
      "-sSfL",
      "https://raw.githubusercontent.com/anchore/syft/main/install.sh",
    ]);
    execFileSync("sh", ["-s", "--", "-b", dir, SYFT_VERSION], {
      input: installer,
      stdio: ["pipe", "inherit", "inherit"],
    });
    execFileSync(join(dir, "syft"), ["scan", scanPath, "-o", `cyclonedx-json=${file}`], { stdio: "inherit" });
  }
  command(
    "notice",
    `SBOM generated with ${generator}. An SBOM from your build system (Yocto create-spdx, Zephyr west spdx) usually covers more, especially vendored C code.`,
  );
  return file;
}

async function main() {
  const product = input("product");
  const mode = input("mode") || "upload";
  const failOn = input("fail-on") || "none";
  const apiUrl = (input("api-url") || "https://www.previgila.com").replace(/\/+$/, "");
  if (!product) return fail("Set the product input to the Previgila product ID.");

  const event = env.GITHUB_EVENT_PATH ? JSON.parse(readFileSync(env.GITHUB_EVENT_PATH, "utf8")) : {};
  const run = resolveRun({
    eventName: env.GITHUB_EVENT_NAME,
    event,
    ref: env.GITHUB_REF,
    versionInput: input("version"),
  });
  if (run.skip) return command("notice", run.skip);

  let file = input("sbom-path");
  if (mode === "generate") file = generate(input("generator") || "syft", input("scan-path") || ".");
  else if (!file) return fail("Set sbom-path to the SBOM your build wrote, or use mode: generate.");

  const token = input("token");
  const bearer = token || (await oidcToken(apiUrl));
  if (!bearer)
    return fail(
      "No credentials: add `permissions: id-token: write` (and trust this repository on the product's page in Previgila), or pass a token.",
    );
  const headers = { authorization: `Bearer ${bearer}` };

  const body = gzipSync(readFileSync(file));
  const query = intakeQuery({ product, ...run, fileName: file.split("/").pop(), env, oidc: !token });
  const res = await fetch(`${apiUrl}/api/sboms/intake?${query}`, {
    method: "POST",
    headers: { ...headers, "content-type": "application/json", "content-encoding": "gzip" },
    body,
  });
  let result = await res.json().catch(() => ({}));
  if (!res.ok)
    return fail(
      `Previgila refused the upload (${res.status}): ${result.error ?? res.statusText}${result.hint ? `\n${result.hint}` : ""}`,
    );

  // Wait for a long check only when the job may fail on its result (decision 8).
  if (result.status === "checking" && failOn !== "none" && result.jobRunId) {
    for (let i = 0; i < 60 && result.status === "checking"; i++) {
      await new Promise((r) => setTimeout(r, 10_000));
      const fresh = token ? headers : { authorization: `Bearer ${await oidcToken(apiUrl)}` };
      const poll = await fetch(`${apiUrl}/api/jobs/${result.jobRunId}`, { headers: fresh });
      if (poll.ok) result = { ...result, ...(await poll.json()) };
    }
  }

  if (env.GITHUB_STEP_SUMMARY) appendFileSync(env.GITHUB_STEP_SUMMARY, summary(result, run));
  output("version-url", result.versionUrl ?? "");
  output("known-exploited", String(result.knownExploited ?? 0));
  if (result.knownExploited > 0)
    command(
      "warning",
      `${result.knownExploited} known-exploited vulnerabilities in ${run.version}: a CRA report may be due within 24 hours of awareness. ${result.versionUrl ?? ""}`,
    );
  const reason = failReason(result, failOn);
  if (reason) fail(`${reason} (fail-on: ${failOn})`);
  console.log(
    `Previgila: ${result.componentCount ?? 0} components, ${result.matches?.total ?? 0} vulnerabilities. ${result.versionUrl ?? ""}`,
  );
}

main().catch((error) => fail(error instanceof Error ? error.message : String(error)));
