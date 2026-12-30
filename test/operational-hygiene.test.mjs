import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { inspectFile, inspectText, scanHistory, scanTree } from "../scripts/operational-hygiene.mjs";

describe("operational-information hygiene", () => {
  it("rejects operational identifiers, paths, endpoints and personal addresses", () => {
    const cases = [
      ["tenant = " + ["12345678", "1234", "4321", "8123", "123456789abc"].join("-"), "unreviewed-identifier"],
      ["/" + "subscriptions/" + "sample", "azure-resource-path"],
      ["/" + "resourceGroups/" + "sample", "azure-resource-path"],
      ["https://service." + "azurecontainerapps.io", "azure-resource-endpoint"],
      ["https://account.table." + "core.windows.net", "azure-resource-endpoint"],
      ["https://registry." + "azurecr.io", "azure-resource-endpoint"],
      ["person@" + "outlook.com", "non-synthetic-email"],
      ["-----BEGIN " + "PRIVATE KEY-----", "key-material"],
    ];
    for (const [text, category] of cases) assert.ok(inspectFile("README.md", text).includes(category), category);
  });
  it("rejects private deployment files, credentials and unexpected artifacts", () => {
    for (const path of [".env", ".env.production", "infra/main.bicep", ".github/workflows/deploy.yml",
      "key.pem", "scripts/__pycache__/tool.pyc", "notes.txt", "archive.zip"]) {
      assert.ok(inspectFile(path, "").length, path);
    }
    assert.deepEqual(inspectFile(".env.example", "ENTRA_CLIENT_ID="), []);
    assert.deepEqual(inspectFile(".github/workflows/copilot-review.yml", ""), []);
  });
  it("permits documented public constants and reserved-domain synthetic examples only", () => {
    assert.deepEqual(inspectFile("src/config.ts", "9188040d-6c67-4c5b-b112-36a304b66dad"), []);
    assert.deepEqual(inspectFile("test/e2e.test.mjs", "6f1c3b52-2d0e-4c7a-9b51-0c2f4e8a7d13"), []);
    assert.ok(inspectFile("README.md", "6f1c3b52-2d0e-4c7a-9b51-0c2f4e8a7d13").length);
    assert.deepEqual(inspectFile("README.md", "alice@example.com user@local.test https://graph.microsoft.com"), []);
  });
  it("rejects references to non-public systems without echoing them", () => {
    // Assembled from word fragments, so this file itself holds none of the vocabulary it tests.
    const cat = (...parts) => parts.join("");
    const hashed = [cat("au", "to rel", "ease"), cat("Au", "to-rel", "ease"), cat("rel", "ease.js", "on"), cat("han", "doff"),
      cat("prep", "are ima", "ge")];
    const wording = [cat("outlook-mcp-", "other"), cat("acangialosi/", "other-repo"), cat("a sib", "ling repo", "sitory"),
      cat("separate", "ly man", "aged"), cat("the deploy", "ment oper", "ator"), cat("deploy ", "repo")];
    for (const text of [...hashed, ...wording]) {
      assert.deepEqual(inspectText(`note: ${text}.`), ["non-public-reference"], text);
      assert.deepEqual(inspectFile("README.md", `note: ${text}.`), ["non-public-reference"], text);
    }
    assert.deepEqual(inspectText("acangialosi/outlook-mcp-server releases are released; deployment files are rejected"), []);
    assert.deepEqual(inspectFile("package-lock.json", cat("au", "to rel", "ease")), []);
  });
  it("checks every commit message and diff on every ref", () => {
    const dir = mkdtempSync(join(tmpdir(), "hygiene-history-"));
    const git = (...args) => execFileSync("git", ["-C", dir, "-c", "user.name=t", "-c", "user.email=t@t", ...args], { stdio: "pipe" });
    try {
      git("init", "-q", "-b", "main");
      git("commit", "-q", "--allow-empty", "-m", "init");
      assert.deepEqual(scanHistory(dir), []);
      git("checkout", "-q", "-b", "feature");
      git("commit", "-q", "--allow-empty", "-m", "tune", "-m", "needed by " + ["han", "doff"].join(""));
      assert.deepEqual(scanHistory(dir).map((f) => f.category), ["non-public-reference"]);
      git("checkout", "-q", "main");
      git("branch", "-q", "-D", "feature");
      assert.deepEqual(scanHistory(dir), [], "an unreachable commit is not history");
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
  it("passes the complete application working tree", async () => {
    assert.deepEqual(await scanTree(fileURLToPath(new URL("..", import.meta.url))), []);
  });
});
