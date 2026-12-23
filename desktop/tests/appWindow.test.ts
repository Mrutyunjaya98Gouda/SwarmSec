import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { isAppPage, serveAppFile } from "../main/appWindow";

const dir = fs.mkdtempSync(path.join(os.tmpdir(), "swarmsec-window-"));
const root = path.join(dir, "dist");
beforeAll(() => {
  fs.mkdirSync(path.join(root, "assets"), { recursive: true });
  fs.mkdirSync(path.join(dir, "dist-private"));
  fs.writeFileSync(path.join(root, "index.html"), "<p>app</p>");
  fs.writeFileSync(path.join(root, "assets", "a.js"), "1");
  fs.writeFileSync(path.join(root, "notes.txt"), "not for the page");
  fs.writeFileSync(path.join(dir, "secret.js"), "secret");
  fs.writeFileSync(path.join(dir, "dist-private", "secret.js"), "secret");
});
afterAll(() => fs.rmSync(dir, { recursive: true, force: true }));

describe("files for the window", () => {
  it("serves the page with a policy that forbids foreign code and connections", async () => {
    const reply = await serveAppFile(root, "app://swarmsec/");
    expect(await reply.text()).toBe("<p>app</p>");
    const policy = reply.headers.get("Content-Security-Policy");
    expect(policy).toContain("default-src 'none'");
    expect(policy).toContain("script-src 'self';");
    expect(policy).not.toContain("connect-src");
    const script = await serveAppFile(root, "app://swarmsec/assets/a.js");
    expect(script.headers.get("Content-Type")).toContain("javascript");
  });

  it.each([
    "app://swarmsec/../secret.js",
    "app://swarmsec/..%2fsecret.js",
    "app://swarmsec/%2e%2e%2fsecret.js",
    "app://swarmsec/..%5csecret.js",
    "app://swarmsec/..%2fdist-private%2fsecret.js",
    "app://swarmsec//etc/hosts",
    "app://swarmsec/%2fetc%2fhosts.js",
    "app://swarmsec/index.html%00.js",
    "app://swarmsec/%",
    "app://swarmsec/notes.txt",
    "app://swarmsec/assets",
    "app://other/index.html",
    "file:///etc/hosts",
  ])("refuses %s", async (url) => {
    expect((await serveAppFile(root, url)).status).toBe(404);
  });
});

it("knows its own page", () => {
  const dev = "http://localhost:5179";
  expect(isAppPage("app://swarmsec/")).toBe(true);
  expect(isAppPage("http://localhost:5179/x", dev)).toBe(true);
  for (const url of ["app://swarmsec.example/", "file:///app/index.html", dev, "about:blank", ""]) {
    expect(isAppPage(url)).toBe(false);
  }
  expect(isAppPage("http://localhost:5179.example.org/", dev)).toBe(false);
});
