import { describe, expect, it } from "vitest";
import {
  BUNDLED_PLUGINS,
  classifyContent,
  deriveGuardConfig,
  detectSensitiveKinds,
  formatJsonPretty,
  fuzzyScore,
  luhnValid,
  pushClipEntry,
  purgeExpiredEntries,
  searchEntries,
  stripTrackingParams,
} from "./engine";
import type { ClipEntry } from "./types";

describe("clipcrypt UI engine", () => {
  it("strips marketing tracking parameters while keeping functional query and fragment", () => {
    const dirty =
      "https://example.org/guide?page=2&utm_source=social&fbclid=abc&gclid=def&lang=en#crypto";
    expect(stripTrackingParams(dirty)).toBe(
      "https://example.org/guide?page=2&lang=en#crypto"
    );
    expect(stripTrackingParams("https://example.org/guide?page=2")).toBeNull();
  });

  it("blocks protected password manager source apps", () => {
    const guard = deriveGuardConfig(BUNDLED_PLUGINS);
    for (const app of ["1Password", "Bitwarden.exe", "KeePassXC", "vault-zero"]) {
      const res = pushClipEntry([], "secret-value", { sourceApp: app }, guard);
      expect(res.outcome.status).toBe("blocked");
      expect(res.entries).toHaveLength(0);
    }
  });

  it("detects Luhn cards, PEM headers, and tokens as ephemeral with 30s TTL purge", () => {
    const guard = deriveGuardConfig(BUNDLED_PLUGINS);
    const card = ["4111", "1111", "1111", "1111"].join("-");
    expect(luhnValid("4111111111111111")).toBe(true);
    expect(luhnValid("4111111111111112")).toBe(false);

    const t0 = 1_700_000_000_000;
    const pushed = pushClipEntry([], card, { now: t0 }, guard);
    expect(pushed.outcome.status).toBe("stored");
    expect(pushed.entries[0].ephemeral).toBe(true);
    expect(pushed.entries[0].preview).toContain("1111");
    expect(pushed.entries[0].preview).not.toContain("4111");

    expect(purgeExpiredEntries(pushed.entries, t0 + 15_000)).toHaveLength(1);
    expect(purgeExpiredEntries(pushed.entries, t0 + 31_000)).toHaveLength(0);

    const pemHeader = `${"-----BEGIN "}EC ${"PRIVATE KEY-----"}\nsynthetic\n${"-----END "}EC ${"PRIVATE KEY-----"}`;
    expect(detectSensitiveKinds(pemHeader)).toContain("pem_key");
  });

  it("ranks fuzzy and substring matches and filters by tag and pinned state", () => {
    const guard = deriveGuardConfig(BUNDLED_PLUGINS);
    let entries: ClipEntry[] = [];
    entries = pushClipEntry(
      entries,
      "cargo test --workspace",
      { pin: true, snippetTitle: "Cargo Workspace Tests" },
      guard
    ).entries;
    entries = pushClipEntry(
      entries,
      '{"status":"ok","items":[1,2,3]}',
      {},
      guard
    ).entries;

    expect(classifyContent('{"a":1}')).toEqual(["json"]);
    expect(fuzzyScore("crgwksp", "Cargo Workspace Tests")).toBeGreaterThan(0);

    const pinnedHits = searchEntries(entries, "crg", "all", true);
    expect(pinnedHits).toHaveLength(1);
    expect(pinnedHits[0].entry.pinned).toBe(true);

    const jsonHits = searchEntries(entries, "", "json", false);
    expect(jsonHits).toHaveLength(1);
    expect(formatJsonPretty(jsonHits[0].entry.content, 2)).toContain('  "status": "ok"');
  });
});
