import { describe, expect, it, vi } from "vitest";
import {
  findThreatById,
  searchThreatCatalog,
  THREAT_CATALOG,
} from "../src/threat-catalog.js";
import { lookupCveOnline, normalizeCveId } from "../src/cve-lookup.js";

describe("threat-catalog fuzzy lookup", () => {
  it("ranks exact ID matches first across ATT&CK, ATLAS, and CWE", () => {
    expect(searchThreatCatalog("T1195.002")[0]?.id).toBe("T1195.002");
    expect(searchThreatCatalog("AML.T0051")[0]?.id).toBe("AML.T0051");
    expect(searchThreatCatalog("CWE-863")[0]?.id).toBe("CWE-863");
  });

  it("finds techniques by natural-language keywords", () => {
    const envResults = searchThreatCatalog("process.env");
    expect(envResults.some((e) => e.id === "T1552")).toBe(true);

    const dnsResults = searchThreatCatalog("dns tunneling");
    expect(dnsResults[0]?.id).toBe("T1048.003");

    const promptResults = searchThreatCatalog("prompt injection");
    expect(promptResults.some((e) => e.id === "AML.T0051")).toBe(true);

    const timingResults = searchThreatCatalog("timingsafeequal");
    expect(timingResults[0]?.id).toBe("CWE-208");
  });

  it("supports case-insensitive exact lookups and ensures every entry has a D3FEND hint", () => {
    expect(findThreatById("t1648")?.name).toBe("Serverless Execution");
    for (const entry of THREAT_CATALOG) {
      expect(entry.d3fendHint.length).toBeGreaterThan(10);
      expect(entry.url).toMatch(/^https:\/\//);
    }
  });
});

describe("cve-lookup", () => {
  it("validates and normalizes CVE identifiers", () => {
    expect(normalizeCveId("cve-2026-136998")).toBe("CVE-2026-136998");
    expect(normalizeCveId("CVE-2026-77179")).toBe("CVE-2026-77179");
    expect(normalizeCveId("not-a-cve")).toBeNull();
  });

  it("parses primary CVE.org API responses cleanly", async () => {
    const mockFetch = vi.fn<typeof fetch>().mockResolvedValue(
      new Response(
        JSON.stringify({
          containers: {
            cna: {
              descriptions: [
                {
                  lang: "en",
                  value: "Docker Sandboxes host proxy credential authorization flaw.",
                },
              ],
              problemTypes: [{ descriptions: [{ cweId: "CWE-863" }] }],
              metrics: [{ cvssV3_1: { baseScore: 8.2, baseSeverity: "HIGH" } }],
              references: [{ url: "https://example.com/advisory" }],
            },
          },
        }),
        { status: 200 },
      ),
    );

    const res = await lookupCveOnline("CVE-2026-136998", mockFetch);
    expect(res.id).toBe("CVE-2026-136998");
    expect(res.severity).toBe("HIGH (8.2)");
    expect(res.cwes).toEqual(["CWE-863"]);
    expect(res.references).toEqual(["https://example.com/advisory"]);
  });

  it("falls back to OSV.dev when CVE.org returns 404", async () => {
    const mockFetch = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(new Response("Not Found", { status: 404 }))
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            summary: "OSV advisory summary",
            database_specific: { cwe_ids: ["CWE-59"], severity: "HIGH" },
            references: [{ url: "https://osv.dev/ref" }],
          }),
          { status: 200 },
        ),
      );

    const res = await lookupCveOnline("CVE-2026-77179", mockFetch);
    expect(res.id).toBe("CVE-2026-77179");
    expect(res.summary).toBe("OSV advisory summary");
    expect(res.cwes).toEqual(["CWE-59"]);
    expect(res.sourceUrl).toBe("https://osv.dev/vulnerability/CVE-2026-77179");
  });

  it("rejects malformed CVE IDs without making network calls", async () => {
    const mockFetch = vi.fn<typeof fetch>();
    await expect(lookupCveOnline("bad-id", mockFetch)).rejects.toThrow(
      /Invalid CVE identifier/,
    );
    expect(mockFetch).not.toHaveBeenCalled();
  });
});
