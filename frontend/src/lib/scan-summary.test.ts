import { describe, expect, it } from "vitest";
import { primaryHostname, readObservations, readStoredSummary, scanHostnames } from "@/lib/scan-summary";
import { makeScan } from "@/test/fixtures";

describe("reading the stored summary of an assessment", () => {
  it("reads the fields the worker stored", () => {
    const summary = readStoredSummary(makeScan().summary);
    expect(summary).toMatchObject({
      postureScore: 86,
      durationMs: 72_000,
      ruleCatalogVersion: "2026.1",
      truncatedByDeadline: false,
      requests: { http: 4, tls: 2, dns: 9 },
      components: 3,
    });
    expect(summary?.findings).toEqual({
      total: 2,
      new: 2,
      updated: 0,
      reopened: 0,
      bySeverity: { critical: 0, high: 1, medium: 1, low: 0, info: 0 },
    });
    expect(summary?.hosts).toEqual([
      {
        hostname: "app.example.com",
        assessed: true,
        httpsAvailable: true,
        finalUrl: "https://app.example.com/",
        findings: 2,
        notAssessed: 1,
      },
    ]);
  });

  it("has no summary when the assessment stored none", () => {
    expect(readStoredSummary(null)).toBeNull();
  });

  it("reads a field of another type as missing instead of guessing", () => {
    const summary = readStoredSummary({
      posture_score: "86",
      duration_ms: null,
      truncated_by_deadline: "no",
      requests: "many",
      findings: { total: 2, by_severity: "none" },
      hosts: [{ hostname: "a.example.com", assessed: 1 }, "not a host", { findings: 3 }],
    });
    expect(summary).toMatchObject({
      postureScore: null,
      durationMs: null,
      truncatedByDeadline: null,
      requests: null,
      components: null,
    });
    expect(summary?.findings).toEqual({ total: 2, new: null, updated: null, reopened: null, bySeverity: null });
    expect(summary?.hosts).toEqual([
      { hostname: "a.example.com", assessed: null, httpsAvailable: null, finalUrl: null, findings: null, notAssessed: null },
    ]);
  });
});

describe("reading the scope of an assessment", () => {
  it("lists the hostnames, the primary first", () => {
    const scan = makeScan({ configuration: { hostnames: ["app.example.com", "www.example.com"] } });
    expect(scanHostnames(scan)).toEqual(["app.example.com", "www.example.com"]);
    expect(primaryHostname(scan)).toBe("app.example.com");
  });

  it("has no hostname when the configuration names none", () => {
    expect(scanHostnames(makeScan({ configuration: {} }))).toEqual([]);
    expect(primaryHostname(makeScan({ configuration: { hostnames: "app.example.com" } }))).toBeNull();
  });
});

describe("reading the observations of an assessment", () => {
  it("names an observation by the kind stored inside it", () => {
    expect(readObservations([{ host: "a.example.com", kind: "observation", detail: { kind: "robots_txt", status_code: 200 } }])).toEqual([
      { host: "a.example.com", kind: "robots_txt", lines: ["status_code: 200"] },
    ]);
  });

  it("explains a check group that could not be assessed", () => {
    expect(
      readObservations([
        { host: "a.example.com", kind: "not_assessed", detail: { check_group: "dns", reason: "caa_lookup_timeout", rules: ["DNS-006"] } },
      ]),
    ).toEqual([
      {
        host: "a.example.com",
        kind: "not_assessed",
        lines: ["DNS could not be assessed", "Reason: caa_lookup_timeout", "Rules: DNS-006"],
      },
    ]);
  });

  it("says how many records were dropped when the list was truncated", () => {
    expect(readObservations([{ host: null, kind: "truncated", detail: { dropped: 12 } }])).toEqual([
      { host: null, kind: "truncated", lines: ["12 records were dropped."] },
    ]);
  });

  it("skips what is not a record and has none for a missing list", () => {
    expect(readObservations([null, "text", 3])).toEqual([]);
    expect(readObservations(undefined)).toEqual([]);
  });
});
