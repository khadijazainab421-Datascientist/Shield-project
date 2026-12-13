import { describe, expect, it } from "vitest";
import { evidenceLines, readReference } from "@/lib/evidence";

describe("printing the stored evidence", () => {
  it("prints one line per value, with the keys in a stable order", () => {
    expect(evidenceLines({ host: "app.example.com", chain_length: 1, verified: false })).toEqual([
      'chain_length: 1',
      'host: "app.example.com"',
      "verified: false",
    ]);
  });

  it("keeps a string a string, so a value cannot be mistaken for a label", () => {
    expect(evidenceLines({ header: "X: injected" })).toEqual(['header: "X: injected"']);
  });

  it("prints a list of scalars on one line and steps into a list of objects", () => {
    expect(evidenceLines({ ciphers: ["A", "B"], hosts: [{ name: "a" }, { name: "b" }] })).toEqual([
      'ciphers: ["A","B"]',
      'hosts[0].name: "a"',
      'hosts[1].name: "b"',
    ]);
  });

  it("prints null and an empty object as they are", () => {
    expect(evidenceLines({ value: null, nested: {} })).toEqual(["nested: {}", "value: null"]);
  });

  it("prints the object itself at the depth limit", () => {
    let deep: Record<string, unknown> = { j: 1 };
    for (const key of ["i", "h", "g", "f", "e", "d", "c", "b", "a"]) deep = { [key]: deep };

    // Eight levels of keys are walked; the ninth is printed as the value.
    expect(evidenceLines(deep)).toEqual(['a.b.c.d.e.f.g.h: {"i":{"j":1}}']);
  });

  it("prints a value that is not an object", () => {
    expect(evidenceLines("plain")).toEqual(['evidence: "plain"']);
    expect(evidenceLines([])).toEqual(["evidence: []"]);
  });
});

describe("reading a stored reference", () => {
  it("links an absolute http or https address", () => {
    expect(readReference({ name: "RFC 8446", url: "https://www.rfc-editor.org/rfc/rfc8446" })).toEqual({
      name: "RFC 8446",
      url: "https://www.rfc-editor.org/rfc/rfc8446",
      urlText: null,
    });
  });

  it("keeps an address of another scheme as text", () => {
    expect(readReference({ name: "Local", url: "javascript:alert(1)" })).toEqual({
      name: "Local",
      url: null,
      urlText: "javascript:alert(1)",
    });
  });

  it("keeps a relative address as text", () => {
    expect(readReference({ name: "Relative", url: "/docs/tls" }).url).toBeNull();
  });

  it("names a reference without a name by its address", () => {
    expect(readReference({ url: "https://example.com/" }).name).toBe("https://example.com/");
  });

  it("prints an entry of another shape as it is stored", () => {
    expect(readReference("RFC 8446")).toEqual({ name: "RFC 8446", url: null, urlText: null });
    expect(readReference(42).name).toBe("42");
    expect(readReference({ label: "x" }).name).toBe('{"label":"x"}');
  });
});
