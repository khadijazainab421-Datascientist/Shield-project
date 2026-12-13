/**
 * The stored evidence as plain text.
 *
 * The API returns evidence exactly as the scanner stored it and never renders
 * it. The interface prints it the way the PDF report does: one line per value,
 * keys in a stable order, a list of scalars on one line, and nothing
 * interpreted. Every line is text; no value is ever treated as markup.
 */

/** Deeper nesting is printed as the value itself, as the report does. */
const MAX_DEPTH = 8;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isScalar(value: unknown): boolean {
  return value === null || typeof value !== "object";
}

/** A scalar as JSON text: a string keeps its quotes, so a value is never mistaken for a label. */
function scalar(value: unknown): string {
  try {
    return JSON.stringify(value) ?? String(value);
  } catch {
    return String(value);
  }
}

export function evidenceLines(evidence: unknown): string[] {
  const lines: string[] = [];

  const walk = (value: unknown, prefix: string, depth: number): void => {
    const label = prefix || "evidence";
    if (isRecord(value) && depth < MAX_DEPTH) {
      const keys = Object.keys(value).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      if (keys.length === 0) {
        lines.push(`${label}: {}`);
        return;
      }
      for (const key of keys) walk(value[key], prefix ? `${prefix}.${key}` : key, depth + 1);
      return;
    }
    if (Array.isArray(value) && depth < MAX_DEPTH) {
      if (value.every(isScalar)) {
        lines.push(`${label}: ${scalar(value)}`);
        return;
      }
      value.forEach((item, index) => walk(item, `${label}[${index}]`, depth + 1));
      return;
    }
    lines.push(`${label}: ${scalar(value)}`);
  };

  walk(evidence, "", 0);
  return lines;
}

export interface Reference {
  /** What the entry says, as text. */
  name: string;
  /** The address, when it is an absolute `http` or `https` URL; otherwise `null`. */
  url: string | null;
  /** The address as stored, when it is not a safe link. */
  urlText: string | null;
}

/** A stored reference. Only an absolute `http` or `https` address becomes a link. */
export function readReference(value: unknown): Reference {
  if (isRecord(value)) {
    const name = typeof value.name === "string" ? value.name : null;
    const address = typeof value.url === "string" ? value.url : null;
    if (name !== null || address !== null) {
      const url = safeHref(address);
      return { name: name ?? address ?? "Reference", url, urlText: address !== null && url === null ? address : null };
    }
  }
  if (typeof value === "string") {
    return { name: value, url: safeHref(value), urlText: null };
  }
  return { name: scalar(value), url: null, urlText: null };
}

function safeHref(value: string | null): string | null {
  if (value === null) return null;
  try {
    const url = new URL(value);
    return url.protocol === "http:" || url.protocol === "https:" ? url.toString() : null;
  } catch {
    return null;
  }
}
