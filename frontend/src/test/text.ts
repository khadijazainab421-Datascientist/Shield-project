/**
 * A text matcher for an element whose whole text is `text`, however the
 * element splits it into child elements.
 */
export const hasText =
  (text: string) =>
  (_: string, node: Element | null): boolean =>
    node?.textContent === text;
