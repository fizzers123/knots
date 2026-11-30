import { forwardRef, type HTMLAttributes } from "react";

export type HeadingLevel = 1 | 2 | 3 | 4 | 5 | 6;

const TAGS = ["h1", "h2", "h3", "h4", "h5", "h6"] as const;

export function subLevel(level: HeadingLevel): HeadingLevel {
  return level >= 6 ? 6 : ((level + 1) as HeadingLevel);
}

/**
 * The drawer is an h2 in the overlay (below the page's h1) and the h1 on the entity
 * page, so its section headings shift with it and no level is skipped.
 */
export const Heading = forwardRef<
  HTMLHeadingElement,
  HTMLAttributes<HTMLHeadingElement> & { level: HeadingLevel }
>(function Heading({ level, ...props }, ref) {
  const Tag = TAGS[level - 1] ?? "h6";
  return <Tag ref={ref} {...props} />;
});
