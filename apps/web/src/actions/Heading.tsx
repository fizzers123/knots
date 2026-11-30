import { forwardRef, type ReactNode } from "react";

export type HeadingLevel = 2 | 3 | 4 | 5;

export function nextLevel(level: HeadingLevel): HeadingLevel {
  return level === 5 ? 5 : ((level + 1) as HeadingLevel);
}

interface HeadingProps {
  level: HeadingLevel;
  id?: string;
  className?: string | undefined;
  tabIndex?: number;
  children: ReactNode;
}

/** A heading whose level the embedding page chooses, so no level is skipped. */
export const Heading = forwardRef<HTMLHeadingElement, HeadingProps>(function Heading(
  { level, children, ...rest },
  ref,
) {
  const Tag = `h${level}` as const;
  return (
    <Tag ref={ref} {...rest}>
      {children}
    </Tag>
  );
});
