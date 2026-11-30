export interface KnotsMarkProps {
  /** Colours the knot (stroke) through `color`. */
  className?: string | undefined;
  /** Colours the five nodes through `fill`; without it they take the knot's colour. */
  nodeClassName?: string | undefined;
}

/**
 * The KNOTS mark (apps/web/public/brand/knots-mark.svg), inlined so `currentColor` and
 * the design tokens theme it. No style attributes: the CSP forbids inline styles.
 *
 * Decorative: always used next to the product name, so hidden from screen readers.
 */
export function KnotsMark({ className, nodeClassName }: KnotsMarkProps) {
  return (
    <svg className={className} viewBox="0 0 64 28" aria-hidden="true" focusable="false">
      <path
        d="M32 14C36 9.5 40.5 2 46 2C53.7 2 60 7.4 60 14C60 20.6 53.7 26 46 26C40.5 26 36 18.5 32 14C28 9.5 23.5 2 18 2C10.3 2 4 7.4 4 14C4 20.6 10.3 26 18 26C23.5 26 28 18.5 32 14Z"
        fill="none"
        stroke="currentColor"
        strokeWidth="2.75"
        strokeLinejoin="round"
      />
      <g className={nodeClassName} fill="currentColor">
        <circle cx="32" cy="14" r="3.25" />
        <circle cx="8.1" cy="5.5" r="3" />
        <circle cx="8.1" cy="22.5" r="3" />
        <circle cx="55.9" cy="5.5" r="3" />
        <circle cx="55.9" cy="22.5" r="3" />
      </g>
    </svg>
  );
}
