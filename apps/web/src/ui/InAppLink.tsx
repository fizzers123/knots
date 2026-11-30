import { useRouter } from "@tanstack/react-router";
import type { AnchorHTMLAttributes, MouseEvent, ReactNode } from "react";

import { sameOriginPath } from "../shell/browse";

export interface InAppLinkProps extends Omit<AnchorHTMLAttributes<HTMLAnchorElement>, "href"> {
  href: string;
  children: ReactNode;
}

interface Navigator {
  navigate: (options: { href: string }) => Promise<void>;
}

/**
 * A link to a path inside the app. The path is checked first (same origin, an ordinary
 * absolute path: shell/browse.ts `sameOriginPath`), so a stored or computed href can never
 * become an open redirect or a `javascript:` link; an unusable path renders as text.
 * Inside the router a plain click navigates without a reload; without a router (tests,
 * the gallery) it is an ordinary link.
 */
export function InAppLink({ href, children, onClick, ...rest }: InAppLinkProps) {
  /** Null outside a RouterProvider (with `warn: false` it neither throws nor warns). */
  const router = useRouter({ warn: false }) as Navigator | null;
  const path = sameOriginPath(href);
  if (path === undefined) return <span className={rest.className}>{children}</span>;

  const onLinkClick = (event: MouseEvent<HTMLAnchorElement>) => {
    onClick?.(event);
    if (
      event.defaultPrevented ||
      router === null ||
      event.button !== 0 ||
      event.metaKey ||
      event.ctrlKey ||
      event.shiftKey ||
      event.altKey
    ) {
      return;
    }
    event.preventDefault();
    void router.navigate({ href: path });
  };

  return (
    <a {...rest} href={path} onClick={onLinkClick}>
      {children}
    </a>
  );
}
