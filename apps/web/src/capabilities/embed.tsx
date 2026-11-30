import {
  createContext,
  useContext,
  useLayoutEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { createPortal } from "react-dom";

/**
 * Until the cut-over (NB-060) a notebook continues a flow or a connector definition
 * (ND13), and its life cycle is still theirs. The notebook page shows those pages inside
 * itself. Their titles go through `PageTitle`:
 * - on a page of their own (no provider), the page's h1, as before;
 * - inside the notebook page's overview (`demote`), an h2 under the notebook's h1;
 * - inside the notebook page, after the notebook's file name in its h1: the title is
 *   rendered into the slot the header gives, so the page keeps one h1 and the names the
 *   e2e specs read ("defender-xdr version 2", "Evidence of …").
 */
export interface Embed {
  /** The h1's slot in the notebook page's header; `null` until it is mounted. */
  slot: HTMLElement | null;
  demote: boolean;
  setClaimed: (claimed: boolean) => void;
}

const EmbedContext = createContext<Embed | undefined>(undefined);

/** True inside the notebook page: the old pages leave out their own "back" links. */
export function useEmbedded(): boolean {
  return useContext(EmbedContext) !== undefined;
}

export function PageTitle({
  className,
  children,
}: {
  className?: string | undefined;
  children: ReactNode;
}) {
  const embed = useContext(EmbedContext);
  const portal = embed !== undefined && !embed.demote && embed.slot !== null;
  const setClaimed = embed?.setClaimed;
  useLayoutEffect(() => {
    if (!portal || setClaimed === undefined) return undefined;
    setClaimed(true);
    return () => setClaimed(false);
  }, [portal, setClaimed]);
  if (embed === undefined) return <h1 className={className}>{children}</h1>;
  if (embed.demote) return <h2 className={className}>{children}</h2>;
  if (embed.slot === null) return null;
  return createPortal(children, embed.slot);
}

export interface EmbeddedTitle {
  /** What the header's h1 holds: the fallback until an embedded page claims it. */
  title: ReactNode;
  /** For `EmbedProvider`. */
  value: Embed;
}

export function EmbedProvider({ value, children }: { value: Embed; children: ReactNode }) {
  return <EmbedContext.Provider value={value}>{children}</EmbedContext.Provider>;
}

/**
 * The header's h1 for an embedded page: `fallback` (the notebook's file name), then the
 * embedded page's own title once it renders. With `demote`, embedded titles are h2.
 */
export function useEmbeddedTitle(fallback: ReactNode, demote: boolean): EmbeddedTitle {
  const [slot, setSlot] = useState<HTMLElement | null>(null);
  const [claimed, setClaimed] = useState(false);
  const value = useMemo<Embed>(() => ({ slot, demote, setClaimed }), [slot, demote]);
  const title = (
    <>
      {fallback}
      {claimed && !demote ? " · " : null}
      {demote ? null : <span ref={setSlot} />}
    </>
  );
  return { title, value };
}
