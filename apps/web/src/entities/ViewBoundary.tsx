import { Component, type ReactNode } from "react";

/**
 * A broken view renders `fallback` instead of breaking the drawer (NFR-12). The error is
 * not logged here: it may contain entity data (NFR-07, NFR-15).
 */
export class ViewBoundary extends Component<
  { fallback: ReactNode; children: ReactNode },
  { failed: boolean }
> {
  override state = { failed: false };

  static getDerivedStateFromError(): { failed: boolean } {
    return { failed: true };
  }

  override render(): ReactNode {
    return this.state.failed ? this.props.fallback : this.props.children;
  }
}
