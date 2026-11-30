interface ImportMetaEnv {
  /** "false" makes `vite dev` use the real API through the proxy instead of MSW. */
  readonly VITE_API_MOCKS?: string;
  /**
   * The environment banner of the top bar (LV-041, `src/roles/EnvironmentBanner.tsx`):
   * "demo" (the default: every stack of this repository is a demo), "test", or "none".
   */
  readonly VITE_KNOTS_ENVIRONMENT?: string;
}
