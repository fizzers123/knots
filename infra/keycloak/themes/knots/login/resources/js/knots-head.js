(function () {
  "use strict";
  var root = document.documentElement;
  var darkClass = root.getAttribute("data-dark-mode-class");
  if (!darkClass || !window.matchMedia) return;
  var query = window.matchMedia("(prefers-color-scheme: dark)");
  /**
   * KNOTS login theme (RD-013): runs in the head before the first paint. It does what
   * keycloak.v2 did in an inline module script, from a file so a strict CSP without
   * 'unsafe-inline' allows it: PatternFly's dark class follows prefers-color-scheme, so
   * Keycloak's own components (alerts, tiles, menus) match the KNOTS dark tokens in
   * css/knots.css. Without JavaScript the KNOTS surfaces still follow the media query.
   */
  function apply(isDark) {
    if (isDark) root.classList.add(darkClass);
    else root.classList.remove(darkClass);
  }
  apply(query.matches);
  if (query.addEventListener) {
    query.addEventListener("change", function (event) {
      apply(event.matches);
    });
  }
})();
