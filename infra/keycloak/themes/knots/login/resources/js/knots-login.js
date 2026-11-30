import { checkAuthSession, startSessionPolling } from "./authChecker.js";

/**
 * KNOTS login theme (RD-013): the behaviour keycloak.v2 put in inline scripts and inline
 * event handlers, as one module from the theme so a strict CSP (no 'unsafe-inline') holds.
 * The values come from data attributes the templates write; nothing is sent anywhere.
 */
const body = document.body;

/** A sign-in in another tab finishes this one too (keycloak.v2 template.ftl). */
const otherTabsUrl = body.dataset.ssoLoginInOtherTabsUrl;
if (otherTabsUrl) startSessionPolling(otherTabsUrl);

/** The authentication session expired or finished elsewhere (keycloak.v2 template.ftl). */
const authSessionIdHash = body.dataset.authSessionIdHash;
if (authSessionIdHash) checkAuthSession(authSessionIdHash);

/** Links that act once (keycloak.v2 template.ftl, data-once-link). */
function actOnce(event) {
  const target = event.target instanceof Element ? event.target : null;
  const link = target?.closest("a[data-once-link]");
  if (!link) return;
  if (link.getAttribute("aria-disabled") === "true") {
    event.preventDefault();
    return;
  }
  const { disabledClass } = link.dataset;
  if (disabledClass) link.classList.add(...disabledClass.trim().split(/\s+/));
  link.setAttribute("role", "link");
  link.setAttribute("aria-disabled", "true");
}

document.addEventListener("click", actOnce);

/**
 * Sign-in and one-time code forms: the button is disabled once the form is sent, so a
 * double click does not use a one-time code twice (was onsubmit="login.disabled = true").
 */
function submitOnce(form) {
  form.addEventListener("submit", () => {
    const button = form.elements.namedItem("login");
    if (button instanceof HTMLButtonElement) button.disabled = true;
  });
}

for (const form of document.querySelectorAll("form[data-knots-submit-once]")) {
  submitOnce(form);
}

/** The language menu (was onchange="window.location.href=this.value"). */
const languages = document.getElementById("login-select-toggle");
if (languages instanceof HTMLSelectElement) {
  languages.addEventListener("change", () => {
    if (languages.value) window.location.href = languages.value;
  });
}

/** Several OTP devices: the pressed one is sent as selectedCredentialId (was toggleOTP()). */
const credentialField = document.getElementById("selectedCredentialId");
const credentials = document.querySelectorAll("[data-otp-credential-id]");
for (const button of credentials) {
  button.addEventListener("click", () => {
    if (credentialField instanceof HTMLInputElement) {
      credentialField.value = button.dataset.otpCredentialId ?? "";
    }
    for (const other of credentials) {
      const selected = other === button;
      const selectedClass = other.dataset.selectedClass;
      if (selectedClass) other.classList.toggle(selectedClass, selected);
      other.setAttribute("aria-pressed", String(selected));
    }
  });
}
