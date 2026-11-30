<#--
  KNOTS login layout (RD-013): every Keycloak login page (sign-in, one-time code, the
  step-up re-authentication, errors) sits in one Workstation window with the solid KNOTS
  green title bar. It replaces keycloak.v2's template.ftl and keeps its macro, sections
  and element ids, so the parent's page templates (field.ftl, buttons.ftl, ...) work
  unchanged.

  Strict CSP: no inline script, no inline event handler, no javascript: URL, no style
  attribute. The parent's inline scripts run from js/knots-head.js and js/knots-login.js,
  which read their values from data attributes. Every resource comes from Keycloak
  itself (url.resourcesPath, url.resourcesCommonPath), nothing from another origin (NFR-01).
-->
<#import "field.ftl" as field>
<#import "footer.ftl" as loginFooter>
<#import "theme-resources.ftl" as themeResourceTags>
<#macro username>
  <#assign label>
    <#if !realm.loginWithEmailAllowed>${msg("username")}<#elseif !realm.registrationEmailAsUsername>${msg("usernameOrEmail")}<#else>${msg("email")}</#if>
  </#assign>
  <@field.group name="username" label=label>
    <div class="${properties.kcInputGroup}">
      <div class="${properties.kcInputGroupItemClass} ${properties.kcFill}">
        <span class="${properties.kcInputClass} ${properties.kcFormReadOnlyClass}">
          <input id="kc-attempted-username" value="${auth.attemptedUsername}" readonly>
        </span>
      </div>
      <div class="${properties.kcInputGroupItemClass}">
        <#-- A link instead of the parent's onclick button: same id, name and target. -->
        <a id="reset-login" class="${properties.kcFormPasswordVisibilityButtonClass} kc-login-tooltip knots-restart"
           href="${url.loginRestartFlowUrl}" aria-label="${msg('restartLoginTooltip')}">
            <i class="fa-sync-alt fas" aria-hidden="true"></i>
            <span class="kc-tooltip-text">${msg("restartLoginTooltip")}</span>
        </a>
      </div>
    </div>
  </@field.group>
</#macro>

<#macro registrationLayout bodyClass="" displayInfo=false displayMessage=true displayRequiredFields=false>
<!DOCTYPE html>
<html class="${properties.kcHtmlClass!} knots" lang="${lang}"<#if realm.internationalizationEnabled> dir="${(locale.rtl)?then('rtl','ltr')}"</#if>
      data-dark-mode-class="<#if darkMode>${properties.kcDarkModeClass!}</#if>">

<head>
    <meta charset="utf-8">
    <meta http-equiv="Content-Type" content="text/html; charset=UTF-8" />
    <meta name="color-scheme" content="light${darkMode?then(' dark', '')}">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="referrer" content="no-referrer">

    <#if properties.meta?has_content>
        <#list properties.meta?split(' ') as meta>
            <meta name="${meta?split('==')[0]}" content="${meta?split('==')[1]}"/>
        </#list>
    </#if>
    <title>${title!}</title>
    <#if themeResources?? && themeResources.favicons?has_content>
        <@themeResourceTags.renderFavicons themeResources.favicons url.resourcesPath />
    <#else>
        <link rel="icon" href="${url.resourcesPath}/img/favicon.svg" type="image/svg+xml" />
    </#if>
    <#if themeResources?? && themeResources.stylesCommon?has_content>
        <@themeResourceTags.renderStyles themeResources.stylesCommon url.resourcesCommonPath />
    <#elseif properties.stylesCommon?has_content>
        <#list properties.stylesCommon?split(' ') as style>
            <link href="${url.resourcesCommonPath}/${style}" rel="stylesheet" />
        </#list>
    </#if>
    <#if themeResources?? && themeResources.styles?has_content>
        <@themeResourceTags.renderStyles themeResources.styles url.resourcesPath />
    <#elseif properties.styles?has_content>
        <#list properties.styles?split(' ') as style>
            <link href="${url.resourcesPath}/${style}" rel="stylesheet" />
        </#list>
    </#if>
    <#-- Classic script in the head: PatternFly's dark class before the first paint, and
         the parser block that keycloak.v2's Firefox workaround (bug 1404468) relied on. -->
    <script src="${url.resourcesPath}/js/knots-head.js"></script>
    <#if themeResources?? && themeResources.scripts?has_content>
        <@themeResourceTags.renderScripts themeResources.scripts url.resourcesPath "text/javascript" />
    <#elseif properties.scripts?has_content>
        <#list properties.scripts?split(' ') as script>
            <script src="${url.resourcesPath}/${script}" type="text/javascript"></script>
        </#list>
    </#if>
    <#if scripts??>
        <#list scripts as script>
            <script src="${script}" type="text/javascript"></script>
        </#list>
    </#if>
    <script type="module" src="${url.resourcesPath}/js/passwordVisibility.js"></script>
    <script type="module" src="${url.resourcesPath}/js/knots-login.js"></script>
</head>

<body id="keycloak-bg" class="${properties.kcBodyClass!} knots-body" data-page-id="login-${pageId}"
      data-sso-login-in-other-tabs-url="${url.ssoLoginInOtherTabsUrl}"
      <#if authenticationSession??>data-auth-session-id-hash="${authenticationSession.authSessionIdHash}"</#if>>
<div class="knots-desk">
  <main class="knots-window" aria-labelledby="kc-page-title">
    <header id="kc-header" class="knots-titlebar">
      <div class="knots-plate">
        <svg class="knots-mark" viewBox="0 0 64 28" aria-hidden="true" focusable="false">
          <path d="M32 14C36 9.5 40.5 2 46 2C53.7 2 60 7.4 60 14C60 20.6 53.7 26 46 26C40.5 26 36 18.5 32 14C28 9.5 23.5 2 18 2C10.3 2 4 7.4 4 14C4 20.6 10.3 26 18 26C23.5 26 28 18.5 32 14Z" fill="none" stroke="currentColor" stroke-width="2.75" stroke-linejoin="round"/>
          <g fill="currentColor">
            <circle cx="32" cy="14" r="3.25"/>
            <circle cx="8.1" cy="5.5" r="3"/>
            <circle cx="8.1" cy="22.5" r="3"/>
            <circle cx="55.9" cy="5.5" r="3"/>
            <circle cx="55.9" cy="22.5" r="3"/>
          </g>
        </svg>
        <span class="knots-name">${msg("knotsName")}</span>
      </div>
    </header>

    <div class="knots-well">
      <div class="${properties.kcLoginMainHeader!} knots-well-header">
        <h1 class="knots-title" id="kc-page-title"><#nested "header"></h1>
        <#if realm.internationalizationEnabled && locale.supported?size gt 1>
        <div class="knots-locale">
          <select aria-label="${msg("languages")}" id="login-select-toggle" class="knots-select">
            <#list locale.supported?sort_by("label") as l>
              <option value="${l.url}" ${(l.languageTag == locale.currentLanguageTag)?then('selected','')}>${l.label}</option>
            </#list>
          </select>
        </div>
        </#if>
      </div>
      <div class="${properties.kcLoginMainBody!} knots-well-body">
        <#if !(auth?has_content && auth.showUsername() && !auth.showResetCredentials())>
            <#if displayRequiredFields>
                <div class="${properties.kcContentWrapperClass!}">
                    <div class="${properties.kcLabelWrapperClass!} subtitle">
                        <span class="${properties.kcInputHelperTextItemTextClass!}">
                          <span class="${properties.kcInputRequiredClass!}">*</span> ${msg("requiredFields")}
                        </span>
                    </div>
                </div>
            </#if>
        <#else>
            <#if displayRequiredFields>
                <div class="${properties.kcContentWrapperClass!}">
                    <div class="${properties.kcLabelWrapperClass!} subtitle">
                        <span class="${properties.kcInputHelperTextItemTextClass!}">
                          <span class="${properties.kcInputRequiredClass!}">*</span> ${msg("requiredFields")}
                        </span>
                    </div>
                    <div class="${properties.kcFormClass} ${properties.kcContentWrapperClass}">
                        <#nested "show-username">
                        <@username />
                    </div>
                </div>
            <#else>
                <div class="${properties.kcFormClass} ${properties.kcContentWrapperClass}">
                  <#nested "show-username">
                  <@username />
                </div>
            </#if>
        </#if>

        <#-- App-initiated actions should not see warning messages about the need to complete the action -->
        <#-- during login.                                                                               -->
        <#if displayMessage && message?has_content && (message.type != 'warning' || !isAppInitiatedAction??)>
            <div class="${properties.kcAlertClass!} pf-m-${(message.type = 'error')?then('danger', message.type)} knots-alert knots-alert-${message.type}">
                <div class="${properties.kcAlertIconClass!}">
                    <#if message.type = 'success'><span class="${properties.kcFeedbackSuccessIcon!}"></span></#if>
                    <#if message.type = 'warning'><span class="${properties.kcFeedbackWarningIcon!}"></span></#if>
                    <#if message.type = 'error'><span class="${properties.kcFeedbackErrorIcon!}"></span></#if>
                    <#if message.type = 'info'><span class="${properties.kcFeedbackInfoIcon!}"></span></#if>
                </div>
                <span class="${properties.kcAlertTitleClass!} kc-feedback-text">${message.summary}</span>
            </div>
        </#if>

        <#nested "form">

        <#if auth?has_content && auth.showTryAnotherWayLink()>
          <form id="kc-select-try-another-way-form" action="${url.loginAction}" method="post" novalidate="novalidate">
              <input type="hidden" name="tryAnotherWay" value="on"/>
              <#-- A submit button instead of the parent's javascript: link. -->
              <button id="try-another-way" type="submit"
                  class="${properties.kcButtonSecondaryClass} ${properties.kcButtonBlockClass} ${properties.kcMarginTopClass}">
                    ${msg("doTryAnotherWay")}
              </button>
          </form>
        </#if>

        <#if switchOrganizationEnabled?? && switchOrganizationEnabled>
          <form id="kc-switch-organization-form" action="${url.loginAction}" method="post" novalidate="novalidate">
              <input type="hidden" name="switchOrganization" value="true"/>
              <button id="switch-organization" type="submit"
                  class="${properties.kcButtonSecondaryClass} ${properties.kcButtonBlockClass} ${properties.kcMarginTopClass}">
                    ${msg("doSwitchOrganization")}
              </button>
          </form>
        </#if>

          <div class="${properties.kcLoginMainFooter!}">
              <#nested "socialProviders">

              <#if displayInfo>
                  <div id="kc-info" class="${properties.kcLoginMainFooterBand!} ${properties.kcFormClass}">
                      <div id="kc-info-wrapper" class="${properties.kcLoginMainFooterBandItem!}">
                          <#nested "info">
                      </div>
                  </div>
              </#if>
          </div>
      </div>

        <div class="${properties.kcLoginMainFooter!}">
            <@loginFooter.content/>
        </div>
    </div>
  </main>
  <p class="knots-tagline">${msg("knotsTagline")}</p>
</div>
</body>
</html>
</#macro>
