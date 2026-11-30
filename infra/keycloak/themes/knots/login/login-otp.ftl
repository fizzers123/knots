<#--
  keycloak.v2's login-otp.ftl without inline script (RD-013, strict CSP): the form and
  the field "otp" ("One-time code") are unchanged. Picking one of several OTP devices is
  a button with data attributes; js/knots-login.js sets selectedCredentialId.
-->
<#import "template.ftl" as layout>
<#import "field.ftl" as field>
<#import "buttons.ftl" as buttons>
<@layout.registrationLayout displayMessage=!messagesPerField.existsError('totp'); section>
<!-- template: login-otp.ftl -->

    <#if section="header">
        ${msg("doLogIn")}
    <#elseif section="form">
        <form id="kc-otp-login-form" class="${properties.kcFormClass!}" data-knots-submit-once action="${url.loginAction}" method="post">
            <input id="selectedCredentialId" type="hidden" name="selectedCredentialId" value="${otpLogin.selectedCredentialId!''}">
            <#if otpLogin.userOtpCredentials?size gt 1>
                <div class="${properties.kcFormGroupClass!}">
                    <div class="${properties.kcInputWrapperClass!}" role="group" aria-label="${msg("loginChooseAuthenticator")}">
                        <#list otpLogin.userOtpCredentials as otpCredential>
                            <button type="button" id="kc-otp-credential-${otpCredential?index}"
                                    class="${properties.kcLoginOTPListClass!}<#if otpCredential.id == (otpLogin.selectedCredentialId!'')> ${properties.kcLoginOTPListSelectedClass!}</#if>"
                                    aria-pressed="${(otpCredential.id == (otpLogin.selectedCredentialId!''))?c}"
                                    data-otp-credential-id="${otpCredential.id}"
                                    data-selected-class="${properties.kcLoginOTPListSelectedClass!}">
                                <span class="${properties.kcLoginOTPListItemHeaderClass!}">
                                    <span class="${properties.kcLoginOTPListItemIconBodyClass!}">
                                      <i class="${properties.kcLoginOTPListItemIconClass!}" aria-hidden="true"></i>
                                    </span>
                                    <span class="${properties.kcLoginOTPListItemTitleClass!}">${otpCredential.userLabel}</span>
                                </span>
                            </button>
                        </#list>
                    </div>
                </div>
            </#if>

            <@field.input name="otp" label=msg("loginOtpOneTime") autocomplete="one-time-code" fieldName="totp" autofocus=true />

            <@buttons.loginButton />
        </form>
    </#if>
</@layout.registrationLayout>
