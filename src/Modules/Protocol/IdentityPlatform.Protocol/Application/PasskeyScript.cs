namespace IdentityPlatform.Protocol.Application;

/// <summary>
/// The only script on the hosted login pages, served from the realm's own path (CSP <c>script-src 'self'</c>).
/// It shows passkey forms when the browser supports WebAuthn, runs the ceremony with the options in the page's
/// JSON data block, and posts the result in the form's <c>passkey_response</c> field.
/// </summary>
public static class PasskeyScript
{
    public const string Source = """
        (function () {
          'use strict';
          function toB64u(buffer) {
            var bytes = new Uint8Array(buffer), s = '';
            for (var i = 0; i < bytes.length; i++) { s += String.fromCharCode(bytes[i]); }
            return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
          }
          function fromB64u(text) {
            var s = atob(text.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((text.length + 3) % 4));
            var bytes = new Uint8Array(s.length);
            for (var i = 0; i < s.length; i++) { bytes[i] = s.charCodeAt(i); }
            return bytes.buffer;
          }
          function ids(list) { (list || []).forEach(function (c) { c.id = fromB64u(c.id); }); }
          function create(options) {
            options.challenge = fromB64u(options.challenge);
            options.user.id = fromB64u(options.user.id);
            ids(options.excludeCredentials);
            return navigator.credentials.create({ publicKey: options }).then(function (c) {
              return {
                id: c.id, rawId: toB64u(c.rawId), type: c.type, clientExtensionResults: c.getClientExtensionResults(),
                response: {
                  attestationObject: toB64u(c.response.attestationObject), clientDataJSON: toB64u(c.response.clientDataJSON),
                  transports: c.response.getTransports ? c.response.getTransports() : []
                }
              };
            });
          }
          function get(options) {
            options.challenge = fromB64u(options.challenge);
            ids(options.allowCredentials);
            return navigator.credentials.get({ publicKey: options }).then(function (c) {
              return {
                id: c.id, rawId: toB64u(c.rawId), type: c.type, clientExtensionResults: c.getClientExtensionResults(),
                response: {
                  authenticatorData: toB64u(c.response.authenticatorData), clientDataJSON: toB64u(c.response.clientDataJSON),
                  signature: toB64u(c.response.signature), userHandle: c.response.userHandle ? toB64u(c.response.userHandle) : null
                }
              };
            });
          }
          document.addEventListener('DOMContentLoaded', function () {
            if (!window.PublicKeyCredential || !navigator.credentials) { return; }
            document.querySelectorAll('form[data-passkey]').forEach(function (form) {
              form.hidden = false;
              form.addEventListener('submit', function (event) {
                event.preventDefault();
                var status = form.querySelector('[data-passkey-status]');
                var options = JSON.parse(document.getElementById(form.getAttribute('data-options')).textContent);
                var run = form.getAttribute('data-passkey') === 'create' ? create : get;
                run(options).then(function (result) {
                  form.elements['passkey_response'].value = JSON.stringify(result);
                  form.submit();
                }, function () {
                  if (status) { status.hidden = false; }
                });
              });
            });
          });
        })();
        """;
}
