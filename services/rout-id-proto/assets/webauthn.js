// Minimal first-party WebAuthn ceremony script for rout-id.
// WebAuthn has no no-JS path: navigator.credentials is a JS API.
// This is the entire client: no framework, no third-party code,
// no HTML injection sinks. The server renders the page and the
// challenge; this script only runs the ceremony and posts back.
"use strict";
const root = document.querySelector("[data-rout-id-ceremony]");
const status = document.querySelector("[data-rout-id-status]");
function say(text) { if (status) { status.textContent = text; } }
function b64urlToBytes(value) {
  const pad = "=".repeat((4 - (value.length % 4)) % 4);
  const raw = atob(value.replace(/-/g, "+").replace(/_/g, "/") + pad);
  return Uint8Array.from(raw, (c) => c.charCodeAt(0));
}
function bytesToB64url(bytes) {
  let raw = "";
  for (const byte of new Uint8Array(bytes)) { raw += String.fromCharCode(byte); }
  return btoa(raw).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
async function run() {
  if (!window.PublicKeyCredential || !navigator.credentials) {
    say("This browser does not support passkeys. Use an email code instead.");
    return;
  }
  const challenge = b64urlToBytes(root.dataset.challenge);
  const ceremonyId = root.dataset.ceremonyId;
  try {
    const credential = await navigator.credentials.get({
      publicKey: {
        challenge: challenge,
        rpId: root.dataset.rpId,
        userVerification: "required",
        timeout: 120000
      }
    });
    const response = await fetch("/ceremony/finish", {
      method: "POST",
      credentials: "same-origin",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        ceremony_id: ceremonyId,
        credential_id: bytesToB64url(credential.rawId),
        authenticator_data: bytesToB64url(credential.response.authenticatorData),
        client_data_json: bytesToB64url(credential.response.clientDataJSON),
        signature: bytesToB64url(credential.response.signature)
      })
    });
    say(response.ok ? "Signed in." : "Sign-in was refused. Try again.");
  } catch (error) {
    say("Passkey ceremony was cancelled or failed. Try again.");
  }
}
const button = document.querySelector("[data-rout-id-start]");
if (button) { button.addEventListener("click", run); }
