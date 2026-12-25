// Minimal first-party admin confirmation script for rout-id.
// The server renders the canonical action text, target and version;
// the admin reviews exactly that text, then signs the envelope
// digest with a registered hardware key via WebAuthn. A session
// cookie alone never confirms a critical mutation. No-JS cannot
// sign, so the page says so instead of offering a weaker path.
"use strict";
const root = document.querySelector("[data-rout-id-admin]");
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
    say("This browser cannot use a hardware key. Confirmation is not possible here.");
    return;
  }
  try {
    const credential = await navigator.credentials.get({
      publicKey: {
        challenge: b64urlToBytes(root.dataset.digest),
        rpId: root.dataset.rpId,
        userVerification: "required",
        timeout: 120000
      }
    });
    const response = await fetch("/admin/confirm", {
      method: "POST",
      credentials: "same-origin",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        envelope_id: root.dataset.envelopeId,
        credential_id: bytesToB64url(credential.rawId),
        authenticator_data: bytesToB64url(credential.response.authenticatorData),
        client_data_json: bytesToB64url(credential.response.clientDataJSON),
        signature: bytesToB64url(credential.response.signature)
      })
    });
    say(response.ok ? "Confirmed and recorded." : "Confirmation was refused.");
  } catch (error) {
    say("Hardware-key confirmation was cancelled or failed.");
  }
}
const button = document.querySelector("[data-rout-id-start]");
if (button) { button.addEventListener("click", run); }
