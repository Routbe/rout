// Minimal first-party FedCM script for rout-id.
// FedCM is a JS API (navigator.credentials.get with an identity
// provider); there is no declarative no-JS form. Feature-detected:
// browsers without FedCM get a plain fallback message and the
// passkey/email routes remain available.
"use strict";
const status = document.querySelector("[data-rout-id-status]");
function say(text) { if (status) { status.textContent = text; } }
async function run() {
  if (!window.IdentityCredential || !navigator.credentials) {
    say("This browser does not support FedCM. Use a passkey or email code.");
    return;
  }
  try {
    const credential = await navigator.credentials.get({
      identity: {
        context: "signin",
        providers: [{
          configURL: "https://rout.be/.well-known/web-identity",
          clientId: "rout-web",
          nonce: document.querySelector("[data-rout-id-ceremony]").dataset.challenge
        }]
      },
      mediation: "optional"
    });
    const response = await fetch("/ceremony/fedcm", {
      method: "POST",
      credentials: "same-origin",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ token: credential.token })
    });
    say(response.ok ? "Signed in." : "Sign-in was refused. Try again.");
  } catch (error) {
    say("FedCM sign-in was cancelled or failed. Try again.");
  }
}
const button = document.querySelector("[data-rout-id-start]");
if (button) { button.addEventListener("click", run); }
