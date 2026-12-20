// Minimal first-party Digital Credentials script for rout-id.
// The Digital Credentials API is experimental and JS-only; support
// varies by browser and wallet. Feature-detected with an honest
// fallback: absence must never block passkey/email sign-in.
"use strict";
const status = document.querySelector("[data-rout-id-status]");
function say(text) { if (status) { status.textContent = text; } }
async function run() {
  if (!window.DigitalCredential || !navigator.credentials) {
    say("This browser does not support digital credentials. Use a passkey.");
    return;
  }
  const root = document.querySelector("[data-rout-id-ceremony]");
  try {
    const credential = await navigator.credentials.get({
      digital: {
        providers: [{
          protocol: "openid4vp",
          data: { nonce: root.dataset.challenge, response_type: "vp_token" }
        }]
      },
      mediation: "required"
    });
    const response = await fetch("/ceremony/digital-credential", {
      method: "POST",
      credentials: "same-origin",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ protocol: credential.protocol, data: credential.data })
    });
    say(response.ok ? "Verified." : "Verification was refused. Try again.");
  } catch (error) {
    say("Digital credential request was cancelled or failed. Try again.");
  }
}
const button = document.querySelector("[data-rout-id-start]");
if (button) { button.addEventListener("click", run); }
