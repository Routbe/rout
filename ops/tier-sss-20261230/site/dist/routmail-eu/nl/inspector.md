---
title: "Inspector — post-quantum envelope, lokaal — ROUT // MAIL"
description: "Draai een echte X25519 + ML-KEM-768 + XChaCha20-Poly1305 + PADME-envelope in je browser via lazy-geladen Rust/WebAssembly. Er wordt niets verzonden."
canonical: https://routmail.eu/nl/inspector.html
lang: nl
org_id: https://rout.be/#org
status: pre-launch, niet gedeployed
---

# Inspector — post-quantum envelope, lokaal

Een echte hybride post-quantum envelope, berekend op dit apparaat: X25519 + ML-KEM-768, HKDF-SHA256, XChaCha20-Poly1305 AEAD, PADME-lengteverhulling. De Rust/WebAssembly-kernel laadt lazy bij eerste gebruik, heeft 0 imports en verzendt niets. Demo-sleutels zijn efemeer en verlaten de pagina nooit; productiesleutels zijn native-only.

## Zo controleer je het

Genereer een efemeer ontvangerssleutelpaar, versleutel een bericht en ontsleutel het daarna. Wijzig één byte van de envelope en de ontsleuteling moet gesloten falen. Twee platte teksten in dezelfde PADME-bucket leveren envelopes van identieke lengte, zodat de grootte alleen de bucket verraadt.

Zonder JavaScript/WebAssembly blijft deze pagina volledig leesbaar; het envelope-formaat, de groottes en de foutcodes staan gedocumenteerd op docs.rout.be. De kernel is deterministisch gegeven host-willekeur uit crypto.getRandomValues, wat eerlijk benoemd wordt omdat een demo niet mag doen alsof hij een mailclient is.

Markdown-twin van https://routmail.eu/nl/inspector.html · ROUT / Delplanche · pre-launch, niet gedeployed.
