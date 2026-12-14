# Scam Message Checker

A small, browser-only checker for scam SMS, WhatsApp and email messages, tuned for Pakistan and the Gulf. It catches parcel, bank-block, BISP, e-challan, lucky-draw and WhatsApp-code scams, and since December 2026 also wrong-transfer reversal, "safe account" and remote-app calls, family-emergency and new-number money requests, loan apps and .apk links, guaranteed-profit trading groups, visa and overseas-job fees, fake government schemes, advance-payment shops, sextortion, and account-renting for betting apps.

- **Private by design:** the message is analysed in the browser. Nothing is sent, saved or logged.
- **Transparent rules:** every red flag has a weight; the total gives Low, Suspicious or High risk, with plain advice.
- **No dependencies:** one JavaScript file, no build step.

## Use it

Open `index.html` in a browser, or try the full version at **[FarSec Scam Checker](https://farsec.com.pk/scam-checker.html)**.

In Node:

```js
const { analyse, advice } = require('./scam.js');
console.log(analyse('Your bank account will be BLOCKED today. Verify your ATM PIN at http://185.23.44.10/verify'));
```

## Test

```
node test.js
```

14 scam samples and 8 normal messages (English, Roman Urdu, Urdu) must give the expected result.

## Limits

Rules catch common patterns, not every new trick. If a message asks for a code, PIN, payment or urgent action, stop and verify by calling a number you already trust.

## About

Built and maintained by [FarSec Cyber Security](https://farsec.com.pk): security, IT and AI automation for businesses in Pakistan and abroad.

## Licence

MIT
