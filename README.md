# Scam Shield 🛡️

**Paste a suspicious link or text message — get a plain-language report of the warning signs.**
Runs 100% in your browser. Nothing you paste is ever sent anywhere.

🔗 **Live app:** https://abdelrahman-ahmed-cs.github.io/scam-shield/

---

## Why this exists

Phishing texts and scam links drain money from people every single day —
especially those who aren't technical. The tricks are usually the same
(fake urgency, lookalike web addresses, requests for a "code"), but they're easy
to miss in the moment.

Scam Shield is a friendly second opinion. Paste the link or message, and it
points out exactly *which* scam techniques it spots and *why* each one is a
warning sign — in language anyone can understand. It's the tool you'd want your
parents or grandparents to have.

## What it checks

**Links:** raw IP addresses, the `@`-in-URL trick, disguised (punycode)
characters, brand impersonation (e.g. `paypal.com.secure-login.tk`), risky
domain endings, link shorteners that hide the destination, excessive
sub-domains, and "security" lure wording.

**Messages:** requests for OTPs / PINs / passwords, account-suspension threats,
prize and gift-card bait, false urgency, generic "Dear Customer" greetings, and
gift-card / crypto payment demands. Any links inside the message are checked too.

Each finding comes with a **severity** and a clear explanation, plus a tailored
list of **what to do next**.

## Honest limitations

This is a **heuristic helper**, not a security guarantee.

- A **clean** result does **not** prove something is safe.
- It can't detect a malicious site that looks ordinary, or a brand-new scam
  pattern it doesn't know yet.
- **Golden rule it can't replace:** never share passwords, OTPs, or payment
  details because a message told you to. When unsure, contact the company
  directly using details you already trust.

## How it works

A single static page — plain HTML, CSS and JavaScript, no frameworks, no
backend, no tracking. All the logic lives in
[`js/analyzer.js`](js/analyzer.js) as pure functions, which makes it easy to
read, test, and improve.

## Run / test it yourself

```bash
git clone https://github.com/Abdelrahman-ahmed-cs/scam-shield.git
cd scam-shield
python -m http.server 8000        # open http://localhost:8000
node test/analyzer.test.cjs       # run the engine's unit tests
```

## Contributing

New scam patterns and more languages are very welcome — add a rule to
`analyzer.js`, add a case to the tests, and open a PR. Keep it client-side: the
whole point is that **nothing the user pastes ever leaves their device.**

## License

[MIT](LICENSE) © Abdelrahman Ahmed
