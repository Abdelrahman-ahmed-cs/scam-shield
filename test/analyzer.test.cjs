/* Unit tests for the Scam Shield engine. Run: node test/analyzer.test.cjs */
const path = require("path");
const S = require(path.join(__dirname, "..", "js", "analyzer.js"));

let pass = 0, fail = 0;
function check(cond, msg) {
  if (cond) { pass++; console.log("  PASS", msg); }
  else { fail++; console.log("  FAIL", msg); }
}

// Phishing links should be flagged.
check(S.analyze("http://paypal.com.secure-login.tk/verify").level === "high",
  "paypal lookalike + .tk + http => high");
check(S.analyze("http://192.168.0.5/login").level === "high",
  "raw IP login page => high");
check(["high", "medium"].includes(S.analyze("https://account-update-verify-secure.xyz").level),
  "lure words + .xyz => medium/high");
check(S.analyze("https://bit.ly/3xAbc").level === "medium",
  "link shortener => medium");

// Real sites should stay clean.
check(S.analyze("https://www.google.com").level === "clean", "google.com => clean");
check(S.analyze("https://github.com/Abdelrahman-ahmed-cs").level === "clean", "github => clean");
check(S.analyze("https://en.wikipedia.org/wiki/Phishing").level === "clean", "wikipedia => clean");

// Scam messages.
const smish = S.analyze("URGENT: Your bank account is suspended. Verify within 24 hours and share your OTP code at http://hsbc-verify.tk");
check(smish.level === "high", "classic smishing => high");
check(smish.flags.some(f => /code|OTP|PIN/i.test(f.title)), "smishing flags OTP request");
check(["high", "medium"].includes(S.analyze("Congratulations! You have won a $1000 gift card. Claim now: bit.ly/win").level),
  "prize scam flagged");

// Benign message.
check(S.analyze("Hey, are we still meeting for lunch tomorrow at noon?").level === "clean",
  "normal message => clean");

console.log(`\nRESULT: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
