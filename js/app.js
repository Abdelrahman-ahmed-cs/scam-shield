/* Scam Shield — DOM wiring. The thinking happens in analyzer.js (window.ScamShield). */
(function () {
  "use strict";

  var input = document.getElementById("input");
  var analyzeBtn = document.getElementById("analyze");
  var clearBtn = document.getElementById("clear");
  var result = document.getElementById("result");

  var VERDICTS = {
    clean:   { emoji: "✅", title: "No obvious red flags found",
               sub: "Nothing here matches the common scam patterns — but stay alert (see the note below)." },
    low:     { emoji: "🟡", title: "Looks mostly fine — one small caution",
               sub: "One minor warning sign. Probably okay, but double-check if anything feels off." },
    medium:  { emoji: "🟠", title: "Be careful — several warning signs",
               sub: "This has multiple traits scammers use. Don't enter any personal details unless you're sure." },
    high:    { emoji: "🛑", title: "High risk — this looks like a scam",
               sub: "This shows strong signs of phishing or fraud. Do not click links or share any information." },
    unknown: { emoji: "❓", title: "Couldn't read that",
               sub: "Paste a full link (like https://example.com) or the text of a message." }
  };

  var TIPS = {
    clean: [
      "Still verify the sender if the message is unexpected.",
      "Hover over links to see where they really go before clicking.",
      "When in doubt, go to the official website yourself instead of clicking."
    ],
    low: [
      "Read the address carefully — scammers rely on small details you skip.",
      "If it claims to be from a company, contact them through their official app or site."
    ],
    medium: [
      "Do not enter passwords, card numbers or codes from this link.",
      "Contact the company using a number/website you already trust — not the one in the message.",
      "If a friend supposedly sent it, call them to confirm."
    ],
    high: [
      "Do NOT click any links or open attachments.",
      "Never share an OTP, PIN, password or card details — no real company asks for these.",
      "Delete the message, and report it to your bank or local fraud authority.",
      "If you already entered details, change your passwords and call your bank now."
    ],
    unknown: [
      "Make sure you pasted the whole link or message."
    ]
  };

  function escapeHtml(s) {
    return String(s).replace(/[&<>"]/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c];
    });
  }

  function render(report) {
    var level = report.level;
    var v = VERDICTS[level] || VERDICTS.unknown;

    var verdict = document.getElementById("verdict");
    verdict.className = "verdict lvl-" + level;
    document.getElementById("verdict-emoji").textContent = v.emoji;
    document.getElementById("verdict-title").textContent = v.title;
    var sub = v.sub;
    if (report.flags.length) {
      sub += " (" + report.flags.length + " sign" + (report.flags.length > 1 ? "s" : "") + " found)";
    }
    document.getElementById("verdict-sub").textContent = sub;

    var flagsEl = document.getElementById("flags");
    flagsEl.innerHTML = "";
    var order = { high: 0, medium: 1, low: 2 };
    report.flags
      .slice()
      .sort(function (a, b) { return order[a.severity] - order[b.severity]; })
      .forEach(function (f) {
        var div = document.createElement("div");
        div.className = "flag sev-" + f.severity;
        div.innerHTML =
          '<span class="flag-badge">' + f.severity + '</span>' +
          '<div class="flag-body"><h4>' + escapeHtml(f.title) + '</h4>' +
          '<p>' + escapeHtml(f.detail) + '</p></div>';
        flagsEl.appendChild(div);
      });

    var tips = document.getElementById("tips-list");
    tips.innerHTML = "";
    (TIPS[level] || TIPS.unknown).forEach(function (t) {
      var li = document.createElement("li");
      li.textContent = t;
      tips.appendChild(li);
    });

    result.hidden = false;
    clearBtn.hidden = false;
    result.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  function run() {
    var text = input.value.trim();
    if (!text) { input.focus(); return; }
    render(window.ScamShield.analyze(text));
  }

  analyzeBtn.addEventListener("click", run);
  input.addEventListener("keydown", function (e) {
    if ((e.ctrlKey || e.metaKey) && e.key === "Enter") run();
  });

  clearBtn.addEventListener("click", function () {
    input.value = "";
    result.hidden = true;
    clearBtn.hidden = true;
    input.focus();
  });

  document.querySelectorAll(".ex").forEach(function (btn) {
    btn.addEventListener("click", function () {
      input.value = btn.dataset.ex;
      run();
    });
  });
})();
