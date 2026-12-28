/*
  Three small things every page has: copy buttons, "Explain", and "/".

  Copy. `[data-copy]` holds the text; `[data-copy-all]` names a container and
  takes the `data-v` of every row in it (or `data-d`, the defanged form). The
  text goes to the clipboard and nowhere else, never through an HTML parser.

  Explain. Every section of a report can say what it is: a closed
  <details class="help"> behind its title, which works without this script.
  The button in the masthead opens all of them and remembers, so somebody new
  to these reports turns it on once and somebody who is not never sees it.

  "/" goes to the page's first search field, as on the sites analysts come from.

  Marks <html> so the buttons exist only when they work (app.css). Delegated on
  `document`: tab bodies and panels are swapped in by htmx after load.
*/
(function () {
  "use strict";

  var KEY = "sandbox-explain";
  document.documentElement.classList.add("has-page");

  // --- copy ---------------------------------------------------------------

  function textOf(button) {
    if (button.dataset.copy !== undefined) return button.dataset.copy;
    var scope = document.getElementById(button.dataset.copyAll);
    if (!scope) return "";
    var form = button.dataset.copyForm === "defanged" ? "d" : "v";
    return Array.prototype.map.call(scope.querySelectorAll("[data-v]"), function (row) {
      return row.dataset[form];
    }).join("\n");
  }

  // The clipboard API exists on https and localhost only; the lab is also
  // opened by its address over plain http.
  function write(text) {
    if (navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(text);
    return new Promise(function (resolve, reject) {
      var area = document.createElement("textarea");
      area.value = text;
      area.style.position = "fixed";
      area.style.opacity = "0";
      document.body.appendChild(area);
      area.select();
      var done = document.execCommand("copy");
      area.remove();
      if (done) resolve(); else reject(new Error("not copied"));
    });
  }

  document.addEventListener("click", function (event) {
    var button = event.target.closest && event.target.closest("[data-copy], [data-copy-all]");
    if (!button) return;
    var label = button.dataset.label = button.dataset.label || button.textContent;
    function say(word) {
      button.textContent = word;
      button.dataset.done = "1";
      setTimeout(function () { button.textContent = label; delete button.dataset.done; }, 1200);
    }
    write(textOf(button)).then(function () { say("copied"); }, function () { say("not copied"); });
  });

  // --- explain ------------------------------------------------------------

  var on = false;
  try { on = localStorage.getItem(KEY) === "1"; } catch (e) { /* private mode */ }

  function explain(root) {
    root.querySelectorAll("details.help").forEach(function (d) { d.open = on; });
  }

  document.addEventListener("DOMContentLoaded", function () {
    var button = document.getElementById("explain-toggle");
    if (!button) return;
    button.setAttribute("aria-pressed", String(on));
    if (on) explain(document);
    button.addEventListener("click", function () {
      on = !on;
      button.setAttribute("aria-pressed", String(on));
      explain(document);
      try { if (on) localStorage.setItem(KEY, "1"); else localStorage.removeItem(KEY); } catch (e) { /* not kept */ }
    });
  });
  // A tab or a panel that arrives later follows the choice; one a reader
  // opened by hand is left alone while the choice is off.
  document.addEventListener("htmx:afterSettle", function (event) {
    if (on && event.detail.target) explain(event.detail.target.isConnected ? event.detail.target : document);
  });

  // --- "/" ----------------------------------------------------------------

  document.addEventListener("keydown", function (event) {
    if (event.key !== "/" || event.ctrlKey || event.metaKey || event.altKey) return;
    if (event.target.closest && event.target.closest("input, select, textarea, [contenteditable], .console")) return;
    var field = document.querySelector('input[type="search"]');
    if (!field) return;
    event.preventDefault();
    field.focus();
    field.select();
  });
})();
