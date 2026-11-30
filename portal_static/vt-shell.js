/* ============================================================
   VeriTrust — Shell Helpers (Theme toggle, modal, account menu)
   Shared by main Flask app (/static) and Receiver Portal (/portal).
   ============================================================ */
"use strict";
(function () {
  var KEY = "veritrust-theme";
  var root = document.documentElement;
  var saved = null;
  try { saved = localStorage.getItem(KEY); } catch (e) { /* private mode */ }
  var theme = saved || "dark";
  root.setAttribute("data-theme", theme);

  var SVGNS = "http://www.w3.org/2000/svg";
  function makeIcon(isDark) {
    var svg = document.createElementNS(SVGNS, "svg");
    svg.setAttribute("width", "15");
    svg.setAttribute("height", "15");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "2");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("aria-hidden", "true");
    if (isDark) {
      // Sun icon (switch to light)
      var c = document.createElementNS(SVGNS, "circle");
      c.setAttribute("cx", "12"); c.setAttribute("cy", "12"); c.setAttribute("r", "4");
      svg.append(c);
      var rays = ["M12 2v2", "M12 20v2", "M4.93 4.93l1.41 1.41", "M17.66 17.66l1.41 1.41",
                  "M2 12h2", "M20 12h2", "M6.34 17.66l-1.41 1.41", "M19.07 4.93l-1.41 1.41"];
      rays.forEach(function (d) {
        var p = document.createElementNS(SVGNS, "path");
        p.setAttribute("d", d);
        svg.append(p);
      });
    } else {
      // Moon icon (switch to dark)
      var p = document.createElementNS(SVGNS, "path");
      p.setAttribute("d", "M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z");
      svg.append(p);
    }
    return svg;
  }

  function syncToggle() {
    var b = document.getElementById("themeToggle");
    if (!b) return;
    var text = theme === "dark" ? "Light" : "Dark";
    var span = document.createElement("span");
    span.className = "vt-theme-toggle-text";
    span.textContent = text;
    b.replaceChildren(makeIcon(theme === "dark"), span);
    b.setAttribute("aria-label", theme === "dark" ? "Switch to light mode" : "Switch to dark mode");
  }

  window.vtToggleTheme = function () {
    theme = theme === "dark" ? "light" : "dark";
    root.setAttribute("data-theme", theme);
    try { localStorage.setItem(KEY, theme); } catch (e) { /* ignore */ }
    syncToggle();
  };

  document.addEventListener("DOMContentLoaded", function () {
    syncToggle();
    var b = document.getElementById("themeToggle");
    if (b) b.addEventListener("click", window.vtToggleTheme);

    var back = document.getElementById("vtModal");
    if (back) {
      back.addEventListener("click", function (e) { if (e.target === back) window.vtCloseModal(); });
      document.addEventListener("keydown", function (e) { if (e.key === "Escape") window.vtCloseModal(); });
    }

    var closeBtn = document.getElementById("vtModalClose");
    if (closeBtn) closeBtn.addEventListener("click", window.vtCloseModal);
    var closeX = document.getElementById("vtModalCloseX");
    if (closeX) closeX.addEventListener("click", window.vtCloseModal);
  });

  window.vtOpenModal = function (title, bodyNode) {
    var back = document.getElementById("vtModal");
    if (!back) return;
    var t = document.getElementById("vtModalTitle");
    var b = document.getElementById("vtModalBody");
    if (t) t.textContent = title || "";
    if (b) { b.replaceChildren(); if (bodyNode) b.append(bodyNode); }
    back.classList.add("open");
  };

  window.vtCloseModal = function () {
    var back = document.getElementById("vtModal");
    if (back) back.classList.remove("open");
  };
})();
