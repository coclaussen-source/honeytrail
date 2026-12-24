// Dark by default. The button switches to light and this browser remembers it.
// Loaded in the head so a saved choice applies before the page is drawn.
"use strict";
(() => {
  const root = document.documentElement;
  try { if (localStorage.getItem("theme") === "light") root.classList.add("light"); } catch (e) { /* storage blocked: stay dark */ }
  document.addEventListener("DOMContentLoaded", () => {
    const btn = document.getElementById("theme-toggle");
    const label = () => { btn.textContent = root.classList.contains("light") ? "Dark mode" : "Light mode"; };
    label();
    btn.addEventListener("click", () => {
      const light = root.classList.toggle("light");
      label();
      try { localStorage.setItem("theme", light ? "light" : "dark"); } catch (e) { /* choice lasts until reload */ }
    });
  });
})();
