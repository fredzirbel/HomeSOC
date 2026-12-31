// Light or dark: what the device is set to, until the visitor presses the button. The page remembers that.
// It runs in the head, before anything is drawn, so nothing flashes.
"use strict";
(() => {
    const KEY = "homesoc-theme";
    const root = document.documentElement;
    const device = matchMedia("(prefers-color-scheme: dark)");
    let choice = null;
    const read = () => { try { choice = localStorage.getItem(KEY); } catch { /* storage is blocked */ } };
    const apply = () => { root.dataset.theme = choice ?? (device.matches ? "dark" : "light"); };
    const fade = () => { if (document.startViewTransition) document.startViewTransition(apply); else apply(); };
    read();
    apply();
    device.addEventListener("change", fade);
    addEventListener("storage", (event) => { if (event.key === KEY) { read(); fade(); } }); // another tab
    document.addEventListener("click", (event) => {
        if (!event.target.closest("#theme-toggle")) return;
        choice = root.dataset.theme === "dark" ? "light" : "dark";
        try { localStorage.setItem(KEY, choice); } catch { /* it holds for this page */ }
        fade();
    });
})();
