// Shows times in the visitor's time zone and keeps the first page fresh.
"use strict";
(() => {
    const clock = { hour: "2-digit", minute: "2-digit" };
    const seconds = { ...clock, second: "2-digit" };
    const day = { day: "numeric", month: "short" };
    const localize = (part) => part.querySelectorAll("time").forEach((time) => {
        const date = new Date(time.dateTime);
        const today = date.toDateString() === new Date().toDateString();
        const style = {
            short: today ? clock : { ...day, ...clock },
            long: { ...day, year: "numeric", ...seconds },
            log: seconds,
        }[time.dataset.style];
        time.textContent = date.toLocaleString("en-GB", style);
        time.title = date.toLocaleString("en-GB", { dateStyle: "full", timeStyle: "long" });
    });

    const main = document.querySelector("main");
    localize(main);
    if (!("refresh" in main.dataset)) return;

    let last = Date.now();
    const refresh = async () => {
        if (document.hidden || Date.now() - last < 29000) return;
        last = Date.now();
        let next;
        try {
            const answer = await fetch(location.pathname, { signal: AbortSignal.timeout(20000) });
            next = new DOMParser().parseFromString(await answer.text(), "text/html");
        } catch {
            document.getElementById("offline").hidden = false;
            return;
        }
        const fresh = next.querySelector("main");
        if (!fresh || !getSelection().isCollapsed) return; // don't take away what someone is selecting
        localize(fresh);
        document.title = next.title;
        const focus = main.contains(document.activeElement) && document.activeElement.getAttribute("href");
        main.dataset.refresh = "done"; // the bars grow only once
        main.replaceChildren(...fresh.childNodes);
        if (focus) main.querySelector(`a[href="${CSS.escape(focus)}"]`)?.focus({ preventScroll: true });
    };
    setInterval(refresh, 30000);
    document.addEventListener("visibilitychange", refresh);
})();
