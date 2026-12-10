// app.js: the small amount of behaviour the pages have. The site works
// without it; this only makes forms friendlier.
//  - forms with data-confirm ask before submitting (deletes)
//  - the task form shows only the fields its repeat uses
//  - an empty time-zone field is filled with the browser's zone
//  - the login page counts down a throttling wait
//  - every password field gets a show/hide eye
//  - forms with data-track-changes enable Save only once something
//    changed, and warn before leaving the page with unsaved changes
//  - forms with data-live-search search as you type
//  - parts marked data-live refresh themselves when something happens
(function () {
  "use strict";

  document.addEventListener("submit", function (e) {
    const form = e.target;
    const msg = form.dataset && form.dataset.confirm;
    if (msg && !window.confirm(msg)) e.preventDefault();
  });

  // ---- the task form ----
  const form = document.getElementById("task-form");
  if (form) {
    const repeat = form.querySelector("#repeat");
    const unit = form.querySelector("#every-unit");
    const startLabel = form.querySelector("#start-label");
    const shared = form.querySelector("#shared");
    const units = { daily: "days", weekly: "weeks", monthly: "months", yearly: "years" };
    const update = function () {
      const r = repeat.value;
      form.querySelectorAll("[data-show]").forEach(function (el) {
        el.hidden = el.dataset.show.split(" ").indexOf(r) < 0;
      });
      if (unit) unit.textContent = units[r] || "";
      if (startLabel) startLabel.textContent = r === "once" ? "On" : "Starting";
      const assignee = form.querySelector("[data-shared]");
      if (assignee && shared) assignee.hidden = !shared.checked;
    };
    repeat.addEventListener("change", update);
    if (shared) shared.addEventListener("change", update);
    update();
  }

  // ---- time zone ----
  document.querySelectorAll("input[name=timezone]").forEach(function (el) {
    if (el.value === "" || el.hasAttribute("data-detect-tz") && el.value === "UTC") {
      try {
        el.value = Intl.DateTimeFormat().resolvedOptions().timeZone || el.value;
      } catch (_) { /* keep it */ }
    }
  });

  // ---- show/hide password ----
  const svg = function (paths) {
    return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" ' +
      'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + paths + "</svg>";
  };
  const eyeOpen = svg('<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>');
  const eyeShut = svg('<path d="M17.94 17.94A10.1 10.1 0 0 1 12 19c-6.5 0-10-7-10-7a18.5 18.5 0 0 1 5.06-5.94"/>' +
    '<path d="M9.9 4.24A9.1 9.1 0 0 1 12 4c6.5 0 10 7 10 7a18.5 18.5 0 0 1-2.16 3.19"/>' +
    '<path d="M14.12 14.12a3 3 0 1 1-4.24-4.24"/><path d="M2 2l20 20"/>');
  document.querySelectorAll("input[type=password]").forEach(function (input) {
    const wrap = document.createElement("span");
    wrap.className = "pw";
    input.parentNode.insertBefore(wrap, input);
    wrap.appendChild(input);
    const eye = document.createElement("button");
    eye.type = "button";
    eye.className = "pw-eye";
    const show = function (on) {
      input.type = on ? "text" : "password";
      eye.innerHTML = on ? eyeShut : eyeOpen;
      eye.setAttribute("aria-pressed", on ? "true" : "false");
      eye.setAttribute("aria-label", on ? "Hide password" : "Show password");
      eye.title = on ? "Hide password" : "Show password";
    };
    eye.addEventListener("click", function () {
      show(input.type === "password");
      input.focus();
    });
    // Hide again on submit, so the browser never saves or restores it as plain text.
    if (input.form) input.form.addEventListener("submit", function () { show(false); });
    show(false);
    wrap.appendChild(eye);
  });

  // ---- unsaved changes ----
  // A field counts as changed when it differs from the value the page was
  // served with (defaultValue/defaultChecked), so the time-zone autofill
  // above counts too. data-dirty marks a form showing a failed save.
  const tracked = document.querySelectorAll("form[data-track-changes]");
  let leaving = false;
  const changed = function (form) {
    if (form.hasAttribute("data-dirty")) return true;
    return Array.prototype.some.call(form.elements, function (el) {
      if (el.type === "checkbox" || el.type === "radio") return el.checked !== el.defaultChecked;
      if (el.tagName === "SELECT") {
        return Array.prototype.some.call(el.options, function (o) { return o.selected !== o.defaultSelected; });
      }
      if (el.tagName === "INPUT" || el.tagName === "TEXTAREA") {
        return el.type !== "hidden" && el.value !== el.defaultValue;
      }
      return false;
    });
  };
  const anyChanged = function () {
    return Array.prototype.some.call(tracked, changed);
  };
  tracked.forEach(function (form) {
    const save = form.querySelector("[data-save]");
    const note = form.querySelector("[data-unsaved-note]");
    const update = function () {
      const dirty = changed(form);
      if (save) save.disabled = !dirty;
      if (note) note.hidden = !dirty;
      // Buttons that act on the saved settings wait for a save.
      document.querySelectorAll("[data-needs-saved]").forEach(function (b) {
        if (!b.hasAttribute("data-was-disabled")) b.setAttribute("data-was-disabled", b.disabled ? "1" : "0");
        b.disabled = dirty || b.getAttribute("data-was-disabled") === "1";
      });
      document.querySelectorAll("[data-save-first]").forEach(function (p) { p.hidden = !dirty; });
    };
    form.addEventListener("input", update);
    form.addEventListener("change", update);
    form.addEventListener("submit", function () { leaving = true; });
    update();
  });
  if (tracked.length) {
    window.addEventListener("beforeunload", function (e) {
      if (leaving || !anyChanged()) return;
      e.preventDefault();
      e.returnValue = ""; // older browsers need this to show the warning
    });
  }

  // ---- live search ----
  // A form with data-live-search searches a moment after typing stops: it
  // fetches the page the form would load and swaps in that page's
  // [data-live-results] part, keeping the address bar in step. Anything
  // unexpected (signed out, an error) falls back to loading the page.
  document.querySelectorAll("form[data-live-search]").forEach(function (search) {
    const input = search.querySelector("input[type=search]");
    const results = document.querySelector("[data-live-results]");
    const clear = search.querySelector("[data-clear]");
    if (!input || !results || !window.fetch || !window.DOMParser) return;
    let timer = null;
    let seq = 0;
    let last = input.value.trim();
    const run = function () {
      const q = input.value.trim();
      if (q === last) return;
      last = q;
      const params = new URLSearchParams(new FormData(search));
      if (q === "") params.delete("q");
      const query = params.toString();
      const url = search.getAttribute("action") + (query ? "?" + query : "");
      const mine = ++seq;
      fetch(url, { credentials: "same-origin", headers: { Accept: "text/html" } })
        .then(function (res) {
          if (!res.ok) throw new Error("HTTP " + res.status);
          return res.text();
        })
        .then(function (html) {
          if (mine !== seq) return; // a newer search has started
          const fresh = new DOMParser().parseFromString(html, "text/html").querySelector("[data-live-results]");
          if (!fresh) {
            window.location.href = url;
            return;
          }
          results.innerHTML = fresh.innerHTML;
          history.replaceState(null, "", url);
          if (clear) clear.hidden = q === "";
        })
        .catch(function () {
          if (mine === seq) window.location.href = url;
        });
    };
    input.addEventListener("input", function () {
      clearTimeout(timer);
      timer = setTimeout(run, 350);
    });
    search.addEventListener("submit", function (e) {
      e.preventDefault();
      clearTimeout(timer);
      last = null; // search even if the text hasn't changed
      run();
    });
  });

  // ---- live updates ----
  // GET /events says when something this user may see has happened (a task
  // done, a reminder sent, a book changed...). The page then fetches itself
  // and swaps in each [data-live] part that changed, leaving alone a part
  // someone is typing in or has edited (it gets its turn once they stop).
  // Only a tab that is showing keeps the stream open (browsers allow few
  // connections to one site): a hidden tab closes it, and on being shown
  // again reopens it and catches up. Every few minutes it refreshes
  // anyway, for times like "in 3 hours". The refresh fetches carry
  // X-Live-Refresh so they don't count as use and keep a session alive.
  const regions = document.querySelectorAll("[data-live]");
  if (document.body.hasAttribute("data-signed-in") && regions.length && window.EventSource && window.fetch && window.DOMParser) {
    let pending = false; // a refresh is owed: run it when the tab shows
    let deferred = false; // a part was skipped as edited: retry when they leave it
    let running = false;
    let retry = null;
    const edited = function (region) {
      const a = document.activeElement;
      if (a && a !== document.body && region.contains(a) && a.matches("input, textarea, select")) return true;
      if (region.querySelector("form[data-dirty]")) return true;
      return Array.prototype.some.call(region.querySelectorAll("input, textarea, select"), function (el) {
        if (el.type === "hidden" || el.type === "submit" || el.type === "button") return false;
        if (el.type === "checkbox" || el.type === "radio") return el.checked !== el.defaultChecked;
        if (el.tagName === "SELECT") {
          return Array.prototype.some.call(el.options, function (o) { return o.selected !== o.defaultSelected; });
        }
        return el.value !== el.defaultValue;
      });
    };
    const refresh = function () {
      if (document.hidden || running) {
        pending = true;
        return;
      }
      pending = false;
      running = true;
      fetch(window.location.href, { credentials: "same-origin", headers: { Accept: "text/html", "X-Live-Refresh": "1" } })
        .then(function (res) {
          if (res.redirected && new URL(res.url).pathname === "/login") {
            window.location.reload(); // signed out: show the login page
            return null;
          }
          if (res.status === 404) {
            window.location.href = "/"; // what this page showed was deleted
            return null;
          }
          return res.ok ? res.text() : null;
        })
        .then(function (html) {
          if (!html) return;
          const doc = new DOMParser().parseFromString(html, "text/html");
          document.querySelectorAll("[data-live]").forEach(function (region) {
            const fresh = doc.querySelector('[data-live="' + region.dataset.live + '"]');
            if (!fresh || fresh.innerHTML === region.innerHTML) return;
            if (edited(region)) {
              deferred = true;
              return;
            }
            region.innerHTML = fresh.innerHTML;
          });
        })
        .catch(function () { /* try again at the next change */ })
        .then(function () {
          running = false;
          if (pending) {
            clearTimeout(retry);
            retry = setTimeout(refresh, 5000);
          }
        });
    };
    let events = null;
    const listen = function () {
      if (events) return;
      events = new EventSource("/events");
      events.addEventListener("changed", function () {
        clearTimeout(retry);
        retry = setTimeout(refresh, 300); // let a burst of changes settle
      });
      events.addEventListener("signedout", function () {
        stopListening();
        window.location.reload();
      });
    };
    const stopListening = function () {
      if (events) events.close();
      events = null;
    };
    if (!document.hidden) listen();
    document.addEventListener("focusout", function () {
      if (!deferred) return;
      deferred = false;
      clearTimeout(retry);
      retry = setTimeout(refresh, 1000);
    });
    document.addEventListener("visibilitychange", function () {
      if (document.hidden) {
        stopListening();
        pending = true; // changes now go unheard: catch up when shown
      } else {
        listen();
        refresh();
      }
    });
    setInterval(function () {
      pending = true;
      if (!document.hidden) refresh();
    }, 5 * 60 * 1000);
  }

  // ---- login cooldown ----
  const box = document.getElementById("cooldown");
  const button = document.getElementById("sign-in");
  if (box && button) {
    const timer = document.getElementById("cooldown-timer");
    let left = parseInt(box.dataset.seconds, 10) || 0;
    const tick = function () {
      if (left <= 0) {
        box.remove();
        button.disabled = false;
        return;
      }
      button.disabled = true;
      timer.textContent = Math.floor(left / 60) + ":" + String(left % 60).padStart(2, "0");
      left--;
      setTimeout(tick, 1000);
    };
    tick();
  }
})();
