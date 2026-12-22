// app.js: the small amount of behaviour the pages have. The site works
// without it; this only makes forms friendlier.
//  - forms with data-confirm ask before submitting (deletes)
//  - the task form shows only the fields its repeat uses, and a new
//    task's form remembers its schedule and reminder settings
//  - an empty time-zone field is filled with the browser's zone
//  - the login page counts down a throttling wait
//  - every password field gets a show/hide eye
//  - forms with data-track-changes enable Save only once something
//    changed, and warn before leaving the page with unsaved changes
//  - forms with data-live-search search as you type
//  - parts marked data-live refresh themselves when something happens
//  - forms with data-pick (tick lists) filter as you type, and enable
//    their button once something is ticked
//  - on the Tasks page, a task can be dragged onto a recipe book
//  - a page's confirm dialog shows as a modal
//  - the task form warns of a title already in use, and won't save it
//  - the edit link by a task list's name jumps to its details
//  - a form's buttons stay off until its fields are valid, with a note
//    saying which field isn't (not the login form: see gateForms)
//  - a pause menu sends the length picked at once ("until a date…" asks
//    for the date first)
(function () {
  "use strict";
  document.documentElement.classList.add("js"); // style.css hides what scripts replace

  // fold is text as it's compared, case ignored: trimmed, composed, and
  // upper- then lower-cased, which folds "ß" to "ss" as the server does
  // (internal/fold). Text itself is always kept as typed.
  const fold = function (s) {
    s = String(s).trim();
    if (s.normalize) s = s.normalize("NFC");
    return s.toUpperCase().toLowerCase().replace(/[ßẞ]/g, "ss").replace(/ς/g, "σ");
  };
  let dragging = false;

  // ---- turning buttons off ----
  // A button can be off for several reasons at once (nothing changed yet,
  // a field isn't valid, nothing ticked, a login wait); block turns one
  // reason on or off, and the button is on only while none holds. One the
  // page served already off stays off.
  const block = function (button, reason, on) {
    if (!("blocks" in button.dataset)) button.dataset.blocks = button.disabled ? "served" : "";
    const reasons = button.dataset.blocks.split(" ").filter(function (r) { return r && r !== reason; });
    if (on) reasons.push(reason);
    button.dataset.blocks = reasons.join(" ");
    button.disabled = reasons.length > 0;
  };

  // ---- valid before sending ----
  // A form's submit buttons stay off while one of its fields that's shown
  // isn't valid: the browser's own checks (required, minlength, pattern,
  // min/max, email) and the page's custom ones (setCustomValidity). A note
  // by the last button says which field and why. Forms marked
  // data-no-gate are left alone: the login form, as browsers don't report
  // a saved password they fill in until the page is touched.
  const fieldName = function (el) {
    if (el.dataset.field) return el.dataset.field;
    if (el.getAttribute("aria-label")) return el.getAttribute("aria-label");
    const label = el.closest("label");
    if (!label) return el.name;
    let text = "";
    for (let n = label.firstChild; n; n = n.nextSibling) {
      if (n.nodeType === 1 && (n.matches("input, select, textarea") || n.querySelector("input, select, textarea"))) break;
      text += n.textContent;
    }
    return text.replace(/\(optional\)/, "").trim() || el.name;
  };
  const firstInvalid = function (form) {
    return Array.prototype.find.call(form.elements, function (el) {
      return el.willValidate && !el.validity.valid && !el.closest("[hidden]");
    });
  };
  const checkForm = function (form) {
    if (!form || form.tagName !== "FORM" || form.hasAttribute("data-no-gate") || form.method !== "post") return;
    const buttons = form.querySelectorAll("button:not([type=button]):not([formnovalidate]), input[type=submit]");
    if (!buttons.length) return;
    const bad = firstInvalid(form);
    buttons.forEach(function (b) { block(b, "invalid", !!bad); });
    let note = form.querySelector("[data-invalid-note]");
    if (!note && bad && !(bad.tagName === "SELECT" && bad.validity.valueMissing)) {
      note = document.createElement("span");
      note.className = "invalid-note hint";
      note.setAttribute("data-invalid-note", "");
      note.setAttribute("aria-live", "polite");
      const last = buttons[buttons.length - 1];
      last.insertAdjacentElement("afterend", note);
    }
    // A list still on its "Choose…" line explains itself.
    const say = bad && !(bad.tagName === "SELECT" && bad.validity.valueMissing);
    if (note) {
      note.textContent = say ? fieldName(bad) + ": " + bad.validationMessage : "";
      note.hidden = !say;
    }
  };
  const gateForms = function (root) {
    root.querySelectorAll("form").forEach(checkForm);
  };
  // After every page script's own handlers (they run first, on the field
  // or the form), so custom checks and cut values are in place.
  document.addEventListener("input", function (e) { checkForm(e.target.form); });
  document.addEventListener("change", function (e) { checkForm(e.target.form); });

  // ---- pause menus ----
  // Picking a length sends the form; "until a date…" shows the date box
  // and button instead (form.dated), and the date is then required.
  // Delegated, so menus a live refresh brings in work too.
  document.addEventListener("change", function (e) {
    const pick = e.target.closest && e.target.closest("[data-pause-for]");
    if (!pick) return;
    const form = pick.form;
    const until = form.querySelector("[data-pause-until]");
    const dated = pick.value === "date";
    form.classList.toggle("dated", dated);
    if (until) until.required = dated;
    checkForm(form);
    if (dated) {
      if (until) until.focus();
      return;
    }
    if (form.requestSubmit) form.requestSubmit(); else form.submit();
  });

  // ---- tick lists ----
  // initPicks sets up the data-pick forms in root (again after a live
  // refresh replaces them).
  const initPicks = function (root) {
    root.querySelectorAll("form[data-pick]").forEach(function (form) {
      const button = form.querySelector("[data-pick-submit]");
      const filter = form.querySelector("[data-pick-filter]");
      const update = function () {
        if (button) block(button, "none-ticked", !form.querySelector('input[type="checkbox"]:checked'));
      };
      form.addEventListener("change", update);
      if (filter) {
        filter.addEventListener("input", function () {
          const q = fold(filter.value);
          form.querySelectorAll(".pick-list li").forEach(function (li) {
            li.hidden = q !== "" && fold(li.textContent).indexOf(q) < 0;
          });
        });
        // Enter in the filter mustn't submit the form.
        filter.addEventListener("keydown", function (e) { if (e.key === "Enter") e.preventDefault(); });
      }
      update();
    });
  };
  initPicks(document);
  let liveRefresh = null; // set below when live updates run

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
      checkDays();
    };
    // A weekly task needs a day of the week (the server says so too).
    const checkDays = function () {
      const days = form.querySelectorAll("input[name=weekday]");
      if (!days.length) return;
      const none = !Array.prototype.some.call(days, function (c) { return c.checked; });
      days[0].dataset.field = "Days of the week";
      days[0].setCustomValidity(repeat.value === "weekly" && none ? "Choose at least one day." : "");
    };
    form.querySelectorAll("input[name=weekday]").forEach(function (c) { c.addEventListener("change", checkDays); });
    // A new task's form remembers its schedule, reminder and paused
    // settings in this browser (per person, data-remember is the key) and
    // starts from them next time. data-restore is missing when the page
    // shows a failed create: it keeps what was sent.
    const key = form.dataset.remember;
    const kept = ["repeat", "every", "time", "month", "month_day", "timezone", "reminder_max", "reminder_every", "reminder_unit"];
    let store = null;
    try { store = key && window.localStorage; } catch (_) { /* storage off */ }
    if (store) {
      const field = function (name) { return form.elements.namedItem(name); };
      const remember = function () {
        const v = {};
        kept.forEach(function (name) { if (field(name)) v[name] = field(name).value; });
        v.weekday = Array.prototype.filter.call(form.querySelectorAll("input[name=weekday]"), function (c) { return c.checked; })
          .map(function (c) { return c.value; });
        v.paused = !!(field("paused") && field("paused").checked);
        try { store.setItem(key, JSON.stringify(v)); } catch (_) { /* full or off */ }
      };
      if (form.hasAttribute("data-restore")) {
        let v = null;
        try { v = JSON.parse(store.getItem(key) || "null"); } catch (_) { v = null; }
        if (v) {
          // Remembered before reminders could be minutes or days apart.
          if (v.reminder_hours && !v.reminder_every) { v.reminder_every = v.reminder_hours; v.reminder_unit = "hours"; }
          kept.forEach(function (name) {
            const el = field(name);
            if (!el || typeof v[name] !== "string" || v[name] === "") return;
            // A list only takes a value it offers.
            if (el.tagName === "SELECT" && !Array.prototype.some.call(el.options, function (o) { return o.value === v[name]; })) return;
            el.value = v[name];
          });
          if (Array.isArray(v.weekday)) {
            form.querySelectorAll("input[name=weekday]").forEach(function (c) { c.checked = v.weekday.indexOf(c.value) >= 0; });
          }
          if (field("paused")) field("paused").checked = !!v.paused;
        }
      }
      form.addEventListener("input", remember);
      form.addEventListener("change", remember);
    }
    repeat.addEventListener("change", update);
    if (shared) shared.addEventListener("change", update);
    update();

    // The follow-up reminders must fit before the task comes round again:
    // all of them within the shortest gap between occurrences less an hour
    // (tasks.MaxReminders on the server, which works it out the same way).
    // A count that doesn't fit is cut down, with a note saying so; the
    // count asked for is kept, and comes back if the schedule changes so
    // that it fits again.
    const remMax = form.elements.namedItem("reminder_max");
    const remEvery = form.elements.namedItem("reminder_every");
    const remUnit = form.elements.namedItem("reminder_unit");
    // The counts each unit takes (tasks.ValidInterval on the server).
    const LIMITS = { minutes: { min: 5, max: 500, step: 5 }, hours: { min: 1, max: 200, step: 1 }, days: { min: 1, max: 365, step: 1 } };
    const UNIT_MINUTES = { minutes: 1, hours: 60, days: 1440 };
    const unitLimits = function () { return LIMITS[remUnit.value] || LIMITS.hours; };
    // stepped is the next allowed count above (dir 1) or below (-1) n,
    // held to the unit's least and most.
    const stepped = function (n, dir) {
      const l = unitLimits();
      const next = dir > 0 ? (Math.floor(n / l.step) + 1) * l.step : (Math.ceil(n / l.step) - 1) * l.step;
      return Math.min(l.max, Math.max(l.min, next));
    };
    const setUnitLimits = function () {
      const l = unitLimits();
      remEvery.min = String(l.min);
      remEvery.max = String(l.max);
      remEvery.step = String(l.step);
    };
    // intervalText follows "every": "5 minutes", "hour", "2 days".
    const intervalText = function () {
      const n = Number(remEvery.value);
      return n === 1 ? remUnit.value.replace(/s$/, "") : n + " " + remUnit.value;
    };
    if (remEvery && remUnit) {
      setUnitLimits();
      const tell = function () {
        remEvery.dispatchEvent(new Event("input", { bubbles: true }));
        remEvery.dispatchEvent(new Event("change", { bubbles: true }));
      };
      remEvery.addEventListener("keydown", function (e) {
        if ((e.key !== "ArrowUp" && e.key !== "ArrowDown") || e.altKey || e.ctrlKey || e.metaKey) return;
        e.preventDefault();
        const next = String(stepped(Number(remEvery.value) || 0, e.key === "ArrowUp" ? 1 : -1));
        if (next === remEvery.value) return;
        remEvery.value = next;
        tell();
      });
      // The field's own arrow buttons step by the same limits, but leave a
      // typed count that is out of range where it is: hold it to the range,
      // too big at once, too small when it's clicked or left.
      remEvery.addEventListener("input", function () {
        if (Number(remEvery.value) > unitLimits().max) remEvery.value = String(unitLimits().max);
      });
      const raise = function () {
        if (remEvery.value === "" || Number(remEvery.value) >= unitLimits().min) return;
        remEvery.value = String(unitLimits().min);
        tell();
      };
      remEvery.addEventListener("click", raise);
      remEvery.addEventListener("change", raise);
      // Another unit keeps the count, moved to the nearest it allows.
      remUnit.addEventListener("change", function () {
        const l = unitLimits();
        setUnitLimits();
        const n = Number(remEvery.value);
        if (n > 0) remEvery.value = String(Math.min(l.max, Math.max(l.min, Math.round(n / l.step) * l.step)));
      });
    }
    const remWarn = form.querySelector("[data-reminder-warn]");
    const countMax = remMax ? Number(remMax.getAttribute("max")) || 10 : 10;
    let wanted = remMax ? parseInt(remMax.value, 10) || 0 : 0;
    // gapHours is the shortest gap between occurrences, 0 for a one-time
    // task, or null while the repeat interval isn't a number yet.
    const gapHours = function () {
      const everyEl = form.elements.namedItem("every");
      const typed = parseInt(everyEl.value, 10);
      if (repeat.value !== "once" && everyEl.value.trim() !== "" && !(typed >= 1)) return null;
      const every = Math.max(1, typed || 1);
      switch (repeat.value) {
        case "daily": return 24 * every;
        case "weekly": {
          const days = Array.prototype.filter.call(form.querySelectorAll("input[name=weekday]"), function (c) { return c.checked; })
            .map(function (c) { return Number(c.value); }).sort(function (a, b) { return a - b; });
          if (!days.length) return 24 * 7 * every;
          let gap = 7 * every - (days[days.length - 1] - days[0]);
          for (let i = 1; i < days.length; i++) gap = Math.min(gap, days[i] - days[i - 1]);
          return 24 * gap;
        }
        case "monthly": return 24 * 28 * every;
        case "yearly": return 24 * 365 * every;
      }
      return 0; // once: doesn't repeat
    };
    const spanText = function (h) {
      if (h % 24) return h + " hours";
      const d = h / 24;
      return d === 1 ? "a day" : d % 7 === 0 ? (d === 7 ? "a week" : d / 7 + " weeks") : d + " days";
    };
    const fitReminders = function () {
      if (!remMax || !remEvery || !remUnit) return;
      const minutes = Number(remEvery.value) * UNIT_MINUTES[remUnit.value];
      const gap = gapHours();
      if (gap === null || !(minutes > 0)) return; // wait for a number
      const fits = gap ? Math.min(countMax, Math.floor(Math.max(gap - 1, 0) * 60 / minutes)) : countMax;
      remMax.max = String(fits);
      const want = Math.min(wanted, countMax);
      if (want <= fits) {
        remMax.value = String(want);
        remWarn.hidden = true;
        return;
      }
      remMax.value = String(fits);
      remWarn.textContent = fits === 0
        ? "Cut to no reminders: it comes round again in " + spanText(gap) + ", so a reminder every " + intervalText() +
          " wouldn't come before the next one. Use less time between reminders to get some."
        : "Cut from " + want + " to " + fits + " reminder" + (fits === 1 ? "" : "s") + ": " + fits + " every " + intervalText() +
          " is all that fits before it comes round again (in " + spanText(gap) + ").";
      remWarn.hidden = false;
    };
    if (remMax) {
      remMax.addEventListener("change", function () { wanted = parseInt(remMax.value, 10) || 0; });
    }
    ["repeat", "every", "reminder_max", "reminder_every", "reminder_unit"].forEach(function (name) {
      const el = form.elements.namedItem(name);
      if (el) el.addEventListener("change", fitReminders);
    });
    form.querySelectorAll("input[name=weekday]").forEach(function (c) { c.addEventListener("change", fitReminders); });
    fitReminders();
  }

  // ---- time zone ----
  // A time-zone picker offers this device's own zone with one tap when it
  // isn't the one chosen (adding it to the list if the list lacks it).
  let deviceZone = "";
  try { deviceZone = Intl.DateTimeFormat().resolvedOptions().timeZone || ""; } catch (_) { /* unknown */ }
  document.querySelectorAll("select[data-zone-picker]").forEach(function (sel) {
    const box = sel.closest("label") && sel.closest("label").nextElementSibling;
    if (!deviceZone || !box || !box.hasAttribute("data-zone-device")) return;
    let opt = Array.prototype.find.call(sel.options, function (o) { return o.value === deviceZone; });
    const sync = function () { box.hidden = sel.value === deviceZone; };
    box.querySelector("[data-zone-name]").textContent = opt ? opt.textContent : deviceZone.replace(/_/g, " ");
    box.querySelector("[data-zone-use]").addEventListener("click", function () {
      if (!opt) {
        const group = document.createElement("optgroup");
        group.label = "This device";
        opt = new Option(deviceZone.replace(/_/g, " "), deviceZone);
        group.appendChild(opt);
        sel.insertBefore(group, sel.firstChild);
      }
      sel.value = deviceZone;
      sel.dispatchEvent(new Event("input", { bubbles: true }));
      sel.dispatchEvent(new Event("change", { bubbles: true }));
      sync();
    });
    sel.addEventListener("change", sync);
    sync();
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
  // served with (defaultValue/defaultChecked), so the time-zone button
  // above counts too. data-dirty marks a form showing a failed save.
  const tracked = document.querySelectorAll("form[data-track-changes]");
  let leaving = false;
  const changed = function (form) {
    if (form.hasAttribute("data-dirty")) return true;
    return Array.prototype.some.call(form.elements, function (el) {
      if (el.type === "checkbox" || el.type === "radio") return el.checked !== el.defaultChecked;
      if (el.tagName === "SELECT") {
        // With no option marked selected, a single select starts on its first.
        const marked = Array.prototype.some.call(el.options, function (o) { return o.defaultSelected; });
        if (!marked && !el.multiple) return el.selectedIndex > 0;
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
      if (save) block(save, "unchanged", !dirty);
      if (note) note.hidden = !dirty;
      // Buttons that act on the saved settings wait for a save.
      document.querySelectorAll("[data-needs-saved]").forEach(function (b) { block(b, "unsaved", dirty); });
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
  // A form with data-live-search searches a moment after typing stops, or
  // at once when one of its lists (filters, sort order) changes: it
  // fetches the page the form would load and swaps in that page's
  // [data-live-results] part of the same name (a page can have two
  // searches), keeping the address bar in step: the form's fields replace
  // theirs in the address, and others there stay. Anything unexpected
  // (signed out, an error) falls back to loading the page.
  document.querySelectorAll("form[data-live-search]").forEach(function (search) {
    const input = search.querySelector("input[type=search]");
    const name = search.dataset.liveSearch;
    const pick = name ? '[data-live-results="' + name + '"]' : "[data-live-results]";
    const results = document.querySelector(pick);
    const clear = search.querySelector("[data-clear]");
    if (!input || !results || !window.fetch || !window.DOMParser) return;
    let timer = null;
    let seq = 0;
    // query is the address's query with the form's fields in place of
    // theirs, leaving out empty ones (and a message shown after an action).
    const own = Array.prototype.map.call(search.elements, function (el) { return el.name; }).filter(Boolean);
    const query = function () {
      const params = new URLSearchParams(window.location.search);
      own.concat(["msg", "all"]).forEach(function (k) { params.delete(k); });
      new FormData(search).forEach(function (v, k) {
        if (String(v).trim() !== "") params.append(k, String(v).trim());
      });
      return params.toString();
    };
    let last = query();
    const run = function () {
      const qs = query();
      if (qs === last) return;
      last = qs;
      const url = search.getAttribute("action") + (qs ? "?" + qs : "");
      const mine = ++seq;
      fetch(url, { credentials: "same-origin", headers: { Accept: "text/html" } })
        .then(function (res) {
          if (!res.ok) throw new Error("HTTP " + res.status);
          return res.text();
        })
        .then(function (html) {
          if (mine !== seq) return; // a newer search has started
          const fresh = new DOMParser().parseFromString(html, "text/html").querySelector(pick);
          if (!fresh) {
            window.location.href = url;
            return;
          }
          results.innerHTML = fresh.innerHTML;
          history.replaceState(null, "", url);
          if (clear) clear.hidden = qs === "";
        })
        .catch(function () {
          if (mine === seq) window.location.href = url;
        });
    };
    input.addEventListener("input", function () {
      clearTimeout(timer);
      timer = setTimeout(run, 350);
    });
    search.addEventListener("change", function (e) {
      if (e.target.tagName !== "SELECT") return;
      clearTimeout(timer);
      run();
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
    const detailsKey = function (d) {
      if (d.dataset.key) return "key:" + d.dataset.key;
      const a = d.querySelector("a[href]");
      if (a) return "href:" + a.getAttribute("href");
      const s = d.querySelector("summary");
      return s ? "sum:" + s.textContent.trim() : "";
    };
    const refresh = function () {
      if (document.hidden || running || dragging) {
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
          if (!html || dragging) {
            if (dragging) pending = true;
            return;
          }
          const doc = new DOMParser().parseFromString(html, "text/html");
          document.querySelectorAll("[data-live]").forEach(function (region) {
            const fresh = doc.querySelector('[data-live="' + region.dataset.live + '"]');
            if (!fresh || fresh.innerHTML === region.innerHTML) return;
            if (edited(region)) {
              deferred = true;
              return;
            }
            const openKeys = {};
            region.querySelectorAll("details[open]").forEach(function (d) {
              const k = detailsKey(d);
              if (k) openKeys[k] = true;
            });
            region.innerHTML = fresh.innerHTML;
            if (Object.keys(openKeys).length) {
              region.querySelectorAll("details").forEach(function (d) {
                const k = detailsKey(d);
                if (k && openKeys[k]) d.open = true;
              });
            }
            initPicks(region);
            gateForms(region);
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
    liveRefresh = refresh;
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

  // ---- confirm dialogs ----
  // A page can come with a question (a <dialog data-modal open>): show it
  // as a modal, where Escape or Cancel goes back to the page it names.
  document.querySelectorAll("dialog[data-modal][open]").forEach(function (dlg) {
    if (typeof dlg.showModal !== "function") return; // shown in place
    dlg.close();
    dlg.showModal();
    const cancel = dlg.querySelector("[data-dialog-cancel]");
    dlg.addEventListener("cancel", function () {
      if (cancel) window.location.href = cancel.href;
    });
  });

  // ---- task titles ----
  // The task form's title box knows the titles already in use
  // (data-taken): a taken one, case ignored, shows why it can't be used
  // and keeps the form from being sent. (The server checks again.)
  const titleBox = document.querySelector("input[data-taken]");
  if (titleBox) {
    let taken = [];
    try { taken = (JSON.parse(titleBox.dataset.taken) || []).map(fold); } catch (_) { taken = []; }
    const own = fold(titleBox.dataset.own || "");
    const warn = document.querySelector("[data-title-taken]");
    const check = function () {
      const title = titleBox.value.trim();
      const key = fold(title);
      const clash = title !== "" && key !== own && taken.indexOf(key) >= 0;
      if (warn) {
        warn.hidden = !clash;
        const name = warn.querySelector("[data-title]");
        if (name) name.textContent = title;
      }
      titleBox.setCustomValidity(clash ? "Another task already has this title." : "");
      titleBox.setAttribute("aria-invalid", clash ? "true" : "false");
    };
    titleBox.addEventListener("input", check);
    check();
  }

  // ---- edit link by a task list's name ----
  // It jumps to the list's details (a plain link without this); this also
  // puts the cursor in the name box.
  document.querySelectorAll("[data-edit-details]").forEach(function (link) {
    link.addEventListener("click", function () {
      const box = document.querySelector("#details input[name=name]");
      if (box) window.setTimeout(function () { box.focus({ preventScroll: true }); }, 0);
    });
  });

  // ---- dragging tasks onto recipe books ----
  // The Tasks page's book strip shows only where the main pointer isn't a
  // finger (drag and drop doesn't work on touch screens); elsewhere the task's page has
  // an "Add to a task list" list.
  const strip = document.querySelector("[data-drop-books]");
  if (strip && window.fetch && window.matchMedia && !window.matchMedia("(pointer: coarse)").matches) {
    strip.hidden = false;
    const status = strip.querySelector("[data-drop-status]");
    let dragged = null; // the task row being dragged
    const say = function (text, bad) {
      status.textContent = text;
      status.classList.toggle("err-text", !!bad);
    };
    document.addEventListener("dragstart", function (e) {
      const row = e.target.closest && e.target.closest("li[data-task]");
      if (!row) return;
      dragged = row;
      dragging = true;
      row.classList.add("dragging");
      strip.classList.add("drag-on");
      e.dataTransfer.effectAllowed = "copy";
      e.dataTransfer.setData("text/plain", row.dataset.title);
      say("");
    });
    document.addEventListener("dragend", function () {
      if (dragged) dragged.classList.remove("dragging");
      dragged = null;
      dragging = false;
      strip.classList.remove("drag-on");
      strip.querySelectorAll(".drop-over, .drop-no").forEach(function (b) { b.classList.remove("drop-over", "drop-no"); });
    });
    const target = function (e) {
      return dragged && e.target.closest ? e.target.closest("[data-book]") : null;
    };
    // inBook: the dragged task is in that book already (data-books on its row).
    const inBook = function (book) {
      return (dragged.dataset.books || "").split(" ").indexOf(book.dataset.book) >= 0;
    };
    strip.addEventListener("dragover", function (e) {
      const book = target(e);
      if (!book) return;
      if (inBook(book)) {
        book.classList.add("drop-no");
        say("“" + dragged.dataset.title + "” is already in " + book.dataset.name + ".");
        return; // no preventDefault: no drop
      }
      e.preventDefault(); // allows the drop
      e.dataTransfer.dropEffect = "copy";
      book.classList.add("drop-over");
    });
    strip.addEventListener("dragleave", function (e) {
      const book = target(e);
      if (book && !book.contains(e.relatedTarget)) {
        book.classList.remove("drop-over", "drop-no");
        say("");
      }
    });
    strip.addEventListener("drop", function (e) {
      const book = target(e);
      if (!book) return;
      e.preventDefault();
      const title = dragged.dataset.title;
      const name = book.dataset.name;
      const body = new URLSearchParams({ book: book.dataset.book });
      say("Adding “" + title + "” to " + name + "…");
      const task = dragged.dataset.task;
      const send = function () {
        return fetch("/tasks/" + task + "/book", { method: "POST", body: body, credentials: "same-origin" })
          .then(answer);
      };
      const answer = function (res) {
          if (res.redirected && new URL(res.url).pathname === "/login") {
            window.location.reload();
            return null;
          }
          // Success is a redirect back to the task; a problem is a message.
          if (res.redirected && res.ok) {
            say("Added “" + title + "” to " + name + ".");
            if (liveRefresh) liveRefresh();
            else window.location.reload();
            return null;
          }
          // The page comes back with what went wrong in its error banner,
          // or a question: add it with a numbered title?
          return res.text().then(function (html) {
            const doc = new DOMParser().parseFromString(html, "text/html");
            const ask = doc.querySelector("dialog[data-modal] #confirm-msg");
            if (ask) {
              if (!window.confirm(ask.textContent.trim())) {
                say("");
                return null;
              }
              body.set("renumber", "1");
              return send();
            }
            const err = doc.querySelector("main .err");
            say(err ? err.textContent.trim() : "Couldn't add it.", true);
            return null;
          });
      };
      send().catch(function () { say("Couldn't reach the server.", true); });
    });
  }

  // ---- passwords typed twice ----
  // A field with data-same-as must match the field of that name.
  document.querySelectorAll("input[data-same-as]").forEach(function (again) {
    const first = again.form && again.form.elements.namedItem(again.dataset.sameAs);
    if (!first) return;
    const check = function () {
      again.setCustomValidity(again.value && again.value !== first.value ? "Doesn't match the new password." : "");
    };
    first.addEventListener("input", check);
    again.addEventListener("input", check);
    check();
  });

  // ---- login cooldown ----
  const box = document.getElementById("cooldown");
  const button = document.getElementById("sign-in");
  if (box && button) {
    const timer = document.getElementById("cooldown-timer");
    let left = parseInt(box.dataset.seconds, 10) || 0;
    const tick = function () {
      if (left <= 0) {
        box.remove();
        block(button, "cooldown", false);
        return;
      }
      block(button, "cooldown", true);
      timer.textContent = Math.floor(left / 60) + ":" + String(left % 60).padStart(2, "0");
      left--;
      setTimeout(tick, 1000);
    };
    tick();
  }

  // Last, once every script above has set its custom checks.
  gateForms(document);
})();
