/* The first screen: is anything wrong, and what can I do about it?
   Text from alerts and programs is always set with textContent, never as HTML. */
(function () {
  const root = document.getElementById("simple");
  const main = document.getElementById("simple-main");
  if (!root || !main) return;

  let overview = null;
  let connections = [];
  let system = { name: "this computer", asks: "Your system is asking for your permission.", limits: [] };
  let lastSeen = 0;
  const opened = Date.now();
  let page = "home"; // home | programs | ai
  let asking = []; // AI apps that wait for a yes or no
  let suggested = {}; // alert id -> what AI apps suggest
  let ending = null; // the alert whose program the user is about to end
  let ai = null; // what the AI access page shows
  let askProblem = "";
  const bar = document.getElementById("ai-asking"); // the same requests, in the Advanced view
  let answering = false; // the request is open there
  let said = ""; // what the last answer there did
  let lastBar = "";
  let showReviews = false;
  let lastDrawn = "";
  const openDetails = new Set();
  const working = new Map(); // alert id -> text
  const problems = new Map(); // alert id -> text
  let done = null; // the last answer, so it can be undone

  function el(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text != null) node.textContent = text;
    return node;
  }
  function button(text, cls, fn) {
    const b = el("button", "btn " + (cls || ""), text);
    b.type = "button";
    b.addEventListener("click", fn);
    return b;
  }
  const count = (n, one, many) => n + " " + (n === 1 ? one : many);

  async function act(action, id, extra) {
    const r = await fetch("/api/alerts/" + action, {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(Object.assign({ id }, extra || {})),
    });
    const j = await r.json().catch(() => ({ ok: false }));
    if (j.ok && j.overview) setOverview(j.overview);
    return j;
  }
  function setOverview(o) {
    overview = o;
    document.dispatchEvent(new CustomEvent("tw-overview", { detail: o }));
    draw();
  }

  async function answer(a, action, extra, waitText, doneText, undo) {
    if (working.has(a.id)) return;
    working.set(a.id, waitText);
    problems.delete(a.id);
    draw();
    let j;
    try {
      j = await act(action, a.id, extra);
    } catch (_) {
      j = { ok: false, error: "Traffic Watch did not answer. Try again." };
    }
    working.delete(a.id);
    if (j.ok) done = { id: a.id, text: doneText, undo };
    else problems.set(a.id, j.error || "That did not work. Try again.");
    draw();
  }
  async function undoLast() {
    const d = done;
    if (!d || d.busy) return;
    d.busy = true;
    draw();
    let j;
    try { j = await act(d.undo, d.id); } catch (_) { j = { ok: false }; }
    d.busy = false;
    if (j.ok) done = null;
    else d.text = j.error || "Undo did not work. Try again.";
    draw();
  }

  function when(sec) {
    return sec ? new Date(sec * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "short" }) : "unknown";
  }
  function details(a) {
    const p = a.payload || {};
    const dl = el("dl", "simple-details");
    const add = (k, v) => {
      if (v == null || v === "") return;
      dl.append(el("dt", "", k), el("dd", "", String(v)));
    };
    for (const row of a.about || []) add(row.label, row.text);
    if (p.direction !== "system") add("Program file", p.exe || "unknown");
    add("Started by", p.parent_process);
    if (p.remote_ip) add("Address", p.remote_ip + (p.remote_port != null ? " port " + p.remote_port : ""));
    add("Name of address", p.hostname);
    add("Place", [p.city, p.country].filter(Boolean).join(", "));
    if (p.direction === "listen") add("Waiting on port", p.local_port);
    add("Lists", ((p.intel && p.intel.lists) || []).join(", "));
    add("Measured", p.signal_detail);
    add("First seen", when(a.first_seen));
    add("Last seen", when(a.last_seen) + (a.count > 1 ? ", " + a.count + " separate times" : ""));
    const box = el("div", "simple-more");
    box.append(dl, el("p", "muted", a.advice || (a.can_block
      ? "Not sure? Block it for 1 hour. If something you need stops working, undo the block."
      : "Not sure? If you do not know this program, close it and check it with your antivirus.")));
    return box;
  }
  const SUGGESTS = {
    block: "blocking this address for 1 hour",
    end_program: "ending this program",
    expected: "that this is expected",
    note: "",
  };
  function suggestion(a, s) {
    const box = el("div", "simple-suggestion");
    box.append(
      el("p", "", s.action === "note" ? s.app + " looked at this." : s.app + " suggests " + SUGGESTS[s.action] + "."),
      el("p", "simple-why", "In its words: \u201c" + s.reason + "\u201d"),
      el("p", "muted", "An AI can be wrong or misled. Nothing happens unless you choose it."));
    const row = el("div", "simple-actions");
    if (s.action === "end_program" && !working.has(a.id)) {
      const name = (a.payload || {}).process;
      if (ending === a.id) {
        row.append(
          el("p", "", "End " + name + " now? Anything unsaved in it is lost, and this cannot be undone."),
          button("Yes, end it", "primary", () => {
            ending = null;
            answer(a, "end", { pid: a.payload.pid }, "Ending " + name + "...", name + " was ended.", null);
          }),
          button("No", "", () => { ending = null; draw(); }));
      } else {
        row.append(button("End " + name, "", () => { ending = a.id; draw(); }));
      }
    }
    if (ending !== a.id) {
      row.append(button("Dismiss suggestion", "ghost", () => changeAi("dismiss", s.app_id, { alert: a.id })));
    }
    box.append(row);
    return box;
  }
  function card(a) {
    const urgent = a.level === "interrupt";
    const box = el("article", "simple-card" + (urgent ? " urgent" : ""));
    box.append(el("h2", "", a.summary + "."));
    if ((a.why || []).length) box.append(el("p", "simple-why", "Why: " + a.why.join("; ") + "."));
    (suggested[a.id] || []).forEach((s) => box.append(suggestion(a, s)));
    const row = el("div", "simple-actions");
    const wait = working.get(a.id);
    if (wait) {
      row.append(el("p", "muted", wait));
    } else {
      if (a.can_block) {
        row.append(button("Block for 1 hour", urgent ? "primary" : "", () =>
          answer(a, "block", { minutes: 60, ip: a.payload.remote_ip },
            system.asks,
            "Blocked " + a.payload.remote_ip + " for 1 hour.", "unblock")));
      }
      row.append(button("I know this", "", () =>
        answer(a, "known", { shown: a.shown }, "Saving...", "Saved. You will not be told about this again.", "reopen")));
      const open = openDetails.has(a.id);
      const more = button(open ? "Hide details" : "Details", "ghost", () => {
        if (open) openDetails.delete(a.id); else openDetails.add(a.id);
        draw();
      });
      more.setAttribute("aria-expanded", String(open));
      row.append(more);
    }
    box.append(row);
    if (problems.has(a.id)) {
      const p = el("p", "simple-problem", problems.get(a.id));
      p.setAttribute("role", "alert");
      box.append(p);
    }
    if (openDetails.has(a.id)) box.append(details(a));
    return box;
  }

  function status() {
    if (Date.now() - (lastSeen || opened) > 60000) {
      return ["error", "Traffic Watch has stopped checking", "Quit it and open it again."];
    }
    if (!overview) return ["wait", "Checking...", "Looking at what is connected right now."];
    if (overview.state === "error") {
      return ["error", "The last check did not finish", "Traffic Watch is trying again. This is not an all clear."];
    }
    const online = count(overview.programs, "program", "programs") + " online.";
    if (overview.interrupts) {
      return ["act", count(overview.interrupts, "thing needs", "things need") + " a look", online];
    }
    if (overview.reviews) return ["clear", "Nothing urgent", online];
    return ["clear", "All clear", online + " Nothing needs you."];
  }

  function home() {
    const [kind, title, sub] = status();
    const head = el("div", "simple-status is-" + kind);
    const dot = el("span", "simple-dot");
    dot.setAttribute("aria-hidden", "true");
    head.append(dot, el("h1", "", title), el("p", "", sub));
    const out = [head];
    if (done) {
      const bar = el("div", "simple-done");
      bar.append(el("span", "", done.text));
      if (done.undo) {
        const b = button(done.busy ? "Undoing..." : "Undo", "", undoLast);
        b.disabled = !!done.busy;
        bar.append(b);
      }
      out.push(bar);
    }
    const items = (overview && overview.alerts) || [];
    // A suggestion to act is worth seeing, also on a smaller thing.
    const upFront = (a) => a.level === "interrupt"
      || (suggested[a.id] || []).some((s) => s.action === "block" || s.action === "end_program");
    items.filter(upFront).forEach((a) => out.push(card(a)));
    asking.forEach((r) => out.push(request(r)));
    const quiet = items.filter((a) => !upFront(a));
    if (quiet.length) {
      const b = button(
        (showReviews ? "Hide " : "Look at ") + count(quiet.length, "smaller thing", "smaller things"),
        "ghost simple-quiet",
        () => { showReviews = !showReviews; draw(); });
      b.setAttribute("aria-expanded", String(showReviews));
      out.push(b);
      if (showReviews) quiet.forEach((a) => out.push(card(a)));
    }
    const nav = el("div", "simple-nav");
    nav.append(
      button("See what is connected", "", () => { page = "programs"; draw(); }),
      button("Advanced", "", () => setView("advanced")));
    out.push(nav);
    return out;
  }

  // --- AI apps ---
  const WHY_OFF = "Access is off unless you say yes, because an AI app sends what it reads to the company that runs it. "
    + "You can look around Traffic Watch first and check what it shows.";
  const CAN_SEE = "It can read alerts, program names, and the addresses they connect to. It can put a suggestion on an alert, but it cannot block, end or change anything: only you can.";
  const NEVER = "It never gets your home location, Wi-Fi name, user folder names, command lines, or the names of devices on your network.";

  async function changeAi(action, id, extra) {
    askProblem = "";
    let j;
    try {
      const r = await fetch("/api/ai-access/" + action, {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(Object.assign({ id }, extra || {})),
      });
      j = await r.json();
    } catch (_) {
      j = { ok: false, error: "Traffic Watch did not answer. Try again." };
    }
    if (j.waiting) asking = j.waiting;
    if (j.suggestions) suggested = j.suggestions;
    if (j.apps && ai) ai = Object.assign({}, ai, { apps: j.apps, refused: j.refused, log: j.log });
    if (!j.ok) askProblem = j.error || "That did not work. Try again.";
    draw();
    return j.ok;
  }
  function request(r) {
    const box = el("article", "simple-card");
    box.append(
      el("h2", "", "An AI app that calls itself " + r.name + " asks to read Traffic Watch."),
      el("p", "simple-why", WHY_OFF),
      el("p", "simple-why", CAN_SEE + " " + NEVER),
      el("p", "simple-why", "Only say yes if you just asked it to, and it shows the code " + r.code + "."));
    const row = el("div", "simple-actions");
    row.append(
      button("Not now", "primary", async () => {
        if (await changeAi("refuse", r.id)) {
          done = { text: r.name + " cannot read, and cannot ask again for a day." };
          said = done.text;
          draw();
        }
      }),
      button("Allow reading", "", async () => {
        if (await changeAi("allow", r.id)) {
          done = { text: r.name + " may now read. You can stop it under Advanced, Settings, AI access." };
          said = done.text;
          draw();
        }
      }),
      document.body.classList.contains("view-advanced")
        ? button("Look around first", "ghost", () => { answering = false; draw(); })
        : button("Look around first", "ghost", () => { page = "programs"; draw(); }));
    box.append(row);
    if (askProblem) {
      const p = el("p", "simple-problem", askProblem);
      p.setAttribute("role", "alert");
      box.append(p);
    }
    return box;
  }
  function askLine(open) {
    const line = el("div", "simple-done");
    line.append(
      el("span", "", asking.length === 1 ? asking[0].name + " asks to read Traffic Watch." : asking.length + " AI apps ask to read Traffic Watch."),
      button("Answer", "primary", open));
    return line;
  }
  function drawBar() {
    if (!bar) return;
    if (!asking.length) answering = false;
    const next = el("div");
    if (document.body.classList.contains("view-advanced")) {
      if (said) {
        const line = el("div", "simple-done");
        line.append(el("span", "", said), button("Close", "", () => { said = ""; draw(); }));
        next.append(line);
      }
      if (answering) asking.forEach((r) => next.append(request(r)));
      else if (asking.length) next.append(askLine(() => { said = ""; answering = true; draw(); }));
    }
    if (next.innerHTML === lastBar) return;
    lastBar = next.innerHTML;
    bar.classList.toggle("hidden", !next.childNodes.length);
    bar.replaceChildren(...next.childNodes);
  }
  async function openAi() {
    page = "ai";
    ai = null;
    askProblem = "";
    setView("simple");
    try {
      const r = await fetch("/api/ai-access", { credentials: "include" });
      ai = await r.json();
      asking = ai.waiting || [];
    } catch (_) {
      askProblem = "Traffic Watch did not answer. Go back and try again.";
    }
    draw();
  }
  function aiPage() {
    const head = el("div", "simple-page-head");
    head.append(button("Back", "", () => { page = "home"; draw(); }), el("h1", "", "AI access"));
    const out = [head, el("p", "", WHY_OFF), el("p", "muted", CAN_SEE + " " + NEVER)];
    if (askProblem && !asking.length) out.push(el("p", "simple-problem", askProblem));
    asking.forEach((r) => out.push(request(r)));
    if (!ai) return out;
    out.push(el("h2", "", "Who can read"));
    if (!ai.apps.length) out.push(el("p", "muted", "Nobody. AI access is off."));
    ai.apps.forEach((a) => {
      const row = el("div", "simple-done");
      row.append(
        el("span", "", a.name + ", since " + when(a.since) + (a.last ? ". Last read " + when(a.last) : ". Has not read yet")
          + (a.suggest ? "" : ". May not make suggestions")),
        button(a.suggest ? "Stop suggestions" : "Allow suggestions", "ghost", () => changeAi("suggest", a.id, { on: !a.suggest })),
        button("Stop access", "", () => changeAi("remove", a.id)));
      out.push(row);
    });
    (ai.refused || []).forEach((name) => {
      const row = el("div", "simple-done");
      row.append(el("span", "", name + " may not read, and cannot ask again for a day."),
        button("Let it ask again", "", () => changeAi("forgive", name)));
      out.push(row);
    });
    out.push(el("h2", "", "What was read or suggested"));
    const names = { status: "Is anything wrong", alerts: "The alert list", alert: "One alert", connections: "What is connected", lists: "Threat list ages", told: "Told about an alert", suggest: "Tried to suggest something",
      suggest_block: "Suggested a block", suggest_end_program: "Suggested ending a program",
      suggest_expected: "Suggested it is expected", suggest_note: "Left a note" };
    if (!ai.log.length) out.push(el("p", "muted", "Nothing yet."));
    const list = el("ul", "simple-programs");
    ai.log.forEach((x) => {
      const li = el("li");
      li.append(el("strong", "", x.app), el("span", "", names[x.what] || x.what), el("span", "muted", when(x.at)));
      list.append(li);
    });
    if (ai.log.length) out.push(list);
    out.push(el("h2", "", "Connect an AI app"),
      el("p", "muted", "Run the lines for your app in a terminal, or paste them into its settings. For Grok Bot, paste the message into its chat. Then ask it: what is suspicious right now? A request appears here."));
    const q = (s) => '"' + s + '"';
    const lines = [
      ["Claude Desktop", "Open the TrafficWatch .mcpb file from the download page, and choose Install."],
      ["Claude Code", "claude plugin marketplace add " + q(ai.folder) + "\nclaude plugin install trafficwatch@trafficwatch"],
      ["Codex and ChatGPT desktop", "codex mcp add trafficwatch -- " + q(ai.python) + " " + q(ai.script) + " mcp --name Codex"],
      ["Grok Bot", "On my local computer, run this command and tell me what is suspicious:"
        + "\n& " + q(ai.python) + " " + q(ai.script) + " status --name " + q("Grok Bot")],
      ["Other apps (MCP settings)", JSON.stringify({ mcpServers: { trafficwatch: { command: ai.python, args: [ai.script, "mcp", "--name", "My AI app"] } } }, null, 2)],
    ];
    lines.forEach(([name, text]) => out.push(el("h3", "", name), el("pre", "simple-code", text)));
    return out;
  }

  function programs() {
    const by = new Map();
    for (const c of connections) {
      if (!c.remote_ip || c.direction === "listen" || !c.process || c.process === "?") continue;
      if (c.remote_ip === "::1" || String(c.remote_ip).startsWith("127.")) continue;
      const key = String(c.exe || c.process).toLowerCase();
      const p = by.get(key) || { name: c.process, maker: "", n: 0, places: new Set(), local: false };
      p.n += 1;
      if (c.private_remote) p.local = true;
      else if (c.country) p.places.add(c.country);
      const auth = c.authenticode || {};
      p.maker = p.maker || (auth.signed ? auth.publisher || "" : "");
      by.set(key, p);
    }
    const list = el("ul", "simple-programs");
    [...by.values()].sort((a, b) => a.name.localeCompare(b.name)).forEach((p) => {
      const places = [...p.places].sort();
      const where = places.slice(0, 3).join(", ") + (places.length > 3 ? " and " + (places.length - 3) + " more" : "");
      const li = el("li");
      li.append(
        el("strong", "", p.name),
        el("span", "muted", p.maker || "maker not known"),
        el("span", "", where || (p.local ? "your own network" : "place not known")));
      list.append(li);
    });
    const head = el("div", "simple-page-head");
    head.append(button("Back", "", () => { page = "home"; draw(); }), el("h1", "", "Connected right now"));
    const out = [head, by.size ? list : el("p", "muted", "Nothing is connected right now.")];
    if ((system.limits || []).length) {
      const cannot = el("ul", "simple-limits");
      system.limits.forEach((text) => cannot.append(el("li", "", text)));
      out.push(el("h2", "", "What Traffic Watch cannot see or do on " + system.name), cannot);
    }
    if (asking.length) out.splice(1, 0, askLine(() => { page = "home"; draw(); }));
    return out;
  }

  function draw() {
    drawBar();
    if (document.body.classList.contains("view-advanced")) return;
    const next = el("div");
    next.append(...(page === "programs" ? programs() : page === "ai" ? aiPage() : home()));
    // Redraw only on a real change, so buttons do not move or lose focus.
    if (next.innerHTML === lastDrawn && main.childNodes.length) return;
    lastDrawn = next.innerHTML;
    const at = [...main.querySelectorAll("button")].indexOf(document.activeElement);
    main.replaceChildren(...next.childNodes);
    if (at >= 0) main.querySelectorAll("button")[at]?.focus();
  }

  function setView(view) {
    const advanced = view === "advanced";
    document.body.classList.toggle("view-advanced", advanced);
    lastDrawn = "";
    said = "";
    if (window.TWMap && window.TWMap.setShown) window.TWMap.setShown(advanced);
    window.dispatchEvent(new Event("resize"));
    document.dispatchEvent(new CustomEvent("tw-view", { detail: view }));
    draw();
  }
  document.getElementById("btn-simple")?.addEventListener("click", () => setView("simple"));
  document.getElementById("btn-ai")?.addEventListener("click", openAi);
  setInterval(draw, 5000); // notices when checks stop arriving

  window.TWSimple = {
    act,
    setView,
    openAi,
    suggested(map) {
      suggested = map || {};
      draw();
    },
    asking(list) {
      asking = list || [];
      draw();
    },
    update(snap) {
      if (snap && snap.ai_waiting) asking = snap.ai_waiting;
      if (snap && snap.ai_suggestions) suggested = snap.ai_suggestions;
      connections = (snap && snap.connections) || [];
      if (snap && snap.system) system = snap.system;
      if (snap && snap.overview) {
        overview = snap.overview;
        lastSeen = Date.now();
      }
      draw();
    },
  };
  draw();
})();
