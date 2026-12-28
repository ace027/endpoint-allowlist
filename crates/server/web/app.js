// Text from computers is only ever added as text nodes, never as HTML.
const el = (tag, props = {}, ...children) => {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else if (key in node && key !== "list") node[key] = value;
    else node.setAttribute(key, value);
  }
  node.append(...children.flat().filter((child) => child != null && child !== false));
  return node;
};
const byId = (id) => document.getElementById(id);
const RANK = { viewer: 1, approver: 2, admin: 3 };
let me = null;
// The id of the client that the pages are about, or "" for all of them.
let client = sessionStorage.getItem("client") ?? "";
const clientOf = (id) => me?.clients.find((c) => c.id === id);
// Without a client, only what someone may do everywhere counts.
const can = (role, at = client) => RANK[at ? clientOf(at)?.role : me?.role] >= RANK[role];
function pick(id) {
  client = id;
  sessionStorage.setItem("client", id);
}
// Adds the chosen client to a list's address.
const ofClient = (path) => `${path}${path.includes("?") ? "&" : "?"}client=${encodeURIComponent(client)}`;
const loadMe = async () => {
  me = await api("me");
  // Someone with one client has nothing to pick.
  if (!clientOf(client)) pick(me.role || me.clients.length !== 1 ? "" : me.clients[0].id);
};

function notify(text, kind = "") {
  const notice = byId("notice");
  notice.textContent = text;
  notice.className = kind;
  notice.hidden = !text;
}

async function api(path, body) {
  const response = await fetch(`/admin/api/${path}`, body === undefined ? {} : {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Allowlist-Admin": "1" },
    body: JSON.stringify(body),
  });
  const data = await response.json().catch(() => ({ error: "the server gave no answer" }));
  if (!response.ok) {
    if (response.status === 401 && me) { me = null; signIn(); }
    throw new Error(data.error);
  }
  return data;
}

// Runs a change, says how it went, and shows the page again.
async function act(work, done) {
  notify("");
  try {
    await work();
    await show();
    notify(done, "good");
  } catch (error) {
    notify(error.message, "bad");
  }
}

const date = (value) => value ? new Date(value).toLocaleString([], { dateStyle: "medium", timeStyle: "short" }) : "Never";
const tag = (text, kind = "") => el("span", { className: `tag ${kind}` }, text);
const publisher = (signers) => signers?.[0]?.publisher;
const button = (text, onclick, className = "") => el("button", { type: "button", onclick, className }, text);

// Columns whose head is false are left out.
function table(heads, rows, empty) {
  rows = rows.map((cells) => cells.filter((_, at) => heads[at] !== false));
  heads = heads.filter((head) => head !== false);
  if (!rows.length) return el("div", { className: "scroll" }, el("p", { className: "empty" }, empty));
  return el("div", { className: "scroll" }, el("table", {},
    el("thead", {}, el("tr", {}, heads.map((head) => el("th", { scope: "col" }, head)))),
    el("tbody", {}, rows.map((cells) => el("tr", {}, cells.map((cell) =>
      typeof cell === "number" ? el("td", { className: "number" }, cell.toLocaleString()) : el("td", {}, cell)))))));
}

// Asks for a few values in a dialog. Resolves to null when cancelled.
function ask(title, text, fields, confirm) {
  const dialog = byId("dialog");
  return new Promise((resolve) => {
    let answer = null;
    const form = el("form", {
      onsubmit: (event) => {
        event.preventDefault();
        answer = Object.fromEntries(new FormData(form));
        dialog.close();
      },
    },
    el("h1", {}, title), text && el("div", { className: "lead" }, text),
    fields.map(([name, label, { options, boxes, ...props } = {}]) => boxes ? el("fieldset", {}, el("legend", {}, label),
      boxes.map(([value, text, checked, title]) => el("label", { title }, text, el("input", { type: "checkbox", name: `${name}-${value}`, checked })))) : el("label", {}, label,
      options ? el("select", { name }, options.map(([value, text]) => el("option", { value, selected: value === props.value }, text)))
        : el(props.rows ? "textarea" : "input", { name, required: true, ...props }))),
    el("div", { className: "actions" }, el("button", { className: "main" }, confirm), button("Cancel", () => dialog.close())));
    dialog.replaceChildren(form);
    dialog.onclose = () => resolve(answer);
    dialog.showModal();
  });
}

function reveal(title, text, secret) {
  const dialog = byId("dialog");
  dialog.replaceChildren(el("h1", {}, title), el("p", { className: "lead" }, text),
    el("code", { className: "secret" }, secret), el("p", {}, button("Close", () => dialog.close(), "main")));
  dialog.onclose = null;
  dialog.showModal();
}

const pages = {
  clients: { title: "Clients", draw: clients, shown: () => me.role || me.clients.length > 1 },
  requests: { title: "Requests", draw: requests },
  groups: { title: "Groups", draw: groups },
  computers: { title: "Computers", draw: computers },
  dangers: { title: "Dangerous sites", draw: dangers, shown: () => me.role },
  audit: { title: "Audit log", draw: auditLog },
  people: { title: "People", draw: people, shown: () => me.role === "admin" },
};

async function clients() {
  const all = await api("clients");
  const open = (c, page) => () => { pick(c.id); go(page); };
  return [
    el("div", { className: "bar" }, el("h1", {}, "Clients"), can("admin", "") && button("New client", async () => {
      const answer = await ask("New client", "Each client has its own groups, computers, rules, requests and audit log.", [["name", "Name", { maxLength: 100 }]], "Create client");
      if (answer) act(async () => { await api("clients", answer); await loadMe(); }, "Client created.");
    })),
    table(["Client", "Groups", "Computers", "Not seen for a day", "Open requests", ""], all.map((c) => [
      button(c.name, open(c, "groups"), "quiet"), c.groups, c.devices, c.silent, c.requests,
      c.requests > 0 && button("See requests", open(c, "requests")),
    ]), me.role ? "Create a client to start." : "You have no access to any client yet."),
  ];
}

const ROLES = { viewer: "Can look", approver: "Can approve and change rules", admin: "Can do everything" };

// Asks what someone may do. Resolves to null when cancelled.
async function askAccess(title, access, fields, confirm) {
  const roles = (none) => [["", none], ...Object.entries(ROLES)];
  const answer = await ask(title, "The higher of the two counts for each client. Access to all clients includes clients added later.", [...fields,
    ["role", "All clients", { value: access.role ?? "", options: roles("Only the clients below") }],
    ...me.clients.map((c) => [`at ${c.id}`, c.name, { value: access.clients[c.id] ?? "", options: roles("Nothing extra") }])], confirm);
  if (!answer) return null;
  const given = me.clients.map((c) => [c.id, answer[`at ${c.id}`]]).filter(([, role]) => role);
  return { name: answer.name, access: { role: answer.role || null, clients: Object.fromEntries(given) } };
}

async function people() {
  const all = await api("people");
  const at = (person) => `people/${encodeURIComponent(person.name)}`;
  const token = async (work, text) => {
    try {
      const { token } = await work();
      await show();
      reveal("Access token", `${text} Copy it now. It is not shown again.`, token);
    } catch (error) { notify(error.message, "bad"); }
  };
  return [
    el("div", { className: "bar" }, el("h1", {}, "People"), button("Add person", async () => {
      const answer = await askAccess("Add a person", { clients: {} }, [["name", "Name", { maxLength: 100 }]], "Add person");
      if (answer) token(() => api("people", answer), `${answer.name} signs in with this.`);
    })),
    el("p", { className: "lead" }, "Who can sign in here, and for which clients."),
    table(["Person", "All clients", "Single clients", ""], all.map((p) => [
      [p.name, " ", p.disabled && tag("Turned off", "bad")].filter(Boolean), p.role ? ROLES[p.role] : "No",
      Object.entries(p.clients).map(([id, role]) => el("div", {}, clientOf(id)?.name ?? id, el("span", { className: "sub" }, ROLES[role]))),
      p.name === me.name ? "You" : el("div", { className: "actions" },
        button("Change access", async () => {
          const answer = await askAccess(`What may ${p.name} do?`, p, [], "Save");
          if (answer) act(() => api(`${at(p)}/access`, answer.access), "Access changed.");
        }),
        button("New token", async () => {
          if (await ask(`Give ${p.name} a new token?`, "The old one stops working at once.", [], "Make token")) token(() => api(`${at(p)}/token`, {}), "The old one no longer works.");
        }),
        button(p.disabled ? "Turn on" : "Turn off", async () => {
          const text = p.disabled ? "Their access token will work again." : "They are signed out at once and cannot sign in.";
          if (await ask(`Turn ${p.disabled ? "on" : "off"} ${p.name}?`, text, [], p.disabled ? "Turn on" : "Turn off")) act(() => api(`${at(p)}/disable`, { disabled: !p.disabled }), "Saved.");
        })),
    ]), ""),
  ];
}

async function requests() {
  const [pending, decided] = await Promise.all([api(ofClient("requests")), api(ofClient("requests?status=decided"))]);
  const file = (r) => [r.elevate && el("div", {}, tag("Administrator rights", "warn")), el("div", { className: r.elevate ? "exact" : "path" }, r.path),
    r.elevate && el("div", { className: r.elevate.arguments && "exact" }, r.elevate.arguments || "Without arguments"),
    el("span", { className: "sub" }, publisher(r.file.signers) ? `Signed by ${publisher(r.file.signers)}` : "Not signed"),
    el("span", { className: "sub" }, `SHA-256 ${r.file.sha256}`)];
  const who = (r) => [r.hostname, el("span", { className: "sub" }, [r.username, !client && r.client_name, r.group_name].filter(Boolean).join(", "))];
  const decide = (r, approve, done) => async () => {
    const answer = await ask(approve ? "Approve this program?" : "Deny this request?",
      { hash: `Every computer in ${r.group_name} at ${r.client_name} will be able to run this exact file.`,
        publisher: `Every computer in ${r.group_name} at ${r.client_name} will be able to run anything signed by ${publisher(r.file.signers)}.` }[approve]
        ?? (r.elevate ? "Nobody gets administrator rights." : "The program stays unapproved."),
      [["note", "Note (optional)", { required: false, maxLength: 500 }]], approve ? "Approve" : "Deny");
    if (answer) act(() => api(`requests/${r.device_id}/${r.id}/decide`, { approve, note: answer.note }), done);
  };
  // Whoever approves this hands out an administrator's rights, so it says all of it.
  const giveRights = (r) => async () => {
    const answer = await ask("Give administrator rights?",
      [el("div", {}, `${r.username || "Somebody"} (${r.elevate.sid}) will be able to start this file on ${r.hostname} with full administrator rights:`),
        el("div", { className: "exact" }, r.path),
        el("div", {}, publisher(r.file.signers) ? `Signed by ${publisher(r.file.signers)}` : "Not signed"),
        el("div", { className: "path" }, `SHA-256 ${r.file.sha256}`),
        ...(r.elevate.arguments ? [el("div", {}, "Only with exactly these arguments:"), el("div", { className: "exact" }, r.elevate.arguments),
          el("div", { className: "warn" }, "If the arguments name another file, that file can change after you say yes. Whoever can change it may then get administrator rights through this program.")]
          : [el("div", {}, "Only without arguments.")]),
        el("div", {}, "The file must still be allowed to run.")],
      [["approve", "For how long", { value: "day", options: [["day", "24 hours"], ["always", "Until somebody removes the rule"]] }],
        ["children", "It may start other programs with the same rights, as many installers need", { type: "checkbox", required: false }],
        ["note", "Note (optional)", { required: false, maxLength: 500 }]], "Give rights");
    if (answer) act(() => api(`requests/${r.device_id}/${r.id}/decide`, { approve: answer.approve, children: answer.children === "on", note: answer.note }), "Rights given. The computer gets them at its next check-in.");
  };
  return [
    el("h1", {}, "Requests"),
    el("p", { className: "lead" }, "People asking to run a program that the policy does not allow, or to run one with administrator rights."),
    table(["Program", "Asked by", "Reason", "Asked", ""], pending.map((r) => [file(r), who(r), r.reason, date(r.created_at),
      can("approver", r.client_id) && el("div", { className: "actions" },
        r.elevate ? can("admin", r.client_id) && button("Give rights", giveRights(r), "main")
          : button("Approve this file", decide(r, "hash", "Approved. Computers get it at their next check-in."), "main"),
        !r.elevate && publisher(r.file.signers) && button("Approve publisher", decide(r, "publisher", "Publisher approved. Computers get it at their next check-in.")),
        button("Deny", decide(r, null, "Request denied.")))]), "Nothing is waiting for a decision."),
    el("h2", {}, "Decided"),
    table(["Program", "Asked by", "Decision", "Decided"], decided.map((r) => [file(r), who(r),
      [tag(r.status, r.status === "approved" ? "good" : "bad"), el("span", { className: "sub" }, `by ${r.decided_by}`), r.note && el("span", { className: "sub" }, r.note)],
      date(r.decided_at)]), "No decisions yet."),
  ];
}

const MODES = { learning: ["Learning", ""], audit: ["Audit", "warn"], enforce: ["Blocking", "bad"] };
const modeTag = (mode) => MODES[mode] ? tag(...MODES[mode]) : "None yet";

async function groups(id, limit) {
  const all = await api(id ? "groups" : ofClient("groups"));
  const group = all.find((g) => g.id === id);
  // A link can lead to another client than the last one.
  if (group && group.client_id !== client) { pick(group.client_id); drawTop(); }
  if (group && limit === "sites") return sitesPage(group);
  if (group && limit) {
    const [kind, page] = limit.startsWith("storage_") ? ["storage", storagePage] : limit.startsWith("network_") ? ["network", networkPage] : limit.startsWith("elevation_") ? ["elevation", elevationPage] : limit.startsWith("web_") ? ["web", webPage] : limit.startsWith("remote_") ? ["remote", remotePage] : ["fences", fencePage];
    const found = (await api(`groups/${id}/${kind}`)).find((l) => l.id === limit);
    if (found) return page(group, found);
  }
  if (group) return groupPage(group);
  return [
    el("div", { className: "bar" }, el("h1", {}, "Groups"), client && can("admin") && button("New group", async () => {
      const answer = await ask("New group", "Lab groups are for throwaway test computers. Only they can block programs in this version.",
        [["name", "Name", { maxLength: 100 }], ["lab", "Lab group", { type: "checkbox", required: false }]], "Create group");
      if (answer) act(() => api("groups", { client, name: answer.name, lab: answer.lab === "on" }), "Group created.");
    })),
    !client && can("admin") && el("p", { className: "lead" }, "Pick a client above to add a group to it."),
    table(["Group", !client && "Client", "Mode", "Rules", "Computers", "On the latest policy", "Not seen for a day"], all.map((g) => [
      [button(g.name, () => go("groups", g.id), "quiet"), g.lab && tag("Lab")], !client && g.client_name, modeTag(g.mode), g.rules, g.devices, g.up_to_date, g.silent,
    ]), "No groups yet."),
  ];
}

const FILES_SHOWN = 200;
// Which files without a rule are shown, and of which group.
let files = {};
async function groupPage(group) {
  const base = `groups/${group.id}`;
  if (files.group !== group.id) files = { group: group.id, search: "", skip: 0 };
  const [unapproved, rules, fences, storage, network, elevation, web, remote, versions, macros] = await Promise.all([api(`${base}/unapproved?limit=${FILES_SHOWN}&skip=${files.skip}&search=${encodeURIComponent(files.search)}`), api(`${base}/rules`), api(`${base}/fences`), api(`${base}/storage`), api(`${base}/network`), api(`${base}/elevation`), api(`${base}/web`), api(`${base}/remote`), api(`${base}/versions`), api(`${base}/macros-refused`)]);
  const allow = (matches, note) => ({ action: "allow", note, ...matches });
  const hashRule = (f) => allow({ kind: "hash", sha256: f.sha256 }, f.path.slice(0, 500));
  const findFiles = (search, limit) => api(`${base}/unapproved?limit=${limit}&search=${encodeURIComponent(search)}`);
  // The names that the server takes in a rule by publisher and name.
  const namesProgram = (f) => f.signers.length > 0 && f.name.length >= 3 && !/[*\\/]|^\s/.test(f.name);
  const approveAll = async () => {
    try {
      const open = (await findFiles(files.search, 10000)).files.filter((f) => !f.denied);
      const many = open.length === 1 ? "one file" : `${open.length.toLocaleString()} files`;
      if (!open.length) return notify("There is nothing to approve.");
      if (!await ask(`Approve ${many}${files.search ? ` found with “${files.search}”` : ""}?`, "This includes the ones on other pages. Do this only for a baseline you trust. Each file gets its own rule.", [], "Approve all")) return;
      act(async () => {
        for (let at = 0; at < open.length; at += 1000) await api(`${base}/rules`, { rules: open.slice(at, at + 1000).map(hashRule) });
      }, `Approved ${many}.`);
    } catch (error) { notify(error.message, "bad"); }
  };
  const approveProgram = (f) => async () => {
    try {
      const path = `${base}/unapproved/${f.sha256}/program`;
      const now = await api(path);
      if (!await ask(`Approve ${now.name} from ${now.publisher}?`, [
        el("p", {}, `This allows every file that ${now.publisher} signed and recorded as ${now.name}, also older and later versions. Now that is ${now.more ? "at least " : ""}${now.files === 1 ? "one file" : `${now.files.toLocaleString()} files`} in this list:`),
        ...now.paths.map((path) => el("p", { className: "path" }, path)),
        now.files > now.paths.length && el("p", {}, `and ${(now.files - now.paths.length).toLocaleString()} more.`),
        el("p", {}, "Update the agents first. A very old agent refuses a policy with such a rule and keeps the one it has."),
      ], [], "Approve program")) return;
      act(() => api(path, {}), "Program approved.");
    } catch (error) { notify(error.message, "bad"); }
  };
  const turnTo = (skip) => () => { files.skip = skip; show(); };
  const setMode = (mode, text) => async () => {
    if (typeof text === "function") text = await text();
    if (await ask(`Switch to ${MODES[mode][0].toLowerCase()}?`, text, [], "Switch")) act(() => api(`${base}/mode`, { mode }), "Mode changed.");
  };
  const describe = (rule) => rule.kind === "name"
    ? [`Any program recorded as ${rule.name}`, rule.note && el("span", { className: "sub" }, rule.note)]
    : rule.kind === "hash"
    ? [el("span", { className: "path" }, rule.note || "One file"), el("span", { className: "sub" }, `SHA-256 ${rule.sha256}`)]
    : [rule.kind === "program" ? `${rule.name} signed by ${rule.signer.publisher}` : `Anything signed by ${rule.signer.publisher}`, rule.note && el("span", { className: "sub" }, rule.note), el("span", { className: "sub" }, `Issuer ${rule.signer.issuer_tbs}`)];
  return [
    button("All groups", () => go("groups"), "quiet"),
    el("div", { className: "bar" }, el("h1", {}, group.name), modeTag(group.mode), group.lab && tag("Lab"), group.protect && tag("Tamper protection", "good"), group.macros_off && (group.mode === "enforce" ? tag("Office macros off", "good") : tag("Office macros off, except on Business plans")), `Policy version ${group.current_version}`),
    can("admin") && el("div", { className: "bar" },
      group.mode !== "learning" && button("Switch to learning", setMode("learning", "Computers record new programs and block nothing.")),
      group.mode !== "audit" && button("Switch to audit", setMode("audit", "Computers record what would have been blocked and block nothing.")),
      group.lab && group.mode !== "enforce" && button("Switch to blocking", setMode("enforce", async () => `Computers will block everything without a rule. ${(await findFiles("", 1)).total.toLocaleString()} files seen in this group have no rule yet.`)),
      group.lab && button(group.protect ? "Turn off tamper protection" : "Turn on tamper protection", async () => {
        const text = group.protect ? "Administrators of these computers will be able to stop or remove the agent again."
          : "Administrators of these computers will need an unlock code to stop, change or remove the agent.";
        if (await ask(group.protect ? "Turn off tamper protection?" : "Turn on tamper protection?", text, [], group.protect ? "Turn off" : "Turn on")) act(() => api(`${base}/protect`, { protect: !group.protect }), "Tamper protection changed.");
      }),
      group.lab && button(group.macros_off ? "Leave Office macros alone" : "Turn off Office macros", async () => {
        const text = group.macros_off ? "Office on these computers goes back to its settings from before."
          : "Word, Excel and the other Office programs will run no macros at all, not even signed ones. It counts when a program starts, so open ones have to be closed. Access and add-ins with macros may stop working. On Microsoft 365 Business plans it only works while this group blocks programs, and it was not tested with Office itself yet. Other programs with Visual Basic macros lose them too then.";
        if (await ask(group.macros_off ? "Leave Office macros alone?" : "Turn off Office macros?", text, [], group.macros_off ? "Leave alone" : "Turn off")) act(() => api(`${base}/macros`, { off: !group.macros_off }), "Office macros changed.");
      }),
      button("New enrollment token", async () => {
        const answer = await ask("New enrollment token", "Computers use it once each to join this group.",
          [["uses", "How many computers", { type: "number", min: 1, max: 100000, value: 1 }], ["hours", "Expires after how many hours", { type: "number", min: 1, max: 720, value: 24 }]], "Create token");
        if (!answer) return;
        try {
          const { token } = await api(`${base}/tokens`, { uses: Number(answer.uses), hours: Number(answer.hours) });
          reveal("Enrollment token", "Copy it now. It is not shown again.", token);
        } catch (error) { notify(error.message, "bad"); }
      })),
    macros.times > 0 && el("p", { className: "lead" }, `Office macros were refused ${macros.times === 1 ? "once" : `${macros.times} times`} on ${macros.devices === 1 ? "one computer" : `${macros.devices} computers`}, last on ${date(macros.last_seen)}.`),
    el("h2", {}, "Programs without a rule"),
    unapproved.kept_days > 0 && el("p", { className: "lead" }, `Files that a computer has not reported for ${unapproved.kept_days.toLocaleString()} days are left out until they run again. Think of programs that run once a year before you switch to blocking.`),
    el("form", { className: "bar", onsubmit: (event) => { event.preventDefault(); files.search = new FormData(event.target).get("q").trim(); files.skip = 0; show(); } },
      el("input", { name: "q", value: files.search, placeholder: "Path, name, publisher or hash", ariaLabel: "Path, name, publisher or hash" }), el("button", {}, "Search"),
      can("approver") && unapproved.total > 1 && button(files.search ? "Approve all found" : "Approve all", approveAll)),
    table(["Program", "Computers", "Times run", "Last run", ""], unapproved.files.map((f) => [
      [el("span", { className: "path" }, f.path), f.name && el("span", { className: "sub" }, `Recorded as ${f.name}`), el("span", { className: "sub" }, publisher(f.signers) ? `Signed by ${publisher(f.signers)}` : "Not signed"), el("span", { className: "sub" }, `SHA-256 ${f.sha256}`)],
      f.devices, f.runs, date(f.last_seen),
      f.denied ? tag("Refused by a rule", "bad") : can("approver") && el("div", { className: "actions" },
        button("Approve file", () => act(() => api(`${base}/rules`, { rules: [hashRule(f)] }), "File approved.")),
        namesProgram(f) && button("Approve program", approveProgram(f)),
        publisher(f.signers) && button("Approve publisher", () => act(() => api(`${base}/rules`, { rules: [allow({ kind: "publisher", signer: f.signers[0] }, "")] }), "Publisher approved."))),
    ]), files.search ? "Nothing found." : "Every program seen in this group has a rule."),
    (files.skip > 0 || unapproved.total > FILES_SHOWN) && el("div", { className: "bar" },
      `${(files.skip + 1).toLocaleString()} to ${(files.skip + unapproved.files.length).toLocaleString()} of ${unapproved.total.toLocaleString()}${unapproved.more ? " or more" : ""}, most common first`,
      files.skip > 0 && button("Previous", turnTo(Math.max(0, files.skip - FILES_SHOWN))),
      files.skip + FILES_SHOWN < unapproved.total && button("Next", turnTo(files.skip + FILES_SHOWN))),
    el("div", { className: "bar" }, el("h2", {}, "Rules"), can("approver") && button("Add Windows rules", () => addWindowsRules(base, rules))),
    table(["Rule", "Effect", "Added", ""], rules.map((r) => [describe(r.body), tag(r.body.action === "allow" ? "Allow" : "Deny", r.body.action === "allow" ? "good" : "bad"),
      [date(r.created_at), el("span", { className: "sub" }, `by ${r.created_by}`)],
      can("approver") && button("Remove", () => act(() => api(`rules/${r.id}/revoke`, {}), "Rule removed."))]), "No rules yet. Everything counts as unapproved."),
    el("div", { className: "bar" }, el("h2", {}, "Fences"), can("approver") && button("New fence", () => editFence(base))),
    table(["Fence", "Limits", "Effect", ""], fences.map((f) => [
      [button(f.body.name, () => go("groups", `${group.id}/${f.id}`), "quiet"), el("span", { className: "sub" }, `${f.body.programs.map(programText).join(", ")}${f.body.children ? ", and what they start" : ""}`)],
      Object.keys(LIMITS).filter((kind) => f.body[kind]).map((kind) => describeLimit(kind, f.body[kind])),
      effectTag(f.body, group),
      can("approver") && el("div", { className: "actions" }, button("Change", () => editFence(base, f)),
        button("Remove", async () => {
          if (await ask(`Remove the fence ${f.body.name}?`, "The programs inside it will be able to do anything that an approved program can.", [], "Remove")) act(() => api(`fences/${f.id}/revoke`, {}), "Fence removed.");
        })),
    ]), "No fences. Approved programs can do anything."),
    el("div", { className: "bar" }, el("h2", {}, "USB drives and network shares"), can("approver") && button("New storage rule", () => editStorage(base))),
    table(["Rule", "What it refuses", "Effect", ""], storage.map((r) => [
      button(r.body.name, () => go("groups", `${group.id}/${r.id}`), "quiet"), describeStorage(r.body), effectTag(r.body, group),
      can("approver") && el("div", { className: "actions" }, button("Change", () => editStorage(base, r)),
        button("Remove", async () => {
          if (await ask(`Remove the storage rule ${r.body.name}?`, "What it refuses will be possible again, unless another rule refuses it too.", [], "Remove")) act(() => api(`storage/${r.id}/revoke`, {}), "Storage rule removed.");
        })),
    ]), "No storage rules. Programs can use every USB drive and network share."),
    el("div", { className: "bar" }, el("h2", {}, "Network"), can("approver") && button("New network rule", () => editNetwork(base))),
    table(["Rule", "What it refuses", "Effect", ""], network.map((r) => [
      button(r.body.name, () => go("groups", `${group.id}/${r.id}`), "quiet"), describeNetwork(r.body), effectTag(r.body, group),
      can("approver") && el("div", { className: "actions" }, button("Change", () => editNetwork(base, r)),
        button("Remove", async () => {
          if (await ask(`Remove the network rule ${r.body.name}?`, "What it refuses will be possible again, unless another rule or a fence refuses it too.", [], "Remove")) act(() => api(`network/${r.id}/revoke`, {}), "Network rule removed.");
        })),
    ]), "No network rules. These computers can talk to every other computer."),
    el("div", { className: "bar" }, el("h2", {}, "Administrator rights"), group.lab && can("admin") && button("New elevation rule", () => editElevation(base))),
    table(["Rule", "Program", "For", ""], elevation.map((r) => [
      button(r.body.name, () => go("groups", `${group.id}/${r.id}`), "quiet"), describeElevation(r.body), r.body.people.join(", ") || "Everyone",
      el("div", { className: "actions" }, can("admin") && button("Change", () => editElevation(base, r)),
        can("approver") && button("Remove", async () => {
          if (await ask(`Remove the elevation rule ${r.body.name}?`, "People will need an administrator's password for this program again. Copies that are running now keep their rights until they are closed.", [], "Remove")) act(() => api(`elevation/${r.id}/revoke`, {}), "Elevation rule removed.");
        })),
    ]), group.lab ? "No elevation rules. Nobody gets administrator rights through this platform." : "In this version only lab groups can have elevation rules."),
    el("div", { className: "bar" }, el("h2", {}, "Websites"), can("approver") && button("New web rule", () => editWeb(base)), web.length > 0 && button("Visited sites", () => go("groups", `${group.id}/sites`))),
    table(["Rule", "What it is about", "Effect", ""], web.map((r) => [
      button(r.body.name, () => go("groups", `${group.id}/${r.id}`), "quiet"), describeWeb(r.body),
      r.body.action === "allow" ? tag("Allows") : effectTag(r.body, group),
      can("approver") && el("div", { className: "actions" }, button("Change", () => editWeb(base, r)),
        button("Remove", async () => {
          const text = r.body.action === "allow" ? "Rules that block these sites will count for them again." : "What it blocks will be open again, unless another rule blocks it too.";
          if (await ask(`Remove the web rule ${r.body.name}?`, text, [], "Remove")) act(() => api(`web/${r.id}/revoke`, {}), "Web rule removed.");
        })),
    ]), "No web rules. People can visit every site, and nobody records which."),
    el("div", { className: "bar" }, el("h2", {}, "Access without a VPN"), group.lab && can("admin") && button("New remote access rule", () => editRemote(group, base))),
    table(["Rule", "What it leads to", "For", "Gateway", ""], remote.map((r) => [
      button(r.body.name, () => go("groups", `${group.id}/${r.id}`), "quiet"), [el("span", { className: "path" }, r.body.host), el("span", { className: "sub" }, `Port ${r.body.ports.join(", ")}`)],
      r.body.people.join(", ") || "Everyone", [r.gateway ?? r.body.gateway, " ", r.ready ? tag("Ready", "good") : tag("Not there", "warn")],
      el("div", { className: "actions" }, can("admin") && button("Change", () => editRemote(group, base, r)),
        can("approver") && button("Remove", async () => {
          if (await ask(`Remove the remote access rule ${r.body.name}?`, "New connections stop at once, and open ones within about a minute.", [], "Remove")) act(() => api(`remote/${r.id}/revoke`, {}), "Remote access rule removed.");
        })),
    ]), group.lab ? "No remote access rules. Computers reach only what their own network lets them." : "In this version only lab groups can have remote access rules."),
    el("h2", {}, "Policy versions"),
    table(["Version", "Change", "Published", ""], versions.map((v, i) => [v.version, v.reason, [date(v.created_at), el("span", { className: "sub" }, `by ${v.created_by}`)],
      i > 0 && can("admin") && button("Go back to this", async () => {
        if (await ask(`Go back to version ${v.version}?`, "Its rules are published again as a new version. This never makes the group stricter. Elevation rules and remote access rules that were removed or changed since then do not come back.", [], "Go back")) act(() => api(`${base}/rollback`, { version: v.version }), "Rolled back.");
      })]), ""),
  ];
}

// Offers the ready-made rules that the group does not have yet.
async function addWindowsRules(base, rules) {
  const same = (a, b) => a.action === b.action && a.kind === b.kind && (a.kind === "name" ? a.name.toLowerCase() === b.name.toLowerCase()
    : a.kind === "hash" ? a.sha256 === b.sha256
      : a.signer.publisher === b.signer.publisher && a.signer.issuer_tbs === b.signer.issuer_tbs && a.name?.toLowerCase() === b.name?.toLowerCase());
  let missing;
  try {
    missing = (await api("rules/windows")).filter((rule) => !rules.some((known) => same(rule, known.body)));
  } catch (error) { return notify(error.message, "bad"); }
  if (!missing.length) return notify("This group has all the Windows rules.", "good");
  // One box for each reason. The rules can be removed one by one later.
  const groups = Object.values(Object.groupBy(missing, (rule) => rule.action + rule.note));
  const label = (group) => {
    const names = [...new Set(group.map((rule) => rule.kind === "name" ? rule.name : `${rule.kind === "program" ? rule.name : "files"} signed by ${rule.signer.publisher}`))];
    return el("span", {}, `${group[0].action === "allow" ? "Allow" : "Refuse"} ${names.join(", ")}`, el("span", { className: "sub" }, group[0].note));
  };
  const answer = await ask("Add Windows rules",
    "These allow Windows itself and refuse tools that can run other code. Leave out what your people need.",
    groups.map((group, at) => [String(at), label(group), { type: "checkbox", required: false, checked: true }]), "Add rules");
  const chosen = answer && groups.filter((_, at) => answer[at]).flat();
  if (chosen?.length) act(() => api(`${base}/rules`, { rules: chosen }), "Rules added. Computers get them at their next check-in.");
}

const effectTag = (limit, group) => limit.watch ? tag("Only watches", "warn")
  : group.mode === "enforce" ? tag("Refuses", "good") : tag("Watches until blocking is on", "warn");

// ---- fences ----

const LIMITS = {
  start: ["Programs it may start", "Recorded names such as cmd.exe, or SHA-256 hashes"],
  read: ["Files it may read", "Such as C:\\Data or *.pdf"],
  write: ["Files it may change", "Such as C:\\Users\\*\\Documents"],
  registry: ["Registry keys it may change", "Such as HKCU\\Software\\Vendor"],
  network: ["Addresses it may connect to", "Such as 10.0.0.0/8 or 10.1.2.3:443. Network shares count too"],
};
const DEEDS = { start: "Started", read: "Read", write: "Changed", registry: "Changed the registry key", network: "Connected to", control: "Asked for control over" };

const lines = (text) => text.split("\n").map((line) => line.trim()).filter(Boolean);
// A program with a signer has no short form, so it is shown as it is stored.
const programText = (p) => Object.keys(p).length === 1 && (p.name || p.sha256) || JSON.stringify(p);
const parseProgram = (line) => line.startsWith("{") ? JSON.parse(line)
  : /^[0-9a-f]{64}$/i.test(line) ? { sha256: line.toLowerCase() } : { name: line };

function describeLimit(kind, limit) {
  const [how, items] = Object.entries(limit)[0];
  const text = items.map((item) => kind === "start" ? programText(item) : item).join(", ");
  return el("span", { className: "sub" }, `${LIMITS[kind][0]}: ${how === "only" ? (text ? `only ${text}` : "none") : `all but ${text}`}`);
}

async function editFence(base, old) {
  const body = old?.body ?? { name: "", programs: [], watch: true, children: true };
  const box = (name, text) => [name, text, { type: "checkbox", required: false, checked: body[name] }];
  const answer = await ask(old ? "Change the fence" : "New fence",
    "A fence limits what approved programs may do. Let it only watch at first, and see what it would refuse. One item per line; a star stands for anything.",
    [["name", "Name", { maxLength: 100, value: body.name }],
      ["programs", "Programs inside the fence, by recorded name (such as WINWORD.EXE) or SHA-256", { rows: 2, value: body.programs.map(programText).join("\n") }],
      ...Object.entries(LIMITS).flatMap(([kind, [title, hint]]) => {
        const [how, items] = Object.entries(body[kind] ?? { none: [] })[0];
        return [[`${kind}-how`, title, { value: how, options: [["none", "No limit"], ["only", "Only these"], ["except", "All but these"]] }],
          [kind, hint, { rows: 2, required: false, value: items.map((item) => kind === "start" ? programText(item) : item).join("\n") }]];
      }),
      box("children", "Also hold everything these programs start"),
      box("watch", "Only watch, refuse nothing")], old ? "Save changes" : "Add fence");
  if (!answer) return;
  act(async () => {
    const fence = { name: answer.name, programs: lines(answer.programs).map(parseProgram), children: answer.children === "on", watch: answer.watch === "on" };
    for (const kind of Object.keys(LIMITS)) {
      const how = answer[`${kind}-how`];
      if (how !== "none") fence[kind] = { [how]: lines(answer[kind]).map((line) => kind === "start" ? parseProgram(line) : line) };
    }
    await api(`${base}/fences`, { fence, replaces: old?.id });
  }, "Fence saved. Computers get it at their next check-in.");
}

async function fencePage(group, fence) {
  const events = await api(`fences/${fence.id}/events`);
  return [
    button(group.name, () => go("groups", group.id), "quiet"),
    el("h1", {}, fence.body.name),
    el("p", { className: "lead" }, "What programs inside this fence did that it does not allow. Things that a later change allows are left out."),
    table(["What", "By", "Result", "Computers", "Times", "Last"], events.map((e) => [
      [`${DEEDS[e.deed] ?? e.deed} `, el("span", { className: "path" }, e.target), e.started?.name && el("span", { className: "sub" }, `Recorded name ${e.started.name}`)],
      el("span", { className: "path" }, e.program), e.blocked ? tag("Refused", "bad") : tag("Only recorded", "warn"), e.devices, e.count, date(e.last_seen)]),
    "Nothing so far."),
  ];
}

// ---- storage rules ----

const PLACES = { drives: "USB drives", shares: "network shares" };
const REFUSES = { changes: "Changing files", everything: "Reading and changing files" };
const PARTS = { drives: "drive", shares: "share" };

// One exception as a line of text, such as "drive 4C53 + person CORP\\Backup".
const exceptionText = (on, e) => [e.place && `${PARTS[on]} ${e.place}`, e.person && `person ${e.person}`,
  e.program && `program ${programText(e.program)}`].filter(Boolean).join(" + ");

function parseException(on, line) {
  const exception = {};
  for (const part of line.split(" + ")) {
    const [, word, value] = part.trim().match(/^(\S+)\s+(.+)$/) ?? [];
    const key = { [PARTS[on]]: "place", person: "person", program: "program" }[word?.toLowerCase()];
    if (!key || key in exception) throw new Error(`"${line}" is not an exception. Start each part with ${PARTS[on]}, person or program, and put " + " between parts.`);
    exception[key] = key === "program" ? parseProgram(value) : value;
  }
  return exception;
}

function describeStorage(rule) {
  const sub = (text) => el("span", { className: "sub" }, text);
  return [`${REFUSES[rule.refuse]} on ${rule.places.length ? `these ${PLACES[rule.on]}` : `all ${PLACES[rule.on]}`}`,
    rule.places.length > 0 && sub(rule.places.join(", ")),
    rule.people.length > 0 && sub(`Only for ${rule.people.join(", ")}`),
    rule.except.length > 0 && sub(`Except ${rule.except.map((e) => exceptionText(rule.on, e)).join("; ")}`)];
}

async function editStorage(base, old) {
  const body = old?.body ?? { name: "", on: "drives", refuse: "changes", places: [], people: [], except: [], watch: true };
  const answer = await ask(old ? "Change the storage rule" : "New storage rule",
    "A storage rule refuses the use of files on USB drives or network shares. Let it only watch at first, and see what it would refuse. One item per line.",
    [["name", "Name", { maxLength: 100, value: body.name }],
      ["on", "It is about", { value: body.on, options: [["drives", "USB drives, memory cards and discs"], ["shares", "Network shares"]] }],
      ["refuse", "It refuses", { value: body.refuse, options: Object.entries(REFUSES) }],
      ["places", "Only these drives, by serial number, or these shares, such as \\\\server\\share. Empty means all", { rows: 2, required: false, value: body.places.join("\n") }],
      ["people", "Only these users and groups, such as CORP\\Interns. Empty means everyone", { rows: 2, required: false, value: body.people.join("\n") }],
      ["except", "Exceptions, such as: drive 4C530001 + person CORP\\Backup + program robocopy.exe. All parts of a line must match. For shares, write share \\\\server\\share", { rows: 3, required: false, value: body.except.map((e) => exceptionText(body.on, e)).join("\n") }],
      ["watch", "Only watch, refuse nothing", { type: "checkbox", required: false, checked: body.watch }]], old ? "Save changes" : "Add rule");
  if (!answer) return;
  act(async () => {
    const rule = { name: answer.name, on: answer.on, refuse: answer.refuse, places: lines(answer.places), people: lines(answer.people),
      except: lines(answer.except).map((line) => parseException(answer.on, line)), watch: answer.watch === "on" };
    await api(`${base}/storage`, { rule, replaces: old?.id });
  }, "Storage rule saved. Computers get it at their next check-in.");
}

// Adds an exception for one drive to the rule.
async function allowDrive(group, rule, drive) {
  if (!await ask("Allow this drive?", `The rule ${rule.body.name} will leave alone every drive with the serial number ${drive.serial}. Cheap drives can share a number, and a number can be copied.`, [], "Allow drive")) return;
  act(async () => {
    const { id } = await api(`groups/${group.id}/storage`, { rule: { ...rule.body, except: [...rule.body.except, { place: drive.serial }] }, replaces: rule.id });
    history.replaceState(null, "", `#groups/${group.id}/${id}`);
  }, "Drive allowed. Computers get it at their next check-in.");
}

async function storagePage(group, rule) {
  const events = await api(`storage/${rule.id}/events`);
  return [
    button(group.name, () => go("groups", group.id), "quiet"),
    el("h1", {}, rule.body.name),
    el("p", { className: "lead" }, "What this rule refused, or would have refused. Things that a later change allows are left out, unless they depend on who is in a group."),
    table(["What", "By", "Result", "Computers", "Times", "Last", ""], events.map((e) => [
      [`${DEEDS[e.access]} `, el("span", { className: "path" }, e.target),
        e.drive && el("span", { className: "sub" }, `${e.drive.name || "Unnamed drive"}, ${e.drive.serial ? `serial number ${e.drive.serial}` : "no serial number"}`)],
      [e.person || "Unknown user", el("span", { className: "sub" }, e.program)],
      e.blocked ? tag("Refused", "bad") : tag("Only recorded", "warn"), e.devices, e.count, date(e.last_seen),
      can("approver") && e.drive?.serial && button("Allow drive", () => allowDrive(group, rule, e.drive))]),
    "Nothing so far."),
  ];
}

// ---- network rules ----

const DIRECTIONS = { out: "Connections to other computers", in: "Connections from other computers" };

// One exception as a line of text, such as "address 10.0.0.0/8 + program Teams.exe".
const connectionText = (e) => [e.target && `address ${e.target}`, e.program && `program ${programText(e.program)}`].filter(Boolean).join(" + ");

function parseConnection(line) {
  const exception = {};
  for (const part of line.split(" + ")) {
    const [, word, value] = part.trim().match(/^(\S+)\s+(.+)$/) ?? [];
    const key = { address: "target", program: "program" }[word?.toLowerCase()];
    if (!key || key in exception) throw new Error(`"${line}" is not an exception. Start each part with address or program, and put " + " between parts.`);
    exception[key] = key === "program" ? parseProgram(value) : value;
  }
  return exception;
}

function describeNetwork(rule) {
  const sub = (text) => el("span", { className: "sub" }, text);
  return [rule.targets.length ? DIRECTIONS[rule.direction] : `All ${DIRECTIONS[rule.direction].toLowerCase()}`,
    rule.targets.length > 0 && sub(`Only ${rule.targets.join(", ")}`),
    rule.except.length > 0 && sub(`Except ${rule.except.map(connectionText).join("; ")}`)];
}

async function editNetwork(base, old) {
  const body = old?.body ?? { name: "", direction: "in", targets: [], except: [], watch: true };
  const answer = await ask(old ? "Change the network rule" : "New network rule",
    "A network rule refuses connections, whatever the program. Let it only watch at first, and see what it would refuse. One item per line. For connections to other computers the port is theirs, and for connections from them it is the port on this side.",
    [["name", "Name", { maxLength: 100, value: body.name }],
      ["direction", "It refuses", { value: body.direction, options: Object.entries(DIRECTIONS) }],
      ["targets", "Only these addresses of the other computer, such as 10.0.0.0/8, 10.1.2.3:443 or *:3389. Empty means all", { rows: 3, required: false, value: body.targets.join("\n") }],
      ["except", "Exceptions, such as: address 10.0.0.0/8:443 + program Teams.exe. All parts of a line must match", { rows: 3, required: false, value: body.except.map(connectionText).join("\n") }],
      ["watch", "Only watch, refuse nothing", { type: "checkbox", required: false, checked: body.watch }]], old ? "Save changes" : "Add rule");
  if (!answer) return;
  act(async () => {
    const rule = { name: answer.name, direction: answer.direction, targets: lines(answer.targets), except: lines(answer.except).map(parseConnection), watch: answer.watch === "on" };
    await api(`${base}/network`, { rule, replaces: old?.id });
  }, "Network rule saved. Computers get it at their next check-in.");
}

async function networkPage(group, rule) {
  const events = await api(`network/${rule.id}/events`);
  return [
    button(group.name, () => go("groups", group.id), "quiet"),
    el("h1", {}, rule.body.name),
    el("p", { className: "lead" }, "What this rule refused, or would have refused. Things that a later change allows are left out."),
    table(["What", "Program here", "Result", "Computers", "Times", "Last"], events.map((e) => [
      [`${e.direction === "in" ? "Connection from" : "Connection to"} `, el("span", { className: "path" }, e.address), el("span", { className: "sub" }, e.direction === "in" ? `To port ${e.port} here` : `Port ${e.port}`)],
      el("span", { className: "path" }, e.program), e.blocked ? tag("Refused", "bad") : tag("Only recorded", "warn"), e.devices, e.count, date(e.last_seen)]),
    "Nothing so far."),
  ];
}

// ---- remote access rules ----

async function editRemote(group, base, old) {
  const body = old?.body ?? { name: "", host: "", ports: [], people: [] };
  const answer = await ask(old ? "Change the remote access rule" : "New remote access rule",
    "Computers in this group can then reach one service inside the network from anywhere. Another computer of the client, the gateway, makes the last step to it. Saving a change ends the connections that are open now.",
    [["name", "Name", { maxLength: 100, value: body.name }],
      ["host", "The name that people use for it, such as files.corp.example", { maxLength: 253, value: body.host }],
      ["address", "Its address, if the gateway cannot find it by that name", { required: false, value: body.address ?? "" }],
      ["ports", "TCP ports, such as 443, 3389", { value: body.ports.join(", ") }],
      ["gateway", "Gateway: the name or ID of a lab computer that can reach it", { value: body.gateway ?? "" }],
      ["people", "Only these users and groups, such as CORP\\Engineers, one per line. Empty means everyone", { rows: 2, required: false, value: body.people.join("\n") }]], old ? "Save changes" : "Add rule");
  if (!answer) return;
  act(async () => {
    const wanted = answer.gateway.trim();
    let gateway = wanted;
    if (wanted !== body.gateway && !wanted.startsWith("dev_")) {
      const all = await api(`devices?client=${encodeURIComponent(group.client_id)}&search=${encodeURIComponent(wanted)}`);
      const found = all.filter((d) => !d.revoked_at && d.hostname.toLowerCase() === wanted.toLowerCase());
      if (!found.length) throw new Error(`There is no computer called ${wanted}.`);
      if (found.length > 1) throw new Error(`Several computers are called ${wanted}. Use the ID from the Computers page.`);
      gateway = found[0].id;
    }
    const rule = { name: answer.name, host: answer.host.trim().toLowerCase(), ports: answer.ports.split(/[\s,]+/).filter(Boolean).map(Number), gateway, people: lines(answer.people) };
    if (answer.address.trim()) rule.address = answer.address.trim();
    await api(`${base}/remote`, { rule, replaces: old?.id });
  }, "Remote access rule saved. Computers get it at their next check-in.");
}

const size = (bytes) => bytes < 1e6 ? `${Math.ceil(bytes / 1e3)} KB` : `${(bytes / 1e6).toFixed(1)} MB`;

async function remotePage(group, rule) {
  const events = await api(`remote/${rule.id}/events`);
  const state = (e) => e.refused ? [tag("Refused", "bad"), el("span", { className: "sub" }, e.refused)]
    : !e.opened_at ? tag("Not made") : e.ended_at ? ["Until ", date(e.ended_at)] : e.lost ? tag("Lost sight of", "warn") : tag("Open", "good");
  return [
    button(group.name, () => go("groups", group.id), "quiet"),
    el("h1", {}, rule.body.name),
    el("p", { className: "lead" }, `Who connected to ${rule.body.host} in the last year. The newest 1,000 are shown.`),
    table(["Who", "Computer", "Port", "Asked", "Connection", "Sent and received"], events.map((e) => [
      [e.person || e.sid || "Not known", e.program && el("span", { className: "sub" }, e.program)], e.hostname, String(e.port), date(e.asked_at), state(e),
      e.opened_at ? `${size(e.sent)}, ${size(e.received)}` : ""]),
    "Nobody so far."),
  ];
}

// ---- elevation rules ----

function describeElevation(rule) {
  const sub = (text) => el("span", { className: "sub" }, text);
  const { name, sha256, signer } = rule.program;
  return [name || "One file", signer && sub(`Signed by ${signer.publisher}`), sha256 && sub(`SHA-256 ${sha256}`),
    ...(rule.arguments ? [sub("Only with:"), el("div", { className: "exact" }, rule.arguments)] : [sub(rule.arguments === undefined ? "With any arguments" : "Only without arguments")]),
    rule.children && sub("May start other programs with the same rights"), rule.ask_reason && sub("Asks for a reason"),
    rule.computer && sub("Only on the computer that asked for it"),
    rule.until && sub(new Date(rule.until) > new Date() ? `Until ${date(rule.until)}` : `Ended ${date(rule.until)}`)];
}

async function editElevation(base, old) {
  const body = old?.body ?? { name: "", program: null, people: [], children: false, ask_reason: true };
  const answer = await ask(old ? "Change the elevation rule" : "New elevation rule",
    "People can start this one program with full administrator rights, without an administrator's password. A program that opens other files or runs commands hands those rights on, so keep each rule narrow.",
    [["name", "Name", { maxLength: 100, value: body.name }],
      ["program", "Program, by SHA-256. Or its publisher and recorded name, written as {\"name\": \"setup.exe\", \"signer\": {\"issuer_tbs\": \"...\", \"publisher\": \"...\"}}", { rows: 2, value: body.program ? programText(body.program) : "" }],
      ["fixed", "Only allow the arguments below", { type: "checkbox", required: false, checked: body.arguments !== undefined }],
      ["arguments", "Arguments, exactly as written. Empty means none", { required: false, value: body.arguments ?? "" }],
      ["people", "Only these users and groups, such as CORP\\Engineers, one per line. Empty means everyone", { rows: 2, required: false, value: body.people.join("\n") }],
      ["children", "It may start other programs with the same rights, as many installers need", { type: "checkbox", required: false, checked: body.children }],
      ["ask_reason", "Ask people why they need it", { type: "checkbox", required: false, checked: body.ask_reason }]], old ? "Save changes" : "Add rule");
  if (!answer) return;
  act(async () => {
    const rule = { name: answer.name, program: parseProgram(answer.program.trim()), people: lines(answer.people), children: answer.children === "on", ask_reason: answer.ask_reason === "on" };
    if (answer.fixed === "on") rule.arguments = answer.arguments;
    // The form does not show these, and leaving them out would widen the rule.
    if (body.computer) rule.computer = body.computer;
    if (body.until) rule.until = body.until;
    await api(`${base}/elevation`, { rule, replaces: old?.id });
  }, "Elevation rule saved. Computers get it at their next check-in.");
}

async function elevationPage(group, rule) {
  const events = await api(`elevation/${rule.id}/events`);
  return [
    button(group.name, () => go("groups", group.id), "quiet"),
    el("h1", {}, rule.body.name),
    el("p", { className: "lead" }, "Who started this program with administrator rights in the last year."),
    table(["Program", "By", "Reason", "Computer", "When"], events.map((e) => [
      [el("span", { className: "path" }, e.program), e.arguments && el("span", { className: "sub" }, `With: ${e.arguments}`)],
      e.person || e.sid, e.reason || "None asked for", e.hostname, date(e.at)]),
    "Nobody so far."),
  ];
}

// ---- web rules ----

const categoryName = (id) => id === "ai" ? "AI" : (id[0].toUpperCase() + id.slice(1)).replaceAll("_", " ");

function describeWeb(rule) {
  const sub = (text) => el("span", { className: "sub" }, text);
  const kinds = [...rule.categories.map(categoryName), rule.unsorted && "Unsorted sites"].filter(Boolean);
  const sites = rule.sites.map((site) => site === "*" ? "every site" : site);
  return [rule.action === "allow" ? "Allows" : "Blocks", kinds.length > 0 && sub(kinds.join(", ")),
    sites.length > 0 && sub(sites.slice(0, 20).join(", ") + (sites.length > 20 ? ` and ${sites.length - 20} more` : "")),
    rule.people.length > 0 && sub(`Only for ${rule.people.join(", ")}`),
    rule.quiet && sub("Without a message to people"), rule.note && sub(`Tells people: ${rule.note}`)];
}

async function editWeb(base, old, sites = []) {
  const body = old?.body ?? { name: sites.join(", "), action: "deny", sites, categories: [], unsorted: false, people: [], watch: true };
  let categories;
  try { categories = await api("web/categories"); } catch (error) { return notify(error.message, "bad"); }
  const answer = await ask(old ? "Change the web rule" : "New web rule",
    "A rule for a site always wins over a rule for a category. Between equals, blocking wins. Sites are sorted into categories by AI from their name alone, so some will be wrong. Only dangerous sites come from downloaded lists, which can be wrong too. Let a rule only watch at first, and see what it would block.",
    [["name", "Name", { maxLength: 100, value: body.name }],
      ["action", "It", { value: body.action, options: [["deny", "Blocks these sites"], ["allow", "Allows these sites, even if a less exact rule blocks them"]] }],
      ["sites", "Sites, such as example.com, one per line. Everything under a site counts too. A star stands for every site", { rows: 3, required: false, value: body.sites.join("\n") }],
      ["category", "Categories", { boxes: [...categories.map((c) => [c.id, categoryName(c.id), body.categories.includes(c.id), c.about]),
        ["unsorted", "Unsorted sites", body.unsorted, "Sites that nobody has sorted yet, or that nothing could be told about"]] }],
      ["people", "Only these users and groups, such as CORP\\Interns. Empty means everyone", { rows: 2, required: false, value: body.people.join("\n") }],
      ["tell", "Show people a message when it blocks a site", { type: "checkbox", required: false, checked: !body.quiet }],
      ["note", "What the message tells them to do. Empty means: If you need it for your work, ask your IT support.", { maxLength: 300, required: false, value: body.note ?? "" }],
      ["watch", "Only watch, block nothing", { type: "checkbox", required: false, checked: body.watch }]], old ? "Save changes" : "Add rule");
  if (!answer) return;
  act(async () => {
    // People paste whole addresses. Only the host counts.
    const host = (line) => line.toLowerCase().replace(/^[a-z]+:\/\//, "").replace(/\/.*$/, "");
    const rule = { name: answer.name, action: answer.action, sites: lines(answer.sites).map(host), people: lines(answer.people),
      categories: categories.map((c) => c.id).filter((id) => answer[`category-${id}`]), unsorted: "category-unsorted" in answer,
      watch: answer.action === "deny" && answer.watch === "on" };
    if (rule.action === "deny" && answer.tell !== "on") rule.quiet = true;
    if (rule.action === "deny" && answer.note.trim()) rule.note = answer.note.trim();
    await api(`${base}/web`, { rule, replaces: old?.id });
  }, "Web rule saved. Computers get it at their next check-in.");
}

async function webPage(group, rule) {
  const events = await api(`web/${rule.id}/events`);
  return [
    button(group.name, () => go("groups", group.id), "quiet"),
    el("h1", {}, rule.body.name),
    el("p", { className: "lead" }, rule.body.action === "allow" ? "This rule allows sites, so it has nothing to record." : "What this rule blocked, or would have blocked, in the last 30 days. Things that a later change allows are left out. One visit can make several connections."),
    table(["Site", "By", "Result", "Computers", "Connections", "Last", ""], events.map((e) => [
      [el("span", { className: "path" }, e.host), el("span", { className: "sub" }, e.category ? categoryName(e.category) : "Unsorted")],
      [e.person || "Unknown user", el("span", { className: "sub" }, e.program)],
      e.blocked ? tag("Blocked", "bad") : tag("Only recorded", "warn"), e.devices, e.count, date(e.last_seen),
      e.category === "dangerous" && can("admin", "") && button("Allow for every client", () => allowDanger(e.host))]),
    "Nothing so far."),
  ];
}

async function sitesPage(group) {
  const sites = await api(`groups/${group.id}/sites`);
  return [
    button(group.name, () => go("groups", group.id), "quiet"),
    el("h1", {}, "Visited sites"),
    el("p", { className: "lead" }, "Sites that these computers visited in the last 30 days, without who did. One visit can make several connections. A new site gets its category after about 15 minutes, if sorting is on."),
    table(["Site", "Category", "Computers", "Connections", "Last", ""], sites.map((s) => [
      el("span", { className: "path" }, s.site), s.internal ? "Own network" : s.category ? categoryName(s.category) : tag("Unsorted", "warn"), s.devices, s.count, date(s.last_seen),
      can("approver") && button("New rule", () => editWeb(`groups/${group.id}`, null, [s.site]))]),
    "No visits so far. Computers report them only while the group has a web rule."),
  ];
}

// ---- dangerous sites ----

async function allowDanger(name = "") {
  const answer = await ask("Allow a site for every client?",
    "It then no longer counts as dangerous, for any client. Rules that block it by its name or another category still do. Other names under it that are on the list stay dangerous.",
    [["name", "Site, such as example.com", { maxLength: 253, value: name }], ["reason", "Why it is safe", { maxLength: 300 }]], "Allow for every client");
  if (!answer) return;
  const host = answer.name.trim().toLowerCase().replace(/^[a-z]+:\/\//, "").replace(/\/.*$/, "");
  act(() => api("dangers", { name: host, reason: answer.reason }), "Allowed for every client. Computers get it at their next check-in.");
}

async function dangers() {
  const { state, exceptions } = await api("dangers");
  return [
    el("div", { className: "bar" }, el("h1", {}, "Dangerous sites"), can("admin", "") && button("Allow a site", () => allowDanger())),
    el("p", { className: "lead" }, `Fake sign-in pages and other traps, from downloaded lists. ${state}`),
    el("p", { className: "lead" }, "Lists make mistakes. These sites do not count as dangerous for any client, whatever a list says."),
    table(["Site", "Why", "Allowed by", "When", ""], exceptions.map((e) => [
      [el("span", { className: "path" }, e.name), !e.on_a_list && el("span", { className: "sub" }, "Not on a list now")], e.reason, e.created_by, date(e.created_at),
      can("admin", "") && button("Remove", async () => {
        if (await ask(`Stop allowing ${e.name}?`, "If a list has it, it counts as dangerous again for every client.", [], "Remove")) act(() => api(`dangers/${encodeURIComponent(e.name)}/revoke`, {}), "Removed. Computers get it at their next check-in.");
      })]), "No site is allowed here yet."),
  ];
}

let search = "";
async function computers() {
  const list = await api(ofClient(`devices?search=${encodeURIComponent(search)}`));
  // A computer tells about each problem once, so the last one stays here for a day.
  const problem = (d) => d.last_error || (Date.now() - new Date(d.problem_at || 0) < 86_400_000 ? d.problem : "");
  const state = (d) => d.revoked_at ? tag("Removed", "bad")
    : d.duplicate_at ? tag("Possible copy", "bad")
    : problem(d) ? tag("Problem", "warn")
    : d.applied_version === d.current_version ? tag("Up to date", "good") : tag("Waiting for policy", "warn");
  return [
    el("h1", {}, "Computers"),
    el("form", { className: "bar", onsubmit: (event) => { event.preventDefault(); search = new FormData(event.target).get("q"); show(); } },
      el("input", { name: "q", value: search, placeholder: "Computer name", ariaLabel: "Computer name" }), el("button", {}, "Search")),
    table(["Computer", !client && "Client", "Group", "State", "Mode", "Last check-in", ""], list.map((d) => [
      [d.hostname, el("span", { className: "sub" }, `${d.platform}, ${d.id}`)], !client && d.client_name, d.group_name,
      [state(d), problem(d) && el("span", { className: "sub" }, `${d.problem_at ? `${date(d.problem_at)}: ` : ""}${problem(d)}`)],
      [modeTag(d.applied_mode), d.driver && el("span", { className: "sub" }, `Driver ${d.driver}`),
        d.protection && el("span", { className: "sub" }, `Tamper protection ${d.protection}`)], date(d.last_seen),
      can("admin", d.client_id) && !d.revoked_at && el("div", { className: "actions" },
        ...[
          ["recovery", "Recovery code", "It works once, on this computer only, and turns blocking off until the next policy."],
          ["unlock", "Unlock code", "It works once, on this computer only, and turns tamper protection off for one hour."],
        ].map(([kind, title, effect]) => button(title, async () => {
          const answer = await ask(title, "Run the challenge command on the computer, then type what it shows.", [["challenge", "Challenge"]], "Make code");
          if (!answer) return;
          try {
            const { code } = await api(`devices/${d.id}/${kind}`, answer);
            reveal(title, effect, code);
          } catch (error) { notify(error.message, "bad"); }
        })),
        button("Remove", async () => {
          if (await ask(`Remove ${d.hostname}?`, "The server will stop accepting this computer. It must enroll again to come back.", [], "Remove")) act(() => api(`devices/${d.id}/revoke`, {}), "Computer removed.");
        })),
    ]), "No computers found."),
    list.length === 100 && el("p", { className: "lead" }, "Showing the first 100. Search to narrow the list."),
  ];
}

async function auditLog() {
  if (!client && !me.role) return [el("h1", {}, "Audit log"), el("p", { className: "lead" }, "Pick a client above to see its log.")];
  const [entries, check] = await Promise.all([api(ofClient("audit")), api(ofClient("audit/verify"))]);
  return [
    el("h1", {}, "Audit log"),
    el("p", { className: "lead" }, client ? `What people and computers did at ${clientOf(client).name}.`
      : "Changes to clients and people, and who signed in. Each client has a log of its own. Pick the client above to see it."),
    el("p", { className: "lead" }, check.ok ? tag("Intact", "good") : tag("Altered", "bad"), " ",
      check.ok ? `All ${check.entries.toLocaleString()} entries match their chain. ` : `${check.problem}. `,
      el("span", { className: "sub" }, `Latest hash ${check.head}`)),
    table(["Entry", "When", "Who", "What", "Details"], entries.map((e) => [e.seq, date(e.at), e.actor, [e.action, el("span", { className: "sub" }, e.target)],
      el("span", { className: "sub" }, e.detail)]), "Nothing recorded yet."),
  ];
}

const place = () => location.hash.slice(1).split("/");
function go(page, id) {
  const hash = `#${page}${id ? `/${id}` : ""}`;
  if (location.hash === hash) show();
  else location.hash = hash;
}

const isShown = (key) => pages[key] && (pages[key].shown?.() ?? true);
const currentPage = () => isShown(place()[0]) ? place()[0] : isShown("clients") && !client ? "clients" : "requests";

function drawTop() {
  const page = currentPage();
  byId("top").hidden = false;
  byId("who").textContent = me.name;
  byId("tabs").replaceChildren(...Object.entries(pages).filter(([key]) => isShown(key)).map(([key, { title }]) =>
    el("button", { type: "button", onclick: () => go(key), ...(key === page && { "aria-current": "page" }) }, title)));
  const only = !me.role && me.clients.length === 1;
  byId("client").replaceChildren(only ? me.clients[0].name : el("select", {
    ariaLabel: "Client",
    onchange: (event) => { pick(event.target.value); go(page); },
  }, [{ id: "", name: "All clients" }, ...me.clients].map((c) => el("option", { value: c.id, selected: c.id === client }, c.name))));
}

let drawing = 0;
async function show() {
  if (!me) return signIn();
  const [, id, part] = place();
  const page = currentPage();
  drawTop();
  const turn = ++drawing;
  try {
    const nodes = await pages[page].draw(id, part);
    if (turn === drawing) byId("main").replaceChildren(...nodes.filter(Boolean));
  } catch (error) {
    notify(error.message, "bad");
  }
}

function signIn() {
  byId("top").hidden = true;
  byId("main").replaceChildren(el("form", {
    className: "signin",
    onsubmit: async (event) => {
      event.preventDefault();
      notify("");
      try {
        await api("login", Object.fromEntries(new FormData(event.target)));
        await loadMe();
        await show();
      } catch (error) { notify(error.message, "bad"); }
    },
  }, el("h1", {}, "Endpoint allowlist"), el("label", {}, "Access token ", el("input", { name: "token", type: "password", required: true, autocomplete: "off" })), el("button", { className: "main" }, "Sign in")));
}

byId("logout").addEventListener("click", async () => { await api("logout", {}).catch(() => {}); me = null; signIn(); });
addEventListener("hashchange", () => { notify(""); show(); });
loadMe().catch(() => {}).finally(show);
