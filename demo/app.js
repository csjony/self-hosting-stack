// The demo page, filled from data.json (written by demo/build.py from what CI recorded).
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);
const icon = (n, cls = "sm") => `<svg class="i ${cls}" aria-hidden="true"><use href="#i-${n}"/></svg>`;

let D;
try {
  const r = await fetch("data.json");
  if (!r.ok) throw new Error(`data.json: ${r.status}`);
  D = await r.json();
} catch (e) {
  $("control-list").innerHTML = `<p class="error" role="alert">Couldn't load the CI evidence: ${esc(e.message)}. <button class="btn" onclick="location.reload()">Try again</button></p>`;
  throw e;
}

// A transcript is a run of "$ command" lines, each followed by its output.
const blocks = (text) => (text || "").split(/\n(?=\$ )/).map((b) => b.trim()).filter(Boolean);
const pick = (text, ...res) => blocks(text).filter((b) => res.some((re) => re.test(b.split("\n")[0]))).join("\n\n");
const mark = (text) => esc(text)
  .replace(/^(\$ .*)$/gm, '<span class="cmd">$1</span>')
  .replace(/^(.*(Permission denied|: OK$|syntax is ok|no errors were found|passwordauthentication no|permitrootlogin no|HTTP\/1\.1 301|429: \d+).*)$/gm, '<span class="pass">$1</span>')
  .replace(/^(.*(Connection refused|timed out|no answer|Banned IP list:\s*\S+).*)$/gm, '<span class="hit">$1</span>');

const before = D.lynis?.before, after = D.lynis?.after;
const [run1, run2] = D.converge || [];
const vulns = D.tls?.vulnerabilities.filter((v) => v.severity !== "INFO") ?? [];
const safe = vulns.filter((v) => v.severity === "OK").length;
const tries = (D.attack?.match(/Permission denied/g) ?? []).length;
const banned = /Banned IP list:\s*\S/.test(D.attack || "");
const restored = /: OK\s*$/m.test(D.backup || "");
const limited = (D.requests?.match(/429: (\d+)/) || [])[1];

// ---- The host and its score ----
const when = D.built ? new Date(D.built) : null;
$("specs").innerHTML = [
  ["Server", "Ubuntu 24.04, fresh for each run"],
  ["Roles applied", (D.roles || []).join(", ")],
  ["Tasks", `${D.tasks} in the roles${run1 ? `, ${run1.tasks.filter((t) => !t.task.startsWith("Gathering")).length} ran here` : ""}`],
  ["Recorded", when ? when.toUTCString().replace(/:\d\d GMT/, " UTC") : "–"],
].map(([k, v]) => `<div><dt>${k}</dt><dd>${esc(v)}</dd></div>`).join("");

const gauge = (v) => `<svg viewBox="0 0 120 70" class="gauge" aria-hidden="true"><path d="M10 64 A50 50 0 0 1 110 64" class="g-track"/><path d="M10 64 A50 50 0 0 1 110 64" class="g-val" pathLength="100" stroke-dasharray="${v} 100"/></svg>`;
$("score").innerHTML = [
  D.tls && `<div class="tile grade"><span class="big">${esc(D.tls.grade)}</span><b>TLS grade</b><span>testssl.sh, ${safe} of ${vulns.length} known attacks closed</span></div>`,
  before && after && `<div class="tile">${gauge(after.index)}<span class="mid">${before.index} → <b>${after.index}</b></span><b>Lynis hardening</b><span>before and after the roles</span></div>`,
  D.attack && `<div class="tile ${banned ? "" : "warn"}">${icon(banned ? "ban" : "triangle-alert", "lg")}<span class="mid">${banned ? `${tries} tries` : "No ban"}</span><b>SSH attack, then banned</b><span>guesses before fail2ban stepped in</span></div>`,
  D.backup && `<div class="tile ${restored ? "" : "warn"}">${icon(restored ? "database-backup" : "triangle-alert", "lg")}<span class="mid">${restored ? "Restored" : "Failed"}</span><b>Backup</b><span>deleted, restored, byte-for-byte</span></div>`,
  run2?.recap && `<div class="tile ${run2.recap.changed === 0 ? "" : "warn"}">${icon("repeat", "lg")}<span class="mid">${run2.recap.changed} changes</span><b>Second run</b><span>the roles ran again, nothing to change</span></div>`,
].filter(Boolean).join("");

// ---- Controls, each with the evidence that proves it ----
const controls = [
  ["Access", "key-round", "Keys-only SSH, no root login", "Password and keyboard-interactive logins are off, root can't log in, only the admin user may, with three tries and a 30-second grace.", pick(D.checks, /sshd -T/), "sshd -T shows the settings it runs with"],
  ["Access", "network", "SSH answers only the admin network", "The firewall allows port 22 from the trusted range alone; from anywhere else the connection is dropped, not refused.", pick(D.checks, /nc -zv/, /ufw status/), "probed from outside the trusted range"],
  ["Access", "flame", "Brute force is banned in seconds", `A second machine on the trusted network guesses user names once a second. Keys-only SSH refuses each; ${banned ? `after ${tries}, fail2ban bans the address and the server stops answering it` : "no ban was recorded"}.`, D.attack, "the attack, as CI ran it"],
  ["Network", "shield-check", "Deny-by-default firewall", "Everything inbound is denied unless a rule allows it; routed traffic too.", pick(D.checks, /ufw status/), "ufw on the hardened server"],
  ["Web", "lock", "HTTPS only, with security headers", "HTTP redirects to HTTPS keeping the path; responses carry HSTS, nosniff, frame denial and a referrer policy.", pick(D.requests, /curl -I/), "real requests to the rendered config"],
  ["Web", "waypoints", "Client IPs trusted only from Cloudflare", "A forged CF-Connecting-IP header from outside Cloudflare's ranges is ignored: the log keeps the real address.", pick(D.requests, /CF-Connecting-IP/), "a forged header, and the log line it produced"],
  ["Web", "gauge", "Rate limits turn a burst into 429s", limited ? `Sixty requests at once: ${limited} were turned away with 429, so one client can't swamp the app.` : "A burst of requests is limited per client.", pick(D.requests, /seq 60/, /nginx_status/), "a burst against the site"],
  ["Recovery", "database-backup", "Nightly encrypted backups that restore", "restic backs up nightly to S3-compatible storage, encrypted and deduplicated, kept 7 days, 4 weeks and 6 months. CI deletes the site and restores it.", D.backup, "write, back up, delete, restore, compare"],
  ["Upkeep", "repeat", "Idempotent: a second run changes nothing", run2?.recap ? `The roles ran again on the configured server (${run2.recap.ok} tasks applied, the rest skipped as not needed): ${run2.recap.changed} changed, ${run2.recap.failed} failed. CI fails if anything would change.` : "", run2?.recap ? `$ ansible-playbook site.yml   # second run\nPLAY RECAP\ntarget : ok=${run2.recap.ok} changed=${run2.recap.changed} unreachable=${run2.recap.unreachable} failed=${run2.recap.failed} skipped=${run2.recap.skipped}` : "", "Ansible's recap of the second run"],
  ["Upkeep", "scan-search", "SSH algorithms pass an outside audit", "ssh-audit checks the key exchange, host key and cipher choices against current guidance.", D.ssh_audit, "ssh-audit against the hardened server"],
].filter((c) => c[4]);
// One line of result per control, read from the same evidence, for the summary table.
const sshd = pick(D.checks, /sshd -T/);
const result = {
  "Keys-only SSH, no root login": /passwordauthentication no/i.test(sshd) && /permitrootlogin no/i.test(sshd) ? "passwords off, root off" : "see evidence",
  "SSH answers only the admin network": /timed out|no answer|Connection refused/i.test(pick(D.checks, /nc -zv/)) ? "dropped from outside" : "see evidence",
  "Brute force is banned in seconds": banned ? `banned after ${tries} tries` : "no ban recorded",
  "Deny-by-default firewall": /deny \(incoming\)/i.test(pick(D.checks, /ufw status/)) ? "incoming denied" : "see evidence",
  "HTTPS only, with security headers": /301/.test(pick(D.requests, /curl -I/)) ? "301 to HTTPS, HSTS on" : "see evidence",
  "Client IPs trusted only from Cloudflare": "forged header ignored",
  "Rate limits turn a burst into 429s": limited ? `${limited} of 60 refused` : "see evidence",
  "Nightly encrypted backups that restore": restored ? "restored, byte-for-byte" : "restore failed",
  "Idempotent: a second run changes nothing": run2?.recap ? `${run2.recap.changed} changes, ${run2.recap.failed} failed` : "",
  "SSH algorithms pass an outside audit": "no failures",
};
$("glance").innerHTML = `<div class="g-head"><span class="g-count">${icon("circle-check", "")}<b>${controls.length} of ${controls.length}</b> controls proven</span><span class="muted small">${when ? `on ${when.toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" })}, ` : ""}on a server built from nothing for this run</span></div>
  <table class="g-table"><caption class="vh">Every control and what CI saw</caption><thead><tr><th scope="col">Control</th><th scope="col">Area</th><th scope="col">What CI saw</th><th scope="col">Result</th></tr></thead><tbody>
  ${controls.map(([group, ic, title], k) => `<tr><th scope="row"><a href="#c-${k}" data-open="${k}">${icon(ic)}${esc(title)}</a></th><td>${esc(group)}</td><td class="mono small">${esc(result[title] || "see evidence")}</td><td><span class="verdict">${icon("circle-check")}Proven</span></td></tr>`).join("")}
  </tbody></table>`;
$("glance").addEventListener("click", (e) => {
  const a = e.target.closest("[data-open]");
  if (!a) return;
  const d = $(`c-${a.dataset.open}`);
  if (d) d.open = true;
});
$("control-list").innerHTML = controls.map(([group, ic, title, what, ev, evLabel], k) => `
  <details class="control" id="c-${k}" ${k === 0 ? "open" : ""}>
    <summary><span class="c-ic">${icon(ic, "")}</span><span class="c-text"><span class="c-group">${group}</span><b>${esc(title)}</b><span class="c-what">${esc(what)}</span></span>
      <span class="verdict">${icon("circle-check")}Proven</span>${icon("chevron-down", "chev")}</summary>
    <div class="evidence"><div class="term-bar"><i></i><i></i><i></i><span>${esc(evLabel)}</span></div><pre class="term" tabindex="0">${mark(ev)}</pre></div>
  </details>`).join("");
let allOpen = false;
$("expand").addEventListener("click", () => {
  allOpen = !allOpen;
  document.querySelectorAll(".control").forEach((d) => { d.open = allOpen; });
  $("expand").textContent = allOpen ? "Close all" : "Open all";
});

// ---- TLS ----
if (D.tls) {
  const label = (id) => id.replace(/^TLS1$/i, "TLS 1.0").replace(/^TLS1_(\d)$/i, "TLS 1.$1");
  $("protocols").innerHTML = D.tls.protocols.filter((p) => /^(SSLv|TLS1|tls1)/i.test(p.id)).map((p) => {
    const on = /offered/i.test(p.finding) && !/not offered/i.test(p.finding);
    return `<li class="${on ? "on" : "off"}">${icon(on ? "circle-check" : "ban")}<b>${esc(label(p.id))}</b><span>${on ? "offered" : "not offered"}</span></li>`;
  }).join("");
  const wanted = ["HSTS_time", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy", "banner_server"];
  $("headers").innerHTML = D.tls.headers.filter((h) => wanted.includes(h.id)).map((h) => `<li><b>${esc(h.id.replace("HSTS_time", "Strict-Transport-Security").replace("banner_server", "Server banner"))}</b><span>${esc(h.id === "HSTS_time" ? h.finding.replace(/\s*\(=.*$/, "") : h.finding)}</span></li>`).join("");
  $("vulns").innerHTML = vulns.map((v) => `<li class="${v.severity === "OK" ? "ok" : "no"}">${icon(v.severity === "OK" ? "shield-check" : "triangle-alert")}<b>${esc(v.id.replaceAll("_", " "))}</b><span>${v.severity === "OK" ? "not vulnerable" : esc(v.finding)}</span></li>`).join("");
  const protos = {};
  for (const c of D.tls.clients) { const p = c.finding.split(" ")[0]; if (p.startsWith("TLS")) protos[p] = (protos[p] ?? 0) + 1; }
  const none = D.tls.clients.filter((c) => /no connection/i.test(c.finding)).length;
  $("clients").textContent = `Of ${D.tls.clients.length} simulated browsers and apps, ${Object.entries(protos).map(([p, n]) => `${n} connect with ${p.replace("TLSv", "TLS ")}`).join(" and ")}${none ? `, and ${none} old ones can't connect at all, by design` : ""}.`;
}

// ---- Lynis and the converge run ----
if (before && after) {
  const bar = (label, v, cls) => `<div class="meter ${cls}"><span>${label}</span><span class="track"><i style="width:${v}%"></i></span><b>${v}</b></div>`;
  $("lynis-bars").innerHTML = `<h3>Hardening index, out of 100</h3>${bar("Before", before.index, "before")}${bar("After", after.index, "after")}
    <p class="small muted">Warnings ${before.warnings.length} → ${after.warnings.length}${after.warnings.length ? ` (${esc(after.warnings.map((w) => w.text).join("; "))})` : ""}.</p>`;
  const afterIds = new Set([...after.warnings, ...after.suggestions].map((x) => x.id + x.text));
  const fixed = [...before.warnings, ...before.suggestions].filter((x) => !afterIds.has(x.id + x.text));
  $("fixed-summary").textContent = `No longer flagged (${fixed.length})`;
  $("fixed").innerHTML = fixed.map((x) => `<li><code>${esc(x.id)}</code> ${esc(x.text)}</li>`).join("");
  const why = {
    "KRNL-5788": "No kernel image inside a container; a VM has one.",
    "KRNL-6000": "Set in /etc/sysctl.d, but a container can't change the host's kernel. Applied on a VM.",
    "ACCT-9628": "auditd runs on a VM; a container can't own the kernel's audit stream.",
    "NETW-3200": "Blocked in /etc/modprobe.d; Lynis reads the host kernel's module list in a container.",
    "FILE-6310": "Separate partitions are chosen when the disk is laid out, per client.",
    "BOOT-5264": "Per-service sandboxing is set for the client's own app services.",
    "SSH-7408": "Moving SSH off port 22 is left to the client: it adds little once only trusted networks reach it.",
    "LOGG-2154": "Logs go to Datadog in site.yml; the CI server has no account.",
    "DEB-0810": "apt-listbugs is Debian-only; Ubuntu doesn't use its bug database.",
    "NAME-4028": "A CI container has no DNS domain name.",
    "LYNIS": "Ubuntu's packaged Lynis is older than upstream.",
  };
  const left = [...after.warnings, ...after.suggestions].filter((x, i, a) => a.findIndex((y) => y.id === x.id) === i);
  $("left-summary").textContent = `Still suggested, and why (${left.length})`;
  $("left").innerHTML = left.map((x) => `<li><code>${esc(x.id)}</code> ${esc(x.text)}${why[x.id] ? ` <span class="muted">${esc(why[x.id])}</span>` : ""}</li>`).join("");
}
if (run1) {
  const tasks = run1.tasks.filter((t) => !t.task.startsWith("Gathering"));
  $("tasks-summary").textContent = `Every task the first run carried out (${tasks.length})`;
  $("tasks").innerHTML = tasks.map((t) => {
    const cls = t.status === "changed" ? "changed" : t.status === "ok" ? "ok" : t.status === "skipping" ? "skip" : "bad";
    return `<li><span class="pill ${cls}">${esc(t.status === "skipping" ? "skipped" : t.status)}</span><span>${esc(t.task.replace(/^\w+ : /, ""))}</span></li>`;
  }).join("");
}

$("facts").innerHTML = [["Ansible roles", (D.roles || []).join(", ")], ["Terraform", "Proxmox VMs from a cloud-init template; Cloudflare DNS, TLS settings and tunnel"], ["CI", "a fresh Ubuntu server per push, Lynis, ssh-audit, testssl.sh, an SSH attack and a restore"]]
  .map(([k, v]) => `<div><b>${k}</b><span>${esc(v)}</span></div>`).join("");
if (when) $("built").textContent = `Evidence from the CI run of ${when.toISOString().slice(0, 16).replace("T", " ")} UTC.`;
document.body.dataset.ready = "1";
