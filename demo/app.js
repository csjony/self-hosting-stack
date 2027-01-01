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
  ["Roles applied", `${(D.roles || []).filter((r) => !["cloudflared", "datadog"].includes(r)).join(", ")} (cloudflared and datadog need accounts, so they step aside here)`],
  ["Tasks", `${D.tasks} in the roles`],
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
// Every verdict is read from the evidence itself: [area, icon, title, what it means, evidence,
// label, whether the evidence shows it, one line of result].
const sshd = pick(D.checks, /sshd -T/);
const outside = pick(D.checks, /nc -zv/);
const refusal = (D.no_key?.match(/^.*you'd be locked out.*$/m) || [""])[0].trim().replace(/^.*?(?=admin has no)/, "").replace(/["']?,?$/, "");
const serials = [...(D.certificate || "").matchAll(/^serial=(\S+)/gm)].map((m) => m[1]);
const forged = pick(D.requests, /CF-Connecting-IP/);
const weak = (D.ssh_audit?.match(/\[(fail|warn)\]/g) ?? []).length;
const back = [...(D.reboot || "").matchAll(/^([a-z0-9.-]+) +(active|inactive|failed)$/gm)];
const controls = [
  ["Access", "key-round", "Keys-only SSH, no root login", "Password and keyboard-interactive logins are off, root can't log in, only the admin user may, with three tries and a 30-second grace.",
    sshd, "sshd -T shows the settings it runs with", /passwordauthentication no/i.test(sshd) && /permitrootlogin no/i.test(sshd), "passwords off, root off"],
  ["Access", "user-check", "The admin gets in, and you can't lock yourself out", "A new VPS often has nothing but root, and root is about to be shut out. So the roles first make the admin account with your key, and stop before touching SSH if there's no key to log in with.",
    D.login && `${D.login.trim()}\n\n$ ansible-playbook bootstrap.yml   # with no key given: the run stops, SSH is left as it was\n${refusal}`, "logins from the office network, and a run without a key",
    /\nadmin\nroot\n/.test(D.login || "") && /Permission denied/.test(D.login || "") && !!refusal, "admin in, root refused"],
  ["Access", "network", "SSH answers only the admin network", "The firewall allows port 22 from the trusted range alone; from anywhere else the connection is dropped, not refused.",
    pick(D.checks, /nc -zv/, /ufw status/), "probed from outside the trusted range", /no answer/.test(outside), "dropped from outside"],
  ["Access", "flame", "Brute force is banned in seconds", `A second machine on the trusted network guesses user names once a second. Keys-only SSH refuses each; ${banned ? `after ${tries}, fail2ban bans the address and the server stops answering it` : "no ban was recorded"}.`,
    D.attack, "the attack, as CI ran it", banned, `banned after ${tries} tries`],
  ["Network", "shield-check", "Deny-by-default firewall", "Everything inbound is denied unless a rule allows it; routed traffic too.",
    pick(D.checks, /ufw status/), "ufw on the hardened server", /deny \(incoming\)/i.test(pick(D.checks, /ufw status/)), "incoming denied"],
  ["Web", "badge-check", "Certificates issue and renew themselves", "Certbot proves the site to a certificate authority, Nginx switches from its placeholder to the real certificate, and a renewal reaches visitors without anyone touching the server. In CI the authority is Pebble, Let's Encrypt's own test server.",
    D.certificate, "issued, checked, renewed, checked again", new Set(serials).size === 2 && /Order history/.test(D.certificate || ""), "issued, then renewed"],
  ["Web", "lock", "HTTPS only, with security headers", "HTTP redirects to HTTPS keeping the path; responses carry HSTS, nosniff, frame denial and a referrer policy.",
    pick(D.requests, /curl -I/), "real requests to the rendered config", /301/.test(pick(D.requests, /curl -I/)) && /strict-transport-security/i.test(D.requests), "301 to HTTPS, HSTS on"],
  ["Web", "waypoints", "Client IPs trusted only from Cloudflare", "A forged CF-Connecting-IP header from outside Cloudflare's ranges is ignored: the log keeps the real address.",
    forged, "a forged header, and the log line it produced", /"remote":"127\.0\.0\.1"/.test(forged), "forged header ignored"],
  ["Web", "gauge", "Rate limits turn a burst into 429s", limited ? `Sixty requests at once: ${limited} were turned away with 429, so one client can't swamp the app.` : "A burst of requests is limited per client.",
    pick(D.requests, /seq 60/, /nginx_status/), "a burst against the site", !!limited, `${limited} of 60 refused`],
  ["Recovery", "database-backup", "Nightly encrypted backups that restore", "restic backs up nightly to S3-compatible storage, encrypted and deduplicated, kept 7 days, 4 weeks and 6 months. CI deletes the site and restores it.",
    D.backup, "write, back up, delete, restore, compare", restored, "restored, byte-for-byte"],
  ["Recovery", "bell-ring", "A backup that fails is heard about", "Each run reports to a monitor, and a failed one says so. The monitor also notices silence, so a server that's off or a timer that never fired doesn't go unseen for months.",
    D.backup_alarm, "CI takes the key away and runs the backup", /\/ping\/ci\/fail/.test(D.backup_alarm || ""), "the monitor was told"],
  ["Upkeep", "power", "Everything comes back after a reboot", "Kernel fixes need a restart, and the server does that by itself at night. CI restarts it and checks the firewall, fail2ban, Nginx and the timers, that the admin gets in, and that the attacker is still banned.",
    D.reboot, "after a restart", back.length > 0 && back.every((m) => m[2] === "active") && /^admin$/m.test(D.reboot || ""), `${back.filter((m) => m[2] === "active").length} of ${back.length} services up`],
  ["Upkeep", "repeat", "Idempotent: a second run changes nothing", run2?.recap ? `The roles ran again on the configured server (${run2.recap.ok} tasks applied, the rest skipped as not needed): ${run2.recap.changed} changed, ${run2.recap.failed} failed. CI fails if anything would change.` : "",
    run2?.recap ? `$ ansible-playbook site.yml   # second run\nPLAY RECAP\ntarget : ok=${run2.recap.ok} changed=${run2.recap.changed} unreachable=${run2.recap.unreachable} failed=${run2.recap.failed} skipped=${run2.recap.skipped}` : "", "Ansible's recap of the second run", run2?.recap?.changed === 0 && run2.recap.failed === 0, `${run2?.recap?.changed} changes, ${run2?.recap?.failed} failed`],
  ["Upkeep", "scan-search", "SSH algorithms pass an outside audit", "ssh-audit checks the key exchange, host key and cipher choices against current guidance.",
    D.ssh_audit, "ssh-audit against the hardened server", !!D.ssh_audit && weak === 0, "no failures or warnings"],
].filter((c) => c[4]);
const verdict = (ok) => ok ? `<span class="verdict">${icon("circle-check")}Proven</span>` : `<span class="verdict no">${icon("triangle-alert")}Not shown</span>`;
const proven = controls.filter((c) => c[6]).length;
document.body.dataset.proven = `${proven}/${controls.length}`;
$("glance").innerHTML = `<div class="g-head"><span class="g-count">${icon(proven === controls.length ? "circle-check" : "triangle-alert", "")}<b>${proven} of ${controls.length}</b> controls proven</span><span class="muted small">${when ? `on ${when.toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" })}, ` : ""}on a server built from nothing for this run</span></div>
  <table class="g-table"><caption class="vh">Every control and what CI saw</caption><thead><tr><th scope="col">Control</th><th scope="col">Area</th><th scope="col">What CI saw</th><th scope="col">Result</th></tr></thead><tbody>
  ${controls.map(([group, ic, title, , , , ok, line], k) => `<tr><th scope="row"><a href="#c-${k}" data-open="${k}">${icon(ic)}${esc(title)}</a></th><td>${esc(group)}</td><td class="mono small">${esc(ok ? line : "see evidence")}</td><td>${verdict(ok)}</td></tr>`).join("")}
  </tbody></table>`;
$("glance").addEventListener("click", (e) => {
  const a = e.target.closest("[data-open]");
  if (!a) return;
  const d = $(`c-${a.dataset.open}`);
  if (d) d.open = true;
});
$("control-list").innerHTML = controls.map(([group, ic, title, what, ev, evLabel, ok], k) => `
  <details class="control" id="c-${k}" ${k === 0 ? "open" : ""}>
    <summary><span class="c-ic">${icon(ic, "")}</span><span class="c-text"><span class="c-group">${group}</span><b>${esc(title)}</b><span class="c-what">${esc(what)}</span></span>
      ${verdict(ok)}${icon("chevron-down", "chev")}</summary>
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

$("facts").innerHTML = [["Ansible roles", (D.roles || []).join(", ")], ["Terraform", "Proxmox VMs from a cloud-init template; Cloudflare DNS, TLS settings and tunnel"], ["CI", "a fresh Ubuntu server per push, Lynis, ssh-audit, testssl.sh, a test certificate authority, an SSH attack, a restore and a reboot"]]
  .map(([k, v]) => `<div><b>${k}</b><span>${esc(v)}</span></div>`).join("");
if (when) $("built").textContent = `Evidence from the CI run of ${when.toISOString().slice(0, 16).replace("T", " ")} UTC.`;
document.body.dataset.ready = "1";
