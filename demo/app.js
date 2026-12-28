// The demo page, filled from data.json (written by demo/build.py from what CI recorded).
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);
const D = await (await fetch("data.json")).json();
const before = D.lynis.before, after = D.lynis.after;
const [run1, run2] = D.converge;
const vulns = D.tls?.vulnerabilities.filter((v) => v.severity !== "INFO") ?? [];
const safe = vulns.filter((v) => v.severity === "OK").length;

const tries = (D.attack.match(/Permission denied/g) ?? []).length;
const banned = /Banned IP list:\s*\S/.test(D.attack);
const restored = /: OK\s*$/m.test(D.backup);
$("stats").innerHTML = [
  D.tls && [D.tls.grade, "TLS grade, testssl.sh", D.tls.grade.startsWith("A") ? "ok" : "warn"],
  D.tls && [`${safe}/${vulns.length}`, "known TLS attacks it isn't open to", safe === vulns.length ? "ok" : "warn"],
  before && after && [`${before.index} <small>→</small> ${after.index}`, "Lynis hardening score, before and after", "ok"],
  D.attack && [banned ? `${tries} tries` : "no ban", "before fail2ban banned the attacker", banned ? "ok" : "warn"],
  D.backup && [restored ? "Restored" : "Failed", "backup deleted, restored and checked", restored ? "ok" : "warn"],
  run2?.recap && [run2.recap.changed, "changes on the second run", run2.recap.changed === 0 ? "ok" : "warn"],
].filter(Boolean).map(([b, s, c]) => `<div class="stat ${c || ""}"><b>${b}</b><span>${esc(s)}</span></div>`).join("");
$("facts").innerHTML = [`Ansible roles: ${D.roles.join(", ")}`, `${D.tasks} tasks`, "Terraform: Proxmox VMs from a cloud-init template", "Terraform: Cloudflare DNS, TLS settings, tunnel"]
  .map((f) => `<span class="chip">${esc(f)}</span>`).join("");

// ---- The server ----
if (before && after) {
  const bar = (label, v) => `<div class="meter"><span>${label}</span><span class="track"><i style="width:${v}%"></i></span><b>${v}</b></div>`;
  $("lynis").innerHTML = `<h3>Lynis hardening index, out of 100</h3>${bar("Before", before.index)}${bar("After", after.index)}
    <p class="small muted">Lynis warnings ${before.warnings.length} → ${after.warnings.length}${after.warnings.length ? ` (${after.warnings.map((w) => w.text).join("; ")})` : ""}. The CI server is a container, which shares its kernel with the host: the kernel settings are written but only take effect on a VM or a dedicated server, and Lynis can't score boot or audit-daemon checks there. On a VM the score is higher.</p>`;
  const afterIds = new Set([...after.warnings, ...after.suggestions].map((x) => x.id + x.text));
  const fixed = [...before.warnings, ...before.suggestions].filter((x) => !afterIds.has(x.id + x.text));
  $("fixed-summary").textContent = `What Lynis no longer flags (${fixed.length})`;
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
  $("left-summary").textContent = `What Lynis still suggests, and why (${left.length})`;
  $("left").innerHTML = left.map((x) => `<li><code>${esc(x.id)}</code> ${esc(x.text)}${why[x.id] ? ` <span class="muted">${esc(why[x.id])}</span>` : ""}</li>`).join("");
}
if (run1) {
  $("tasks-summary").textContent = `Every task the first run carried out (${run1.tasks.length})`;
  $("tasks").innerHTML = run1.tasks.filter((t) => !t.task.startsWith("Gathering")).map((t) => {
    const cls = t.status === "changed" ? "changed" : t.status === "ok" ? "ok" : t.status === "skipping" ? "skip" : "bad";
    return `<li><span class="pill ${cls}">${esc(t.status === "skipping" ? "skipped" : t.status)}</span><span>${esc(t.task.replace(/^\w+ : /, ""))}</span></li>`;
  }).join("");
}
if (run2?.recap) {
  const r = run2.recap;
  $("second").innerHTML = `<b>Second run:</b> ${r.ok} tasks ok, <b>${r.changed} changed</b>, ${r.failed} failed. ${r.changed === 0 ? "The roles are idempotent: running them again on a configured server changes nothing." : ""}`;
}
$("checks").textContent = D.checks || "(not recorded)";
$("ssh").textContent = D.ssh_audit || "(not recorded)";

// ---- TLS ----
if (D.tls) {
  const label = (id) => id.replace(/^TLS1$/i, "TLS 1.0").replace(/^TLS1_(\d)$/i, "TLS 1.$1");
  const tlsRow = (p) => `<tr><td>${esc(label(p.id))}</td><td>${esc(p.finding)}</td></tr>`;
  $("protocols").innerHTML = D.tls.protocols.filter((p) => /^(SSLv|TLS1|tls1)/i.test(p.id)).map(tlsRow).join("");
  const wanted = ["HSTS_time", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy", "banner_server"];
  $("headers").innerHTML = D.tls.headers.filter((h) => wanted.includes(h.id)).map((h) => `<tr><td>${esc(h.id.replace("HSTS_time", "Strict-Transport-Security").replace("banner_server", "Server banner"))}</td><td class="small">${esc(h.finding)}</td></tr>`).join("");
  $("vulns").innerHTML = vulns.map((v) => `<div class="vuln ${v.severity === "OK" ? "" : "no"}"><b>${esc(v.id.replaceAll("_", " "))}</b><span>${v.severity === "OK" ? "not vulnerable" : esc(v.finding)}</span></div>`).join("");
  const protos = {};
  for (const c of D.tls.clients) { const p = c.finding.split(" ")[0]; if (p.startsWith("TLS")) protos[p] = (protos[p] ?? 0) + 1; }
  const none = D.tls.clients.filter((c) => /no connection/i.test(c.finding)).length;
  $("clients").textContent = `Of ${D.tls.clients.length} simulated browsers and apps, ${Object.entries(protos).map(([p, n]) => `${n} connect with ${p.replace("TLSv", "TLS ")}`).join(" and ")}${none ? `, and ${none} old ones can't connect at all, by design` : ""}.`;
}

// ---- Attack and backups ----
const mark = (text) => esc(text)
  .replace(/^(.*Permission denied.*)$/gm, '<span class="pass">$1</span>')
  .replace(/^(.*(Connection refused|timed out|no answer).*)$/gm, '<span class="hit">$1</span>')
  .replace(/(Banned IP list:.*)$/m, '<span class="hit">$1</span>')
  .replace(/^(.*: OK)$/m, '<span class="pass">$1</span>');
$("attack-run").innerHTML = D.attack ? mark(D.attack) : "(not recorded)";
$("backup-run").innerHTML = D.backup ? mark(D.backup) : "(not recorded)";

// ---- Requests ----
$("run").textContent = D.requests;
$("when-top").textContent = `Evidence from the CI run of ${D.built.slice(0, 16).replace("T", " ")} UTC.`;
document.body.dataset.ready = "1";
