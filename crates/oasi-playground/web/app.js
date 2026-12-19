"use strict";
const $ = id => document.getElementById(id);
const all = selector => [...document.querySelectorAll(selector)];
let run, active, config, timer, tab = "request", busy = false;

function setup() {
  const goal = $("goal").value.trim();
  const approval = $("form").elements.approval.value;
  const provisioning = $("form").elements.provisioning.value;
  const decision = approval === "manual" ? "You decide as the owner." :
    "The policy approves only the Atlas status check.";
  const installer = provisioning === "manual" ? "You apply approved changes as the operator." :
    "A delegated installer applies approved changes.";
  $("mode-help").textContent = decision + " " + installer;
  const sample = config.options.findIndex(o => o.description === goal);
  $("example").value = String(sample);
  $("planner").textContent = sample < 0 ? "On-device planner" : config.model ? "Example · Edit to use local AI" : "OpenAPI example";
  const changed = active && (goal !== active.goal || approval !== active.approval ||
    provisioning !== active.provisioning || $("test").value !== active.test);
  $("edited").hidden = !changed;
  $("actions").hidden = !!changed;
  return { op: "start", goal, approval, provisioning, test: $("test").value, model: sample < 0 };
}

async function submit(input) {
  if (busy) return;
  busy = true;
  $("error").hidden = true;
  all("button,textarea,select,input").forEach(el => el.disabled = true);
  if (input.model) $("generate").textContent = "Planning on this Mac…";
  try {
    const response = await fetch("/api/run", {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(input)
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error);
    run = data;
    if (input.op === "start") {
      active = input;
      tab = run.trust.status === "refused" ? "trust" : "request";
      setup();
    }
    render();
  } catch (e) {
    $("error").textContent = e.message + (run ? " The previous request is still displayed." : "");
    $("error").hidden = false;
    $("error").scrollIntoView({block:"nearest"});
  } finally {
    busy = false;
    all("button,textarea,select,input").forEach(el => el.disabled = false);
    $("generate").replaceChildren("Prepare request", Object.assign(document.createElement("span"), {textContent:"→"}));
  }
}

function button(label, action, secondary = false) {
  const b = document.createElement("button");
  b.className = secondary ? "secondary" : "primary";
  b.textContent = label;
  b.onclick = typeof action === "function" ? action :
    () => submit(action ? { op: "step", id: run.request.id, action } : active);
  $("actions").append(b);
}

function detail(key, value, code = false) {
  const pair = document.createElement("div");
  const name = document.createElement("dt");
  const text = document.createElement("dd");
  name.textContent = key;
  text.textContent = value;
  if (code) text.className = "code";
  pair.append(name,text);
  $("detail").append(pair);
}

function stageStatus(last, deadline) {
  if (["refused","withdrawn"].includes(run.trust.status)) return run.trust.status;
  if (run.revoked) return "revoked";
  if (["failed","denied"].includes(last.status)) return last.status;
  if (run.trust.status === "expired" || Date.now() >= deadline * 1000) return "expired";
  return last.status;
}

function render() {
  clearTimeout(timer);
  const last = run.decisions.at(-1) || {};
  const deadline = last.grant?.expires_at ?? run.trust.admission?.expires_at;
  const status = stageStatus(last, deadline);
  const failed = ["refused","withdrawn","failed","denied","revoked","expired"].includes(status);
  const live = run.live && !failed;
  const stage = {refused:1, withdrawn:1, pending:2, approved:3, provisioning:4, verified:5, granted:6,
                 failed:run.test === "failure" ? 3 : 4, denied:2, expired:last.grant ? 5 : 1, revoked:5}[status];
  all(".track li").forEach((el,i) => {
    el.className = i < stage ? "done" : i === stage ? (failed ? "failed" : "current") : "";
    if (i === stage) el.setAttribute("aria-current","step");
    else el.removeAttribute("aria-current");
    el.firstChild.textContent = i < stage ? "✓" : i === stage && failed ? "×" : "0" + (i+1);
  });
  const manual = run.provisioning === "manual";
  const authority = run.approval === "delegated" ? "Policy" : "Owner";
  const content = {
    refused: ["Authority · Admission","Subject not admitted",
      "The host found the Authority. Only the original integration was admitted. This copy shares its namespace and actor, but cannot enter approval."],
    withdrawn: ["Authority · Admission","Admission revoked",
      "The host stopped the exchange and removed any installed access. Earlier decisions remain in the inspector."],
    pending: ["Authority · Owner","Review the request", manual
      ? "Approval lets an operator configure this read. Access stays locked until verification and grant issuance."
      : "Approval starts the delegated installer. The host checks the resulting access before issuing a grant."],
    approved: ["Provisioner · Operator","Approved, awaiting setup",
      "The " + authority.toLowerCase() + " approved the request. Apply the plan as the operator to start verification."],
    provisioning: ["Host · Verifier","Check effective access",
      "Compare the installed permissions with the exact request. Any extra access blocks the grant."],
    verified: ["Host · Verifier","Permissions match",
      "The host verified the requested scope. Issue a grant to enable the simulated read."],
    granted: ["Host · Runtime",run.result ? "Read completed" : "Ready for a test read",
      "The host checks admission, mandate, scope and expiry before each read. Only the approved field leaves the simulator."],
    failed: [run.test === "failure" ? "Provisioner · Setup failed" : "Host · Verification failed","Access blocked",last.reason + " The simulator removed the installation."],
    denied: ["Authority · " + authority,"Request denied",last.reason],
    revoked: ["Host · Runtime","Grant revoked","The handle no longer resolves. Start a new request to try again."],
    expired: ["Host · Runtime",last.grant ? "Grant expired" : "Admission expired","The access window has closed. Start a fresh request."]
  }[status];
  ["actor","stage","help"].forEach((id,i) => $(id).textContent = content[i]);
  $("access").textContent = live ? "Granted until " + new Date(last.grant.expires_at*1000).toLocaleTimeString() :
    failed ? "Access blocked" : "Access locked";
  $("access").className = "badge" + (live ? " live" : failed ? " blocked" : "");
  $("detail").replaceChildren();
  detail("Goal",run.request.goal);
  detail("Authority", run.trust.candidate.authority, true);
  detail("Subject", run.request.subject, true);
  detail("Service", run.read.title + " · " + run.read.service);
  const auth = run.request.integration.method.authentication;
  detail("Authentication", auth.header ? auth.method + " · " + auth.header : auth.method, true);
  detail("Scope", "GET " + run.read.path + " → " + run.read.field, true);
  if (!failed) detail("Lifetime", "Up to 5 minutes within the admission window");
  if (run.read.evidence === "scaleway.openapi.json")
    detail("IAM plan","Project-wide RelationalDatabasesReadOnly stays with the host. The agent can read one field.");
  if (status === "provisioning")
    detail("Installed", run.installed[0]?.constraints?.field || "Entire response");
  $("result").hidden = !live || !run.result;
  $("result").textContent = live && run.result ? JSON.stringify(run.result) : "";
  $("actions").replaceChildren();
  if (!failed) button("Revoke admission","withdraw",true);
  if (status === "refused") {
    button("Try an admitted subject", () => {
      $("test").value = "exact";
      submit(setup());
    });
  } else if (failed) button("New request",null);
  else if (status === "pending") {
    button("Deny","deny",true);
    button("Approve","approve");
  } else if (status === "approved") button("Apply policy","apply");
  else if (status === "provisioning") button("Verify access","verify");
  else if (status === "verified") button("Issue grant","issue");
  else if (live) {
    button("Revoke grant","revoke",true);
    button("Run test read","read");
  }
  if (!failed) timer = setTimeout(render, Math.max(50, deadline * 1000 - Date.now() + 50));
  inspect();
}

function inspect() {
  $("count").textContent = run.decisions.length;
  all("[data-tab]").forEach(b => b.setAttribute("aria-pressed",String(tab === b.dataset.tab)));
  const parts = JSON.stringify(run[tab],null,2).split(/("(?:[^"\\]|\\.)*")(?=:)/g);
  $("json").replaceChildren(...parts.map((p,i) => {
    if (!(i % 2)) return document.createTextNode(p);
    const key = document.createElement("b");
    key.textContent = p;
    return key;
  }));
  $("json").scrollTop = tab === "decisions" ? $("json").scrollHeight : 0;
}

async function init() {
  const res = await fetch("/api/examples");
  if (!res.ok) throw new Error("Cannot load examples.");
  config = await res.json();
  if (config.model) $("example").add(new Option("Write a custom goal…", "-1"));
  config.options.forEach((opt,i) => $("example").add(new Option(opt.title + " · " + opt.field, i)));
  $("goal").readOnly = !config.model;
  $("goal").value = config.options[0].description;
  $("goal").placeholder = "Describe one read in your own words…";
  $("example").onchange = () => {
    $("goal").value = config.options[Number($("example").value)]?.description || "";
    $("goal").focus();
    setup();
  };
  $("form").oninput = e => { if (e.target !== $("example")) setup(); };
  $("form").onsubmit = e => { e.preventDefault(); submit(setup()); };
  $("restart").onclick = () => {
    if (!active) return;
    $("goal").value = active.goal;
    $("form").elements.approval.value = active.approval;
    $("form").elements.provisioning.value = active.provisioning;
    $("test").value = active.test;
    submit(setup());
  };
  all("[data-tab]").forEach(b => b.onclick = () => { tab = b.dataset.tab; inspect(); });
  $("copy").onclick = async () => {
    try {
      await navigator.clipboard.writeText($("json").textContent);
      $("copy").textContent = "Copied";
    } catch { $("copy").textContent = "Select JSON to copy"; }
    setTimeout(() => $("copy").textContent = "Copy JSON",1800);
  };
  $("download").onclick = () => {
    const link = document.createElement("a");
    link.href = URL.createObjectURL(new Blob([$("json").textContent + "\n"],{type:"application/json"}));
    link.download = tab === "artifact" ? "integration.json" : tab + ".json";
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href),1000);
  };
  await submit(setup());
}
init().catch(e => { $("error").hidden = false; $("error").textContent = e.message; });
