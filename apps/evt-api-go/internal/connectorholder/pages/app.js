"use strict";
(() => {
  const byId = id => document.getElementById(id);
  const message = text => { byId("message").textContent = text; };
  const ref = location.hash.slice(1) || history.state?.cveraPrivateRef || "";
  const valid = /^[A-Za-z0-9_-]{43}$/.test(ref);
  history.replaceState(valid ? {cveraPrivateRef:ref} : null, "", location.pathname);
  function download(value,name) {
    const blob = URL.createObjectURL(new Blob([JSON.stringify(value,null,2)+"\n"],{type:"application/json"}));
    const link = document.createElement("a");link.href = blob;link.download = name;link.click();setTimeout(()=>URL.revokeObjectURL(blob),1000);
  }
  async function post(path, body) {
    const response = await fetch(path, {method:"POST",headers:{"Content-Type":"application/json"},credentials:"same-origin",cache:"no-store",redirect:"error",body:JSON.stringify(body)});
    if (!response.ok) {
      if (response.status === 401) throw Error("Sign in to the correct active Cvera account, then reload.");
      if (response.status === 410) throw Error("This request expired. Ask the recipient to create a new request.");
      if (response.status === 429) throw Error("Service capacity is temporarily limited. Wait before reloading; do not sign a second proof.");
      if (response.status === 503) throw Error("Verification is not currently ready. Preserve existing files and reconcile before retrying.");
      throw Error("This request or receipt is unavailable to this account. No successful action is confirmed.");
    }
    return response.json();
  }
  if (document.body.dataset.page === "connections") {
    async function loadConnections() {
      try {
        const rows = await post("/mcp03/connections/list",{});
        if (!Array.isArray(rows) || rows.length > 8) throw Error("Connection information is temporarily unavailable.");
        byId("connections").replaceChildren();
        for (const row of rows) {
          if (!/^[A-Za-z0-9_-]{43}$/.test(row.connectionRef) || typeof row.callbackHost !== "string") throw Error("Connection information is temporarily unavailable.");
          const item = document.createElement("li"), label = document.createElement("p"), button = document.createElement("button");
          label.textContent = row.callbackHost + " · " + (row.active ? "Connected" : "Disconnected") + " · expires " + new Date(row.expires*1000).toLocaleString();
          button.textContent = row.active ? "Disconnect" : "Disconnected";button.disabled = !row.active;
          button.addEventListener("click",async () => {button.disabled = true;try {await post("/mcp03/connections/disconnect",{connectionRef:row.connectionRef});await loadConnections();} catch(e) {message(e.message);}});
          item.append(label,button);byId("connections").append(item);
        }
        message(rows.length ? "Existing account connections loaded." : "No verification clients are connected to this account.");
      } catch(e) {message(e.message);}
    }
    byId("reload").addEventListener("click",loadConnections);loadConnections();return;
  }
  if(document.body.dataset.page==="holder")byId("download-profile").addEventListener("click",async()=>{
    try{download(await post("/mcp03/holder/profile",{}),"cvera-holder-profile.json");message("Account-specific holder profile downloaded. Install it through the approved Cvera holder client; it does not issue a credential or authorize disclosure.");}catch(e){message(e.message);}
  });
  if (!valid) { message("You can prepare your holder profile here. To share a credential, open the complete private Cvera request link."); byId("reload").disabled = true; return; }
  if (document.body.dataset.page === "holder") {
    let digest, expires = 0;
    async function load() {
      try {
        const c = await post("/mcp03/holder/context",{transactionRef:ref});
        for (const [id,value] of Object.entries({recipient:c.recipient,client:c.aiClient,purpose:c.purpose,disclosure:c.disclosurePolicy,expires:new Date(c.expires*1000).toLocaleString()})) byId(id).textContent = value;
        expires = c.expires;byId("context").hidden = false;message("Review the recipient and disclosure before preparing a handoff.");
      } catch(e) {message(e.message);}
    }
    byId("reload").addEventListener("click",load);
    byId("credential").addEventListener("change",async event => {
      digest = undefined;byId("prepare").disabled = true;
      const file = event.target.files[0];if (!file) return;
      if (file.size > 524288) {message("This credential exceeds the supported private file size.");return;}
      const text = (await file.text()).replace(/\r?\n$/,"");
      if (!/^[-_A-Za-z0-9]+\.[-_A-Za-z0-9]+\.[-_A-Za-z0-9]+~$/.test(text)) {message("Choose the existing fully disclosed Cvera credential file. Private keys and evidence are not accepted.");return;}
      const bytes = await crypto.subtle.digest("SHA-256",new TextEncoder().encode(text));
      digest = Array.from(new Uint8Array(bytes),b=>b.toString(16).padStart(2,"0")).join("");byId("prepare").disabled = false;message("Credential selected locally. No credential contents have been sent.");
    });
    byId("prepare").addEventListener("click",async () => {
      byId("prepare").disabled = true;
      try {
        if (!digest || Date.now() >= expires*1000) throw Error("This request expired or no credential was selected.");
        const h = await post("/mcp03/holder/select",{transactionRef:ref,credentialDigest:digest});
        download(h,"cvera-private-handoff.json");
        byId("decline").disabled = false;byId("handoff-help").hidden = false;message("Private handoff prepared. Credential disclosure still requires fresh native authorization.");
      } catch(e) {message(e.message);byId("prepare").disabled = false;}
    });
    byId("decline").addEventListener("click",async () => {
      try {await post("/mcp03/holder/decline",{transactionRef:ref});byId("decline").disabled = true;byId("prepare").disabled = true;message("Handoff cancelled. No new verification result is authorized by this request.");} catch(e) {message(e.message);}
    });
    load();
  } else {
    async function load() {
      try {
        const r = await post("/mcp03/receipt/read",{receiptRef:ref});byId("result").textContent = JSON.stringify(r.outcome,null,2);
        byId("claims").textContent = r.issuerAssertedClaims ? JSON.stringify(r.issuerAssertedClaims,null,2) : "No accepted claim context is available for this result.";
        byId("receipt").hidden = false;message(r.outcome && r.outcome.synthetic ? "SYNTHETIC DEMONSTRATION ONLY. Automated sample participant; no real person's role, evidence or human approval is represented." : "Private point-in-time receipt loaded.");
      } catch(e) {message(e.message);byId("receipt").hidden = true;}
    }
    byId("reload").addEventListener("click",load);
    byId("delete").addEventListener("click",async () => {
      try {await post("/mcp03/receipt/delete",{receiptRef:ref});byId("claims").textContent = "";byId("result").textContent = "";byId("receipt").hidden = true;message("The private connector copy was deleted. Original protected records remain unchanged.");} catch(e) {message(e.message);}
    });
    load();
  }
})();
