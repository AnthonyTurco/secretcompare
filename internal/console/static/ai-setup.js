"use strict";
function setupAI({ request, show, initial, apply }) {
  const providers = {
    builtin: "Built-in guidance",
    ollama: "Local Ollama",
    azure: "Azure OpenAI",
    bedrock: "Amazon Bedrock",
    enterprise: "Enterprise gateway",
  };
  const fields = {
    builtin: [],
    ollama: [],
    azure: ["resource", "auth", "subscription", "resourceGroup", "clientID"],
    bedrock: ["region", "profile", "role"],
    enterprise: [],
  };
  let { provider, model, connection: c } = structuredClone(initial),
    step = 0,
    info = {},
    tested = false,
    names = [];
  const dialog = $("aiDialog"),
    root = $("aiModal"),
    abort = new AbortController();
  show("Configure AI Advisor", "");
  dialog.addEventListener("close", () => abort.abort(), { once: true });
  function reset() {
    tested = false;
    names = [];
  }
  function status(text) {
    $("aiStatus").textContent = text;
  }
  async function run(fn) {
    const pane = $("aiPane");
    pane.disabled = true;
    status("Working…");
    try {
      await fn();
    } catch (e) {
      if (pane.isConnected) status(e.message);
    } finally {
      pane.disabled = false;
    }
  }
  function payload(operation) {
    return { operation, provider, connection: c };
  }
  function destination() {
    switch (provider) {
      case "azure":
        return c.resource + ".openai.azure.com";
      case "bedrock":
        return "Bedrock · " + c.region;
      case "enterprise":
        return info.host;
      default:
        return providers[provider];
    }
  }
  function configure() {
    if (provider === "ollama")
      return `<p>Use the trusted Ollama service on port 11434. Discovery lists installed models and never downloads a model. Remote entries are excluded.</p>`;
    if (provider === "enterprise")
      return info.host
        ? `<p>Approved host <strong>${esc(info.host)}</strong></p><p>Server authentication · ${info.auth === "api-key" ? "API key" : "Bearer token"}</p><p>${info.discovery ? "Model discovery enabled" : "Pinned deployment"} · ${esc(info.model)}</p>`
        : `<p>Ask your administrator to set SECRETCOMPARE_AI_ENDPOINT to the full HTTPS chat completions URL, SECRETCOMPARE_AI_MODEL and SECRETCOMPARE_AI_KEY on the console server. SECRETCOMPARE_AI_AUTH accepts bearer or api-key. Restart the console.</p>`;
    const field = (key, label, hint = "") =>
      `<label>${label}<input id="cfg-${key}" data-field="${key}" placeholder="${hint}" value="${esc(c[key])}" maxlength="520" autocomplete="off"></label>`;
    if (provider === "bedrock")
      return `<p>Use the console’s default AWS credentials or a named AWS profile. An optional role is assumed before contacting Bedrock.</p><div class="aiPair">${field("region", "AWS region", "us-east-1")}${field("profile", "AWS profile (optional)", "Default credential chain")}</div>${field("role", "IAM role ARN (optional)", "arn:aws:iam::123456789012:role/Advisor")}<p>Inference profiles can route requests across regions. Check your data residency policy.</p>`;
    return `<div class="aiPair"><label>Authentication<select id="cfg-auth"><option value="entra">Microsoft Entra · DefaultAzureCredential</option><option value="managed">Managed identity</option><option value="api-key">Server API key</option></select></label>${field("resource", "Azure OpenAI resource name", "contoso-ai")}</div>
${c.auth === "managed" ? field("clientID", "Managed identity client ID (optional)", "System-assigned by default") : ""}
${c.auth === "api-key" ? `<p>${info.azureResource ? "Key configured for " + esc(info.azureResource) : "Set SECRETCOMPARE_AZURE_AI_RESOURCE and SECRETCOMPARE_AZURE_AI_KEY on the server."} Deployment discovery uses a separate default Entra identity.</p>` : ""}
<p>Enter both fields below for deployment discovery, or skip them to enter a deployment name manually.</p>
<div class="aiPair">${field("subscription", "Subscription ID")}${field("resourceGroup", "Resource group")}</div>`;
  }
  function valid() {
    const guid =
      /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i;
    if (c.clientID && (c.auth !== "managed" || !guid.test(c.clientID)))
      throw Error("Enter a valid managed identity client ID.");
    if (c.subscription && !guid.test(c.subscription))
      throw Error("Enter a valid subscription ID.");
    if (
      c.resourceGroup &&
      (!/^[a-zA-Z0-9_.()-]{1,90}$/.test(c.resourceGroup) ||
        c.resourceGroup.endsWith("."))
    )
      throw Error("Check the resource group.");
    if (c.profile && !/^[A-Za-z0-9_+=,.@-]{1,128}$/.test(c.profile))
      throw Error("Check the AWS profile name.");
    if (
      c.role &&
      !/^arn:aws:iam::[0-9]{12}:role\/[A-Za-z0-9+=,.@_/-]{1,512}$/.test(c.role)
    )
      throw Error("Enter a valid IAM role ARN.");

    if (provider === "enterprise") return !!info.host;
    if (provider === "azure")
      return (
        /^[A-Za-z0-9][A-Za-z0-9-]{0,62}$/.test(c.resource || "") &&
        ["entra", "managed", "api-key"].includes(c.auth) &&
        (c.auth !== "api-key" ||
          c.resource.toLowerCase() === info.azureResource?.toLowerCase())
      );
    if (provider === "bedrock")
      return /^(us|eu|ap|ca|me|af|sa|il|mx)-[a-z]+-[1-9][0-9]?$/.test(
        c.region || "",
      );
    return true;
  }
  function render() {
    const remote = !["builtin", "ollama"].includes(provider),
      pinned = provider === "enterprise" && !info.discovery;
    const steps = ["Provider", "Connection", "Model", "Review"];
    let body = "";
    if (step === 0)
      body = `<label>Provider<select id="aiProvider">${Object.entries(providers)
        .map(([k, v]) => `<option value="${k}">${v}</option>`)
        .join("")}</select></label>
<p>Built-in guidance works offline. Choose a model for natural-language questions. Credentials stay with the console host.</p>
<label>Load AI profile (optional)<input id="aiLoad" type="file" accept=".json"></label><p>Review imported settings before connecting. Never load an untrusted profile.</p>`;
    if (step === 1) body = configure();
    if (step === 2) {
      const manual = provider !== "ollama" && !pinned;
      body = `<p>${esc(destination())} · ${esc(providers[provider])}</p>
${pinned ? "" : `<button class="outline" id="aiDiscover">${provider === "azure" ? "Find deployments" : provider === "ollama" ? "Find local models" : "Find models"}</button>`}
<label>${provider === "azure" ? "Deployment name" : provider === "bedrock" ? "Model or inference profile ID" : "Model"}${manual ? `<input id="aiModel" list="aiNames" value="${esc(model)}" placeholder="Discover or type a name"><datalist id="aiNames"></datalist>` : `<select id="aiModel" ${pinned ? "disabled" : ""}></select>`}</label>
${manual && names.length ? `<label>Discovered options<select id="aiChoices"></select></label>` : ""}
<p>Choose a chat model with JSON schema support. Discovery does not verify inference access.</p>
<div class="aiTest"><button class="outline" id="aiTest">Test connection</button><span>Optional · Sends a fixed test prompt without report data. Provider charges may apply.</span></div>`;
    }
    if (step === 3)
      body = `<h3>${esc(destination())}</h3><p>${esc(model)} · ${tested ? "Connection tested" : "Connection not tested"}</p>
<p>Only questions you submit use this model. It receives your exact words. Advice may include counts, priority and verification, assignment, scope and environment flags. Never type secrets or identifiers.</p>
${remote ? `<div id="aiRemote"><label><input type="checkbox" id="aiConsent"> I approve sending questions and summary facts to this provider for this report. Charges and provider retention policies may apply.</label></div>` : ""}
<p>Saved profiles contain connection metadata. Keep files private. Keys and consent are excluded.</p>`;
    root.innerHTML = `<fieldset id="aiPane"><div class="aiStages">${steps.map((s, i) => `<span ${step === i ? 'aria-current="step"' : ""}>${i + 1} ${s}</span>`).join("")}</div><h2 tabindex="-1">${steps[step]} · ${step ? esc(providers[provider]) : "Choose how to answer questions"}</h2>${body}<p role="status" id="aiStatus"></p>
<div class="aiActions"><button class="link" id="aiBack">${step ? "← Back" : "Cancel"}</button>${step === 3 ? '<button class="outline" id="aiSave">Save profile</button>' : ""}<button class="solid" id="aiEnable">${step === 3 || provider === "builtin" ? "Apply settings" : "Continue →"}</button></div></fieldset>`;
    root.querySelector("h2").focus();
    $("aiBack").onclick = () => {
      if (!step) return dialog.close();
      step--;
      render();
    };
    if (!step) {
      $("aiProvider").value = provider;
      $("aiProvider").onchange = (e) => {
        provider = e.target.value;
        model = "";
        c = provider === "azure" ? { auth: "entra" } : {};
        reset();
        render();
      };
      $("aiLoad").onchange = (e) =>
        run(async () => {
          const file = e.target.files[0];
          if (!file || file.size > 8192)
            throw Error("Choose a small AI profile.");
          let data;
          try {
            data = JSON.parse(await file.text());
          } catch {
            throw Error("Invalid AI profile.");
          }
          if (abort.signal.aborted) return;
          if (
            !data ||
            data.version !== 1 ||
            typeof data.provider !== "string" ||
            !Object.hasOwn(fields, data.provider) ||
            data.provider === "builtin" ||
            typeof data.model !== "string" ||
            !/^[A-Za-z0-9][A-Za-z0-9._:/-]{0,149}$/.test(data.model) ||
            !data.connection ||
            typeof data.connection !== "object" ||
            Array.isArray(data.connection) ||
            Object.keys(data).length !== 4 ||
            Object.entries(data.connection).some(
              ([k, v]) =>
                !fields[data.provider].includes(k) ||
                typeof v !== "string" ||
                v.length > 520,
            )
          )
            throw Error("Invalid AI profile. Use a file saved by this wizard.");
          provider = data.provider;
          model = data.model;
          c = data.connection;
          reset();
          render();
          status("Profile loaded. Review the connection before continuing.");
        });
    }
    if (step === 1) {
      root.querySelectorAll("[data-field]").forEach(
        (el) =>
          (el.oninput = () => {
            c[el.dataset.field] = el.value.trim();
            reset();
          }),
      );
      if ($("cfg-auth")) {
        $("cfg-auth").value = c.auth;
        $("cfg-auth").onchange = (e) => {
          c.auth = e.target.value;
          delete c.clientID;
          if (c.auth === "api-key") c.resource = info.azureResource || "";
          reset();
          render();
        };
      }
    }
    if (step === 2) {
      const options = $("aiNames") || $("aiModel");
      if (provider === "ollama")
        options.add(new Option("Select an installed model", ""));
      for (const name of new Set([...names, model].filter(Boolean)))
        options.append(new Option(name, name));
      if ($("aiChoices")) {
        $("aiChoices").add(new Option("Select a result", ""));
        for (const name of names) $("aiChoices").add(new Option(name, name));
        $("aiChoices").onchange = (e) => {
          $("aiModel").value = e.target.value;
          $("aiModel").oninput();
        };
      }
      $("aiModel").value = model;
      $("aiModel").oninput = () => {
        model = $("aiModel").value.trim();
        tested = false;
        status("");
        $("aiTest").disabled = !model;
      };
      $("aiTest").disabled = !model;
      if ($("aiDiscover"))
        $("aiDiscover").onclick = () =>
          run(async () => {
            if (provider === "azure" && (!c.subscription || !c.resourceGroup))
              throw Error(
                "Go back and enter a subscription ID and resource group to discover deployments.",
              );
            names = await request(payload("discover"), abort.signal);
            if (abort.signal.aborted) return;
            if (provider === "ollama" && !names.includes(model)) {
              model = "";
              tested = false;
            }
            render();
            status(names.length + " options found.");
          });
      $("aiTest").onclick = () =>
        run(async () => {
          tested = false;
          await request(
            { ...payload("test"), model, consent: true },
            abort.signal,
          );
          if (abort.signal.aborted) return;
          tested = true;
          status("Connection successful.");
        });
    }
    if (step === 3) {
      $("aiSave").onclick = () =>
        download(
          "advisor-profile.json",
          JSON.stringify(
            { version: 1, provider, model, connection: c },
            null,
            2,
          ),
          "application/json",
        );
      if (remote) {
        $("aiEnable").disabled = true;
        $("aiConsent").onchange = (e) =>
          ($("aiEnable").disabled = !e.target.checked);
      }
    }
    $("aiEnable").onclick = () =>
      run(async () => {
        if (provider === "builtin") return apply("builtin", "", {}, "");
        if (step === 0 && remote) {
          info = await request({ operation: "info" }, abort.signal);
          if (abort.signal.aborted) return;
        }
        if (step === 1) {
          if (!valid())
            throw Error("Check the region, resource or server configuration.");
          if (pinned || (provider === "enterprise" && !model))
            model = info.model;
        }
        if (step === 2) {
          if (
            (provider === "azure" &&
              !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(model)) ||
            (provider === "bedrock" && model.includes("/")) ||
            !/^[A-Za-z0-9][A-Za-z0-9._:/-]{0,149}$/.test(model)
          )
            throw Error("Choose a valid model or deployment.");
          if (provider === "ollama") {
            await request({ ...payload("check"), model }, abort.signal);
            if (abort.signal.aborted) return;
          }
        }
        if (step === 3)
          return apply(provider, model, c, remote ? destination() : "");
        step++;
        render();
      });
  }
  render();
}
