"use strict";
const words = (value) => value.split(/[\s,]+/).filter(Boolean);
function settings() {
  const aws = $("aws").checked,
    azure = $("azure").checked;
  const config = { run: { max_secrets: Number($("cap").value) } };
  if (!aws && !azure) throw Error("Choose at least one cloud.");
  if (aws) {
    const mode = $("mode").value,
      role = $("role").value.trim();
    const ids = words($("accounts").value);
    if (mode === "explicit" && !ids.length)
      throw Error("Enter at least one AWS account ID.");
    if (
      (mode === "organization" || ids.length > 1) &&
      !role.includes("{{account_id}}")
    )
      throw Error(
        "Use a role template containing {{account_id}} for multiple accounts or Organizations.",
      );
    if (!$("all").checked && !words($("regions").value).length)
      throw Error("Specify at least one region.");
    config.run.regions = $("all").checked ? [] : words($("regions").value);
    config.discovery = {
      mode,
      role_arn_template: role,
      external_id: $("external").value,
    };
    config.identity = { profile: $("profile").value.trim() };
    if (mode === "organization") config.discovery.include_account_ids = ids;
    if (mode === "explicit")
      config.accounts = ids.map((account_id) => ({ account_id }));
  }
  if (azure) {
    config.azure = subscriptions();
    if (!config.azure.length) throw Error("Enter an Azure subscription UUID.");
  }
  return {
    config,
    allRegions: aws && $("all").checked,
    normalize: $("normalize").checked,
    jsonFields: $("fields").checked,
    verify: $("verify").checked,
    assertReadOnly: aws && $("readonly").checked,
    minLength: Number($("min").value),
  };
}

function subscriptions() {
  return $("subs")
    .value.split(/\n/)
    .filter((l) => l.trim())
    .map((line) => {
      const [id, vaults = "", ...extra] = line.split(":");
      if (extra.length || (line.includes(":") && !words(vaults).length))
        throw Error(
          "Enter vault names after the colon or omit the colon for all vaults.",
        );
      return { subscription_id: id.trim(), vaults: words(vaults) };
    });
}
const stages = [
  "Providers",
  "Identity",
  "Discovery",
  "Scope",
  "Comparison",
  "Review",
  "Execution",
  "Results",
];
const titles = [
  "Choose cloud providers",
  "Connect your identities",
  "Find accounts and subscriptions",
  "Set the scan scope",
  "Choose comparison rules",
  "Review and run",
  "Scanning your inventory",
];
const panes = [...document.querySelectorAll(".step")];
let step = 0;
function message(text = "") {
  $("formError").hidden = !text;
  $("formError").textContent = text;
  if (text) $("formError").scrollIntoView({ block: "nearest" });
  $("feedback").textContent = "";
}
function showStep(n) {
  step = n;
  message();
  panes.forEach((s, i) => (s.hidden = i !== n));
  document
    .querySelectorAll("[data-cloud]")
    .forEach((e) => (e.hidden = !$(e.dataset.cloud).checked));
  $("steps").innerHTML = stages
    .map(
      (s, i) =>
        "<li " +
        (i === n ? 'aria-current="step"' : i < n ? 'class="done"' : "") +
        "><span>" +
        (i < n ? "✓" : i + 1) +
        "</span>" +
        s +
        "</li>",
    )
    .join("");
  $("stepNumber").textContent = "Step " + (n + 1) + " of 8";
  $("wizardTitle").textContent = titles[n];
  $("back").hidden = n === 0 || n === 6;
  $("start").hidden = n === 6;
  $("start").textContent = n === 5 ? "Run scan" : "Continue →";
  $("resetWizard").hidden = n === 6;
  $("orgTools").hidden = $("mode").value !== "organization";
  $("regions").disabled = $("all").checked;
  if (n === 3 && $("azure").checked) {
    const ids = subscriptions().map((s) => s.subscription_id);
    $("vaultSub").replaceChildren(...ids.map((id) => new Option(id, id)));
    selectSubscription();
  }
  if (n === 5) review();
  $("stage").scrollTop = 0;
  $("wizardTitle").focus({ preventScroll: true });
}
function resetChecks() {
  $("awsCheck").textContent = "";
  $("azureCheck").textContent = "";
  for (const id of ["awsList", "azureList", "vaultList"])
    $(id).replaceChildren();
}
function resetForm() {
  $("scope").reset();
  resetChecks();
  $("profileHint").textContent =
    "Open a trusted local profile to restore your settings.";
  showStep(0);
}
$("new").onclick = () => {
  $("setup").showModal();
  resetChecks();
  showStep(0);
};
$("resetWizard").onclick = resetForm;
$("close").onclick = () => $("setup").close();
$("setup").oncancel = (e) => {
  if (progress) e.preventDefault();
};
$("setup").onclose = () => {
  $("external").value = "";
};
$("back").onclick = () => showStep(step - 1);
$("mode").onchange = () => {
  $("orgTools").hidden = $("mode").value !== "organization";
  $("awsList").replaceChildren();
};
$("all").onchange = () => ($("regions").disabled = $("all").checked);
$("profile").oninput = resetChecks;
$("accounts").oninput = () => $("awsList").replaceChildren();
$("subs").oninput = () => $("azureList").replaceChildren();
$("vaultSub").onchange = selectSubscription;
function selectSubscription() {
  $("vaultNames").value = subscriptions()
    .find((s) => s.subscription_id === $("vaultSub").value)
    .vaults.join(", ");
  $("vaultList").replaceChildren();
}
function setVaultNames() {
  const rows = subscriptions();
  const row = rows.find((s) => s.subscription_id === $("vaultSub").value);
  row.vaults = words($("vaultNames").value);
  writeSubscriptions(rows);
}
$("vaultNames").oninput = () => {
  $("vaultList").replaceChildren();
  setVaultNames();
};
function writeSubscriptions(rows, clear = true) {
  $("subs").value = rows
    .map(
      (s) =>
        s.subscription_id +
        (s.vaults.length ? " : " + s.vaults.join(", ") : ""),
    )
    .join("\n");
  if (clear) $("azureList").replaceChildren();
}

function validateInventory() {
  if ($("aws").checked) {
    const ids = words($("accounts").value);
    if ($("mode").value === "explicit" && !ids.length)
      throw Error("Enter an AWS account ID or choose AWS Organizations.");
    if (
      ids.some((id) => !/^\d{12}$/.test(id)) ||
      uniq(ids).length !== ids.length
    )
      throw Error("Use unique 12-digit account IDs.");
    if (
      ($("mode").value === "organization" || ids.length > 1) &&
      !$("role").value.includes("{{account_id}}")
    )
      throw Error(
        "Go back to Identity and enter a role template containing {{account_id}}.",
      );
  }
  if ($("azure").checked) {
    const ids = subscriptions().map((s) => s.subscription_id.toLowerCase());
    if (
      !ids.length ||
      ids.some(
        (id) => !/^([0-9a-f]{8}-)([0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(id),
      ) ||
      uniq(ids).length !== ids.length
    )
      throw Error("Enter one unique Azure subscription UUID per line.");
  }
}
function review() {
  const s = settings(),
    rows = [];
  if (s.config.discovery) {
    rows.push(
      [
        "AWS identity",
        ($("profile").value.trim() || "Default profile") +
          " · " +
          ($("awsCheck").textContent || "Sign-in unchecked"),
      ],
      ["Role", $("role").value.trim() || "Current identity"],
      ["External ID", $("external").value ? "Provided" : "None"],
      [
        "AWS scope",
        ($("mode").value === "organization" ? "Organizations · " : "") +
          ($("accounts").value.trim() || "All active accounts"),
      ],
      [
        "Regions",
        s.allRegions ? "All enabled regions" : s.config.run.regions.join(", "),
      ],
      ["IAM simulation", s.assertReadOnly ? "On" : "Off"],
    );
  }
  if (s.config.azure) {
    rows.push([
      "Azure identity",
      $("azureCheck").textContent || "Sign-in unchecked",
    ]);
    for (const sub of s.config.azure)
      rows.push([
        "Subscription",
        sub.subscription_id +
          " · " +
          (sub.vaults.join(", ") || "All visible vaults"),
      ]);
  }
  rows.push(
    [
      "Limits",
      (s.config.run.max_secrets || "Unlimited") +
        " secrets · " +
        s.minLength +
        " minimum bytes",
    ],
    [
      "Comparison",
      [
        s.jsonFields ? "JSON string fields" : "Whole values",
        s.normalize ? "Normalized" : "Exact",
        s.verify ? "Verify matches" : "No second read",
      ].join(" · "),
    ],
  );
  const broad = [];
  if (
    s.config.discovery?.mode === "organization" &&
    !s.config.discovery.include_account_ids.length
  )
    broad.push("all active AWS accounts");
  if (s.config.azure?.some((sub) => !sub.vaults.length))
    broad.push("all visible vaults in subscriptions without a vault filter");
  $("approveAll").checked = false;
  $("broadScope").hidden = !broad.length;
  $("scopeWarning").textContent =
    "Include " + broad.join(" and ") + " at scan time.";
  $("review").innerHTML = rows
    .map(([name, val]) => "<dt>" + esc(name) + "</dt><dd>" + esc(val) + "</dd>")
    .join("");
}
async function task(fn) {
  if (progress) return;
  message();
  progress = new AbortController();
  const controls = [
    ...$("scope").querySelectorAll("input,select,textarea,button"),
  ].filter((el) => !el.disabled && el.id !== "cancel");
  for (const c of controls) c.disabled = true;
  $("cancel").hidden = false;
  $("cancel").textContent = step === 6 ? "Cancel scan" : "Cancel";
  try {
    await fn();
  } catch (err) {
    if (step === 6) showStep(5);
    message(
      err.name === "AbortError"
        ? "Cancelled. The previous report is unchanged."
        : err.message,
    );
  } finally {
    progress = null;
    for (const c of controls) c.disabled = false;
    $("regions").disabled = $("all").checked;
    $("cancel").hidden = true;
  }
}
$("cancel").onclick = () => progress?.abort();
async function call(path, body) {
  if (!key) throw Error("Open the original private link printed by the CLI.");
  const r = await fetch("/api/" + path, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-Session": key,
      Accept: path === "scan" ? "application/x-ndjson" : "*/*",
    },
    body: JSON.stringify(body),
    signal: progress.signal,
  });
  if (!r.ok) throw Error(await r.text());
  return r;
}

function choices(kind, items) {
  const aws = kind === "accounts",
    az = kind === "subscriptions";
  const list = $(aws ? "awsList" : az ? "azureList" : "vaultList");
  const field = $(aws ? "accounts" : "vaultNames");
  const selected = new Set(
    (az
      ? subscriptions().map((s) => s.subscription_id)
      : words(field.value)
    ).map((x) => x.toLowerCase()),
  );
  list.replaceChildren();
  if (!items.length) {
    $("feedback").textContent =
      "No visible entries. Review access or enter the scope manually.";
    return;
  }
  const hint = document.createElement("small");
  hint.textContent = az
    ? "Select subscriptions to add them."
    : "No selection means all. Select entries to restrict scope.";
  list.append(hint);
  for (const item of items) {
    const label = document.createElement("label"),
      box = document.createElement("input");
    box.type = "checkbox";
    box.checked = selected.has(item);
    box.onchange = () => {
      if (az) {
        const rows = subscriptions().filter(
          (s) => s.subscription_id.toLowerCase() !== item,
        );
        if (box.checked) rows.push({ subscription_id: item, vaults: [] });
        writeSubscriptions(rows, false);
      } else {
        if (box.checked) selected.add(item);
        else selected.delete(item);
        field.value = [...selected].join(", ");
        if (!aws) setVaultNames();
      }
    };
    label.append(box, item);
    list.append(label);
  }
}
for (const [id, kind] of Object.entries({
  checkAWS: "aws",
  checkAzure: "azure",
  findAWS: "accounts",
  findAzure: "subscriptions",
  findVaults: "vaults",
})) {
  $(id).onclick = () =>
    task(async () => {
      const check = kind === "aws" || kind === "azure";
      if (check) $(kind + "Check").textContent = "";
      $("feedback").textContent = "Contacting provider…";
      if (kind === "subscriptions") subscriptions();
      const r = await call("discover", {
        kind,
        profile: $("profile").value.trim(),
        subscription: $("vaultSub").value,
      });
      const { items } = await r.json();
      $("feedback").textContent = "";
      if (check)
        $(kind + "Check").textContent =
          kind === "aws" ? "Base account " + items[0] : "Azure token acquired";
      else choices(kind, items);
    });
}
// Only these fields round-trip. Never restore executable settings or credentials.
const profileFields = [
  "aws",
  "azure",
  "cap",
  "min",
  "fields",
  "normalize",
  "verify",
  "profileName",
];
const awsFields = [
  "profile",
  "mode",
  "accounts",
  "role",
  "regions",
  "all",
  "readonly",
];
function fieldNames(aws, azure) {
  return [
    ...profileFields,
    ...(aws ? awsFields : []),
    ...(azure ? ["subs"] : []),
  ];
}
$("saveProfile").onclick = () => {
  message();
  const name = $("profileName").value.trim();
  if (!name) {
    message("Enter a profile name first.");
    return;
  }
  const fields = {};
  for (const id of fieldNames($("aws").checked, $("azure").checked)) {
    const el = $(id);
    fields[id] = el.type === "checkbox" ? el.checked : el.value;
  }
  download(
    name.replace(/[^a-z0-9_-]+/gi, "-") + ".scan-profile.json",
    JSON.stringify({ format: "secretcompare-profile-v1", fields }, null, 2),
    "application/json",
  );
  $("feedback").textContent =
    "Profile downloaded. Re-enter any external ID when reopening.";
};
$("openProfile").onclick = () => $("profileFile").click();
$("profileFile").onchange = async (e) => {
  const file = e.target.files[0];
  if (!file) return;
  e.target.value = "";
  try {
    if (file.size > 1048576) throw Error();
    const { format, fields } = JSON.parse(await file.text());
    if (format !== "secretcompare-profile-v1" || (!fields.aws && !fields.azure))
      throw Error();
    const ids = fieldNames(fields.aws, fields.azure);
    for (const id of ids) {
      const v = fields[id];
      if (
        typeof v !== ($(id).type === "checkbox" ? "boolean" : "string") ||
        (id !== "subs" && typeof v === "string" && /[\r\n]/.test(v))
      )
        throw Error();
    }
    if (fields.aws && !["explicit", "organization"].includes(fields.mode))
      throw Error();
    resetForm();
    for (const id of ids) {
      const el = $(id);
      if (el.type === "checkbox") el.checked = fields[id];
      else el.value = fields[id];
    }
    $("profileHint").textContent =
      fields.profileName + " · Loaded. Re-enter any external ID.";
  } catch {
    message(
      "Choose a valid Secret Compare .scan-profile.json file up to 1 MB.",
    );
  }
};
$("yaml").onclick = () =>
  task(async () => {
    const r = await call("config", settings());
    download("vaults.local.yaml", await r.text(), "text/yaml");
    $("feedback").textContent = "YAML downloaded. Keep this file private.";
  });
async function runScan() {
  $("phase").textContent = "Discovering scope and checking access…";
  $("meter").removeAttribute("value");
  $("liveCounts").textContent = "";
  const response = await call("scan", settings());
  const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
  let fragments = [];
  while (true) {
    const { value, done } = await reader.read();
    if (done)
      throw Error(
        "Scan ended before the report arrived. Check your sign-in and scope.",
      );
    // A large final report can span many chunks. Join it only once.
    const lines = value.split("\n");
    for (const line of lines.slice(0, -1)) {
      fragments.push(line);
      const event = JSON.parse(fragments.join(""));
      fragments = [];
      if (event.failed)
        throw Error(
          "Scan failed. Check sign-in, roles, permissions and scope.",
        );
      if (event.Report) {
        load(event.Report);
        $("setup").close();
        window.scrollTo(0, 0);
        return;
      }
      if (event.Verifying) {
        $("phase").textContent = "Verifying matches by reading them again…";
        $("meter").removeAttribute("value");
        continue;
      }
      $("phase").textContent =
        event.Done === event.Total ? "Preparing report…" : "Comparing secrets…";
      $("meter").max = event.Total || 1;
      $("meter").value = event.Done;
      $("liveCounts").textContent =
        num(event.Done) +
        " / " +
        num(event.Total) +
        " vaults processed · " +
        num(event.Scanned) +
        " secrets scanned · " +
        num(event.Gaps) +
        " vaults with gaps";
    }
    fragments.push(lines.at(-1));
  }
}
$("scope").onsubmit = (e) => {
  e.preventDefault();
  if (progress) return;
  try {
    if (step === 0 && !$("aws").checked && !$("azure").checked)
      throw Error("Choose one or both clouds.");
    if (step === 2) validateInventory();
    if (step === 3) settings();
    if (step === 4) {
      if (!$("cap").checkValidity() || !$("min").checkValidity())
        throw Error("Use whole numbers of zero or more.");
      task(async () => {
        await call("config", settings());
        showStep(5);
      });
      return;
    }
    if (step === 5) {
      if (!$("broadScope").hidden && !$("approveAll").checked)
        throw Error("Confirm the full scope above or go back to narrow it.");
      showStep(6);
      task(runScan);
      return;
    }
    showStep(step + 1);
  } catch (err) {
    message(err.message);
  }
};

$("profileName").onkeydown = (e) => {
  if (e.key === "Enter") {
    e.preventDefault();
    $("saveProfile").click();
  }
};
