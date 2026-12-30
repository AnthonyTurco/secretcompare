"use strict";
const Advisor = (() => {
  let current,
    mode = "aiRisk",
    pending,
    enterpriseHost = "",
    model = "";
  const modal = $("aiDialog"),
    panel = $("aiContent"),
    thread = $("aiThread");
  const modes = ["aiRisk", "aiSteps", "aiBrief"];
  const drafts = new Map();
  const countLocations = (list) =>
    new Set(list.flatMap((f) => f.members.map(Reporting.locationKey))).size;
  const coverageNote = () =>
    doc.meta.coverage_unknown
      ? "Coverage unknown. Check the original scan."
      : doc.meta.incomplete
        ? "Incomplete coverage. Resolve gaps before closing findings."
        : "Source reports complete coverage.";
  const scopeNote = () =>
    [
      sample ? "Example data" : "Scan " + doc.meta.run_id,
      isFiltered() ? "Filtered locations only" : "Loaded report",
      coverageNote(),
    ].join(" · ");
  const isOpen = (f) =>
    !["Resolved", "Accepted risk"].includes(owners.get(f.label)?.status);
  const metrics = (f) => {
    const env = uniq(f.members.map(Reporting.environment));
    const mixed =
      env.includes("Production") &&
      env.some((x) => ["Staging", "Development", "Test"].includes(x));
    return {
      locations: f.members.length,
      accounts: accounts(f).length,
      vaults: vaults(f).length,
      clouds: uniq(f.members.map(cloud)).length,
      mixed,
      verified: status(f) === "Verified",
      priority: priority(f),
      assigned: !!owners.get(f.label)?.owner,
    };
  };
  function why(f) {
    const m = metrics(f);
    return [
      !m.verified ? "Verify the match before planning a rotation." : "",
      m.mixed
        ? "Names suggest production and non-production reuse. Confirm the environments with the service owner."
        : "",
      m.clouds > 1
        ? "A shared value crosses AWS and Azure. Check whether both workloads authenticate to the same service."
        : m.accounts > 1
          ? "Sharing across account boundaries can couple independent workloads."
          : m.vaults > 1
            ? "Check whether the vaults are intentional replicas."
            : "Check for intentional aliases before separating credentials.",
      m.locations < originalGroup(f).members.length
        ? "Some locations are filtered out. Review the complete group before rotating."
        : "",
      "Reuse alone does not establish access, privileges or compromise.",
    ]
      .filter(Boolean)
      .join(" ");
  }
  function clear() {
    pending?.abort();
    pending = null;
    $("aiSend").disabled = false;
    thread.replaceChildren();
    $("aiQuestion").value = "";
  }
  function reset() {
    clear();
    drafts.clear();
    current = null;
    mode = "aiRisk";
    panel.replaceChildren();
    $("aiGroup").replaceChildren();
    if (modal.open) modal.close();
    $("aiModal").replaceChildren();
  }
  function show(title, html) {
    $("aiTitle").textContent = title;
    $("aiModal").innerHTML = html;
    modal.showModal();
  }
  $("aiClose").onclick = () => modal.close();
  function evidence() {
    show(
      "Evidence · " + current.label,
      table(
        ["Cloud", "Account", "Vault", "Secret", "Field"],
        current.members.map((m) => [
          cloud(m),
          m.account_id,
          m.vault_id,
          m.secret_name,
          m.field || "—",
        ]),
      ) +
        "<p>" +
        esc(scopeNote()) +
        "</p>",
    );
  }
  function analysis(f) {
    const m = metrics(f);
    const byAccount = new Map();
    for (const member of f.members) {
      const id = member.account_id;
      if (!byAccount.has(id))
        byAccount.set(id, { provider: cloud(member), n: 0 });
      byAccount.get(id).n++;
    }
    const bars = [...byAccount].sort((a, b) => b[1].n - a[1].n);
    const title = m.mixed
      ? "Review possible production and non-production reuse"
      : m.clouds > 1
        ? "One value spans AWS and Azure"
        : m.accounts > 1
          ? "One value spans multiple accounts"
          : m.locations === 1
            ? "One location matches your filters"
            : "Review reuse within this account";
    panel.innerHTML =
      "<h2>" +
      title +
      "</h2><p>" +
      plural(m.locations, "matching secret") +
      " in " +
      plural(m.vaults, "vault") +
      " across " +
      plural(m.accounts, "account") +
      '.</p><h3>Observed blast radius</h3><small>Matching secrets per account or subscription</small><div class="aiBars">' +
      bars
        .map(
          ([id, b]) =>
            '<div class="aiBar"><span>' +
            b.provider +
            " ··" +
            esc(id.slice(-4)) +
            '</span><progress class="' +
            b.provider.toLowerCase() +
            '" max="' +
            bars[0][1].n +
            '" value="' +
            b.n +
            '"></progress><b>' +
            b.n +
            "</b></div>",
        )
        .join("") +
      '</div><div class="aiNote"><strong>' +
      icon("ai-generate") +
      "Review guidance</strong><p>" +
      esc(why(f)) +
      "</p></div><small>" +
      esc(scopeNote()) +
      '</small><div class="aiActions"><button class="solid" id="aiReview">Review remediation plan →</button><button class="link" id="aiEvidence">View evidence</button></div>';
    $("aiEvidence").onclick = evidence;
    $("aiReview").onclick = () => $("aiSteps").click();
  }
  function steps(f) {
    const m = metrics(f);
    const tasks = [
      (m.verified
        ? "Confirm the affected versions"
        : "Verify the reported matches and address failed reads") +
        " across the full group. Identify consumers and document any intentional replication.",
      (m.mixed ? "Check the inferred environment boundary. " : "") +
        (m.priority === 1
          ? "Issue distinct credentials for independent accounts and services."
          : "Separate unrelated consumers and preserve required replicas."),
      "Stage replacements, test each consumer and its rollback path, then revoke the old credential after dependencies are confirmed.",
      "Rescan with verification enabled and the same scope. Resolve coverage gaps and document any approved exceptions.",
    ];
    if (!drafts.has(f)) drafts.set(f, new Set(tasks.keys()));
    const checked = drafts.get(f);
    panel.innerHTML =
      "<h2>Suggested actions</h2><p>Review the steps to include in a draft. No ticket will be submitted.</p>" +
      tasks
        .map(
          (t, i) =>
            '<label class="aiTask"><input type="checkbox" ' +
            (checked.has(i) ? "checked" : "") +
            ">" +
            esc(t) +
            "</label>",
        )
        .join("") +
      '<div class="aiActions"><button class="solid" id="aiDraft">Draft ticket</button><button class="link" id="aiBack">Back to analysis</button></div>';
    const update = () => {
      $("aiDraft").disabled = !checked.size;
      $("aiDraft").textContent = "Draft ticket · " + checked.size + " steps";
    };
    panel.querySelectorAll("input").forEach(
      (box, i) =>
        (box.onchange = () => {
          if (box.checked) checked.add(i);
          else checked.delete(i);
          update();
        }),
    );
    update();
    $("aiBack").onclick = () => $("aiRisk").click();
    $("aiDraft").onclick = () => {
      const text = [
        "Draft for review · " + f.label + " · P" + priority(f),
        scopeNote(),
        status(f) + " · " + category(f),
        "Owner: " + (owners.get(f.label)?.owner || "Unassigned"),
        why(f),
        ...tasks.filter((_, i) => checked.has(i)).map((t) => "☐ " + t),
      ].join("\n\n");
      show(
        "Review ticket draft",
        "<pre>" +
          esc(text) +
          '</pre><button class="solid" id="aiTicket">Download draft</button>',
      );
      $("aiTicket").onclick = () =>
        download("secretcompare-ticket.txt", text, "text/plain");
    };
  }
  function brief() {
    const locations = countLocations(groups),
      accts = uniq(groups.flatMap(accounts)).length;
    const open = groups.filter(isOpen),
      urgent = open.filter((f) => priority(f) === 1);
    const lines = [
      [
        "What we found",
        plural(groups.length, "reuse group") +
          " with " +
          plural(locations, "distinct matching location") +
          " across " +
          plural(accts, "account") +
          ". " +
          plural(groups.filter((f) => !metrics(f).verified).length, "group") +
          " require verification.",
      ],
      [
        "Why it matters",
        "Reuse can link the impact of one credential exposure across services. Counts reflect observed storage locations and do not establish compromise.",
      ],
      [
        "Decision requested",
        open.length
          ? "Confirm ownership of " +
            plural(
              open.filter((f) => !owners.get(f.label)?.owner).length,
              "unassigned open group",
            ) +
            ". Review " +
            plural(urgent.length, "open P1 group") +
            " first, then validate changes with a repeat scan."
          : "Check coverage and validate all closures before signing off.",
      ],
    ];
    panel.innerHTML =
      "<small>" +
      esc(scopeNote()) +
      '</small><h2>Executive brief</h2><div class="aiTotals">' +
      [
        [locations, "Affected secrets"],
        [accts, "Accounts"],
        [urgent.length, "Open P1"],
      ]
        .map(([n, s]) => "<div><b>" + num(n) + "</b>" + s + "</div>")
        .join("") +
      "</div>" +
      lines
        .map(([h, t]) => "<h3>" + h + "</h3><p>" + esc(t) + "</p>")
        .join("") +
      '<div class="aiActions"><button class="solid" id="aiDownload">Download brief</button></div>';
    $("aiDownload").onclick = () =>
      download(
        "secretcompare-brief.txt",
        [
          "Secret Compare · Executive brief · Draft for review",
          scopeNote(),
          ...lines.map((l) => l.join("\n")),
        ].join("\n\n"),
        "text/plain",
      );
  }
  function render() {
    if (!groups.includes(current))
      current = groups.includes(selected) ? selected : groups[0];
    for (const id of modes)
      $(id).setAttribute("aria-pressed", String(id === mode));
    $("aiGroupBar").hidden = mode === "aiBrief" || !current;
    $("aiGroup").replaceChildren(
      ...groups.map(
        (f, i) =>
          new Option(f.label + " · " + category(f), i, false, current === f),
      ),
    );
    if (mode === "aiBrief") brief();
    else if (current) {
      $("aiStatus").innerHTML =
        pill(
          "P" + priority(current),
          priority(current) === 1 ? "warn" : "cool",
        ) +
        " " +
        pill(status(current), metrics(current).verified ? "" : "warn");
      if (mode === "aiRisk") analysis(current);
      else steps(current);
    } else
      panel.innerHTML =
        "<p>No matching groups. Check filters and coverage.</p>";
    prompts();
  }
  $("aiGroup").onchange = (e) => {
    current = groups[+e.target.value];
    clear();
    render();
  };
  for (const id of modes)
    $(id).onclick = () => {
      mode = id;
      clear();
      render();
    };
  $("aiClear").onclick = clear;

  function say(text, question = false) {
    const p = document.createElement("p");
    p.textContent = text;
    if (question) p.className = "question";
    thread.append(p);
    thread.scrollTop = thread.scrollHeight;
  }
  function result(q, advice) {
    if (!Reporting.validate(q)) throw Error("Unsupported filters.");
    const proposed = { ...filters, ...q };
    if (Object.keys(q).some((k) => filters[k] && filters[k] !== q[k])) {
      say(
        "This would replace an active filter. Clear the conflicting filter first.",
      );
      return;
    }

    const description = Object.entries(q)
      .map(([k, v]) => filterLabel(k, v))
      .join(" / ");
    say(advice);
    if (!description) return;
    const matches = Reporting.project(reportWithEdits(), proposed);
    const n = matches.findings.length;
    say(
      "Proposed filters · " +
        description +
        "\n" +
        plural(n, "group") +
        " · " +
        plural(countLocations(matches.findings), "affected secret") +
        " · " +
        plural(matches.coverage.length, "vault") +
        ". " +
        coverageNote(),
    );
    const apply = document.createElement("button");
    apply.className = "link";
    apply.textContent = "Apply filters and review →";
    apply.onclick = () => {
      filters = proposed;
      viewName = "";
      renderFilters();
      refreshView("overview");
    };
    thread.append(apply);
    thread.scrollTop = thread.scrollHeight;
  }
  function builtin(question) {
    const q = question.toLowerCase();
    if (
      current &&
      mode !== "aiBrief" &&
      !/^(show|find|list|how many|count)\b/.test(q)
    ) {
      if (/owner|team|investigate/.test(q))
        return say(
          owners.get(current.label)?.owner
            ? "Recorded owner · " +
                owners.get(current.label).owner +
                ". Confirm current ownership before assigning work."
            : "Unassigned. Use the evidence to identify service owners in your inventory. The scan cannot establish ownership.",
        );
      if (/intentional|replica/.test(q))
        return say(
          "Possibly. Check managed replication, disaster recovery and documented aliases. Confirm the same trust boundary and rotation policy with each owner.",
        );
      if (/verif|fix|rotat/.test(q))
        return say(
          "Confirm consumers, test replacements and rollback, revoke the old credential, then rescan the same scope with verification. Check all coverage gaps.",
        );
      if (/prioriti|risk|why/.test(q)) return say(why(current));
    }
    const query = {};
    if (/cross[- ]cloud/.test(q)) query.provider = "Cross-cloud";
    else if (/\baws\b/.test(q)) query.provider = "AWS";
    else if (/\bazure\b/.test(q)) query.provider = "Azure";
    const risk = q.match(/\bp[123]\b/);
    if (risk) query.risk = risk[0].toUpperCase();
    if (/overdue/.test(q)) query.due = "Overdue";
    if (/unassigned/.test(q)) query.owner = "Unassigned";
    if (Object.keys(query).length)
      return result(
        query,
        "Built-in keyword match. Review the filters below. Other terms may be ignored.",
      );
    say(
      "Try “Show overdue P1 groups” or choose a local model under Data controls for free-form questions.",
    );
  }
  async function request(data, signal) {
    const res = await fetch("/api/advisor", {
      method: "POST",
      headers: { "X-Session": key, "Content-Type": "application/json" },
      body: JSON.stringify(data),
      signal,
    });
    if (!res.ok) throw Error((await res.text()).trim());
    return res.json();
  }
  async function ask(question) {
    if (!question.trim() || pending) return;
    if (key && question.includes(key)) {
      say("Remove the private console link before asking a question.");
      return;
    }
    say(question, true);
    if (!model) return builtin(question);
    const run = (pending = new AbortController());
    $("aiSend").disabled = true;
    const wait = document.createElement("p");
    wait.textContent = "Waiting for " + model + "…";
    thread.append(wait);
    thread.scrollTop = thread.scrollHeight;
    try {
      const facts = {
        groups: groups.length,
        open_p1: groups.filter((f) => isOpen(f) && priority(f) === 1).length,
        matching_locations: countLocations(groups),
        limited_scope: !!doc.meta.incomplete || isFiltered(),
      };
      if (current && mode !== "aiBrief") {
        const m = metrics(current);
        facts.selected = {
          locations: m.locations,
          accounts: m.accounts,
          vaults: m.vaults,
          clouds: m.clouds,
          mixed_environment_hint: m.mixed,
          verified: m.verified,
          priority: m.priority,
          assigned: m.assigned,
        };
      }
      const data = await request(
        {
          model,
          question,
          facts,
          provider: enterpriseHost ? "enterprise" : "ollama",
          consent: !!enterpriseHost,
        },
        run.signal,
      );
      if (pending === run)
        result(
          data.filters,
          Object.keys(data.filters).length
            ? "Model-proposed search · Check these conditions before applying. Counts use the current report and active filters."
            : "Model suggestion · " + data.guidance,
        );
    } catch (e) {
      if (pending === run) say(e.message);
    } finally {
      wait.remove();
      if (pending === run) {
        pending = null;
        $("aiSend").disabled = false;
      }
    }
  }
  function prompts() {
    const list =
      current && mode !== "aiBrief"
        ? [
            "Why prioritise this group?",
            "Which teams should investigate?",
            "Could this be intentional reuse?",
            "How do we verify the fix?",
          ]
        : [
            "Show overdue P1 groups",
            "Show cross-cloud reuse",
            "Show unassigned groups",
          ];
    $("aiPrompts").replaceChildren();
    for (const q of list) {
      const b = document.createElement("button");
      b.textContent = q + " →";
      b.onclick = () => ask(q);
      $("aiPrompts").append(b);
    }
    $("aiMode").textContent = model
      ? (enterpriseHost
          ? "Enterprise · " + enterpriseHost + " · "
          : "Ollama · ") + model
      : "Built-in guidance · Model off";
  }
  $("aiAsk").onsubmit = (e) => {
    e.preventDefault();
    const input = $("aiQuestion");
    ask(input.value);
    input.value = "";
  };
  $("aiControls").onclick = () => {
    show(
      "Advisor data controls",
      `
 <p>Built-in guidance runs in the browser. Optional models receive your question verbatim. Advice can include counts, priority and verification, assignment and environment flags. Never enter secrets or identifiers.</p>
 <label>Provider<select id="aiProvider"><option value="local">Built-in or local Ollama</option><option value="enterprise" disabled>Enterprise · Not configured</option></select></label>
 <div id="aiLocal"><p>Use a trusted Ollama server. Remote entries are excluded. Chat capability is checked before enabling a model.</p>
 <button class="outline" id="aiDiscover">Find local models</button>
 <label>Installed model<select id="aiModel"><option value="">Built-in only</option></select></label></div>
 <div id="aiRemote" hidden><p id="aiDestination"></p>
 <label><input id="aiConsent" type="checkbox"> I approve sending questions and summary data to this enterprise service for this report. My organisation’s logging and retention rules apply.</label></div>
 <p id="aiFeedback" role="status"></p>
 <div class="aiActions"><button class="solid" id="aiEnable">Apply settings</button></div>`,
    );
    const select = $("aiModel"),
      feedback = $("aiFeedback"),
      provider = $("aiProvider"),
      enable = $("aiEnable"),
      consent = $("aiConsent"),
      discover = $("aiDiscover");
    let deployment;
    if (model && !enterpriseHost)
      select.add(new Option(model, model, true, true));
    function update() {
      const remote = provider.value === "enterprise";
      $("aiLocal").hidden = remote;
      $("aiRemote").hidden = !remote;
      enable.disabled = remote && (!consent.checked || !deployment);
      feedback.textContent = "";
    }
    provider.onchange = update;
    consent.onchange = update;
    request({ operation: "info" })
      .then((info) => {
        if (!info.host || !provider.isConnected) return;
        deployment = info;
        provider.options[1].disabled = false;
        provider.options[1].textContent = "Enterprise · " + info.host;
        $("aiDestination").textContent = info.host + " · " + info.model;
        if (enterpriseHost) {
          provider.value = "enterprise";
          update();
        }
      })
      .catch(() => {
        if (provider.isConnected)
          feedback.textContent = "Enterprise configuration unavailable.";
      });
    discover.onclick = async () => {
      discover.disabled = true;
      feedback.textContent = "Checking Ollama…";
      try {
        const names = await request({});
        const previous = select.value;
        select.replaceChildren(new Option("Built-in only", ""));
        for (const name of names)
          select.add(new Option(name, name, false, name === previous));
        feedback.textContent = names.length
          ? "Select an installed chat model with structured output."
          : "No local models found.";
        discover.textContent = "Refresh installed models";
      } catch (e) {
        feedback.textContent = e.message;
      } finally {
        discover.disabled = false;
      }
    };
    enable.onclick = async () => {
      const remote = provider.value === "enterprise";
      if (remote && (!deployment || !consent.checked)) return;
      if (!remote && select.value) {
        enable.disabled =
          select.disabled =
          provider.disabled =
          discover.disabled =
            true;
        feedback.textContent = "Checking chat capability…";
        try {
          await request({ operation: "check", model: select.value });
        } catch (e) {
          feedback.textContent = e.message;
          return;
        } finally {
          enable.disabled =
            select.disabled =
            provider.disabled =
            discover.disabled =
              false;
        }
        if (!modal.open || !select.isConnected) return;
      }
      enterpriseHost = remote ? deployment.host : "";
      model = remote ? deployment.model : select.value;
      clear();
      prompts();
      modal.close();
    };
  };
  function newReport() {
    if (enterpriseHost) {
      enterpriseHost = "";
      model = "";
    }
  }
  document
    .querySelector(".askPanel h2")
    .insertAdjacentHTML("afterbegin", icon("ai-generate"));
  return { render, clear, reset, newReport };
})();
