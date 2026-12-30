"use strict";
// Row extracts stay separate from scan documents. A single matching location
// cannot establish reuse and must never be padded with hidden group members.
(() => {
  const dialog = $("filteredDialog"),
    scope = $("detailScope");
  const buttons = [...dialog.querySelectorAll(".row button")];
  let extract;
  function rowsFor(mode) {
    const columns = [],
      rows = [];
    function add(...values) {
      rows.push(values.map((v) => String(v ?? "")));
    }
    if (tab === "coverage") {
      columns.push(
        "Run",
        "Cloud",
        "Account",
        "Vault",
        "Region",
        "Status",
        "Scanned",
        "Skipped",
        "Notes",
      );
      for (const c of scoped.coverage)
        add(
          doc.meta.run_id,
          cloud(c),
          c.account_id,
          c.vault_id,
          region(c),
          c.status,
          c.status === "unknown" ? "Unknown" : c.scanned,
          c.skipped,
          gapNotes(c),
        );
    } else {
      const history = tab === "history";
      const executive = tab === "reports" && reportMode === "executive";
      const tracking = tab === "plan" || tab === "reports";
      columns.push(
        "Run",
        "Source coverage",
        ...(history ? ["Pattern"] : []),
        "Group",
        "Original scope",
        "Priority",
        "Verification",
      );
      if (executive) columns.push("Matching secrets", "Matching accounts");
      else
        columns.push(
          "Cloud",
          "Account",
          "Region",
          "Vault",
          "Secret name",
          "Field",
          "Version",
          "Environment (inferred)",
          "Last changed",
        );
      if (tracking)
        columns.push(
          "Owner",
          "Status",
          "Due",
          ...(!executive ? ["Comments"] : []),
        );
      function append(f, run, pattern) {
        const meta = run.meta;
        const base = [
          meta.run_id,
          meta.coverage_unknown
            ? "Unknown"
            : meta.incomplete
              ? "Incomplete"
              : "Complete",
          ...(history ? [pattern] : []),
          f.label,
          category(f),
          "P" + priority(f),
          status(f),
        ];
        const a = owners.get(f.label) || {};
        const action = tracking
          ? [
              a.owner,
              a.status || "Open",
              a.due,
              ...(!executive ? [a.comments] : []),
            ]
          : [];
        if (executive) {
          add(...base, f.members.length, accounts(f).length, ...action);
          return;
        }
        const members =
          mode === "detail"
            ? visibleLocations
            : mode === "network"
              ? f.members.filter((m) =>
                  networkSelection.ids.includes(m.account_id),
                )
              : f.members;
        for (const m of members)
          add(
            ...base,
            cloud(m),
            m.account_id,
            region(m),
            m.vault_id,
            m.secret_name,
            m.field,
            m.version_stage,
            Reporting.environment(m),
            m.last_changed,
            ...action,
          );
      }
      if (history) {
        for (const [list, pattern, run] of comparisonRows().patterns)
          for (const f of list) append(f, run, pattern);
      } else {
        const findings =
          mode === "detail"
            ? [selected]
            : mode === "network"
              ? networkSelection.groups
              : groups;
        for (const f of findings) append(f, doc);
      }
    }
    return { columns, rows };
  }
  function update() {
    extract = rowsFor(scope.value);
    const count = extract.rows.length;
    $("filteredSummary").textContent =
      plural(count, "row") +
      " · " +
      scope.selectedOptions[0].textContent +
      (count ? "" : " · No matching rows to save");
    $("filteredError").textContent = "";
    buttons.forEach((b) => (b.disabled = !count));
  }
  function open(detail) {
    scope.disabled = false;
    scope.replaceChildren();
    const title =
      tab === "reports"
        ? reportMode === "executive"
          ? "Executive group summary"
          : "Operational locations"
        : $("title").textContent;
    scope.add(new Option(title + " · All matching rows", "all"));
    if (tab === "overview" && selected) {
      if (!$("networkPanel").hidden && networkSelection) {
        scope.add(
          new Option(
            networkSelection.ids.length === 2
              ? "Selected connection · Both accounts"
              : "Focused account only",
            "network",
          ),
        );
      }
      scope.add(
        new Option(
          "Affected secrets shown · " +
            selected.label +
            (detailFocus === "account"
              ? " · " + visibleLocations[0]?.account_id
              : ""),
          "detail",
        ),
      );
      if (detail || detailFocus === "group" || detailFocus === "account")
        scope.value = "detail";
      else if (detailFocus === "network" && networkSelection)
        scope.value = "network";
    }
    update();
    dialog.showModal();
  }
  $("saveFiltered").onclick = () => open(false);
  $("save").onclick = () =>
    isFiltered() || detailFocus ? open(true) : $("formats").click();
  $("closeFiltered").onclick = () => dialog.close();
  scope.onchange = update;
  dialog.onclose = () => {
    if (!dialog.open) extract = null;
  };
  async function save(format) {
    const name = "secretcompare.filtered." + tab + "." + format;
    const { columns, rows } = extract;
    const content = JSON.stringify({ columns, rows });
    if (format === "json") download(name, content, "application/json");
    else if (format === "html")
      download(
        name,
        '<!doctype html><meta charset="utf-8"><title>Secret Compare · Filtered report</title><style>body{font:14px system-ui;color:#161616}table{border-collapse:collapse;width:100%}th,td{border:1px solid #ccc;padding:6px;overflow-wrap:anywhere}th{background:#edf5ff}@media print{@page{size:landscape}table{table-layout:fixed;font-size:8pt}td,th{padding:2px}}</style><h1>Secret Compare · Filtered report</h1><p>' +
          esc($("filteredSummary").textContent) +
          "</p><p>Sensitive inventory · Matching rows only. Scope and priority refer to original groups. Absence does not prove remediation.</p>" +
          table(columns, rows),
        "text/html",
      );
    else {
      const res = await fetch("/api/report?from=rows&to=" + format, {
        method: "POST",
        headers: { "X-Session": key },
        body: content,
      });
      if (!res.ok) throw Error((await res.text()).trim());
      download(name, await res.blob(), res.headers.get("Content-Type"));
    }
  }
  for (const b of buttons)
    b.onclick = async () => {
      const current = extract;
      buttons.forEach((t) => (t.disabled = true));
      scope.disabled = true;
      $("filteredError").textContent = "";
      try {
        await save(b.id.slice("filtered".length).toLowerCase());
      } catch (e) {
        if (current === extract) $("filteredError").textContent = e.message;
      } finally {
        scope.disabled = false;
        if (current === extract) buttons.forEach((t) => (t.disabled = false));
      }
    };
})();
