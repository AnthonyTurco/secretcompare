"use strict";
(() => {
  const dialog = $("exchange");
  const options = $("reportOptions");
  let pending, exporting;
  function showSummary(data, fileName) {
    const m = data.meta;
    const importing = !!fileName;
    $("exchangeTitle").textContent = importing
      ? "Review import"
      : "Export report";
    $("reportSummary").textContent = [
      fileName || (sample ? "Example data" : "Run " + m.run_id),
      plural(m.findings, "group"),
      plural(uniq(data.coverage.map((c) => c.account_id)).length, "account"),
      plural(data.coverage.length, "vault"),
      m.coverage_unknown
        ? "Unknown coverage. Import the CSV and its coverage file together for scan totals."
        : m.incomplete
          ? "Incomplete coverage"
          : "Complete coverage",
    ].join(" · ");
    if (m.csv_repeated_fields) {
      $("reportSummary").textContent +=
        " Combined " +
        plural(m.csv_repeated_fields, "repeated field") +
        " within secrets. Excluded " +
        plural(m.csv_single_secret_groups || 0, "single-secret group") +
        ".";
    }
    if (m.filtered)
      $("reportSummary").textContent +=
        " · Filtered subset with full group membership, including locations outside the filter.";
    $("exportChoice").hidden = importing || !isFiltered();
    const empty = !data.coverage.length;
    for (const id of ["json", "csv", "sidecar", "xlsx"]) $(id).disabled = empty;
    if (empty)
      $("reportSummary").textContent +=
        " No matching vaults. Choose the entire report to export.";
    options.hidden = importing;
    $("confirmReport").hidden = !importing;
    $("replaceHint").hidden = !importing;
    $("exchangeHint").textContent = importing
      ? "Check the scope before importing"
      : "Sensitive inventory · Keep downloads private";
    $("exchangeError").hidden = true;
    if (!dialog.open) dialog.showModal();
  }
  async function convert(from, to, body, side) {
    const headers = { "X-Session": key };
    if (side) headers["X-Report-Bytes"] = String(body.size);
    const response = await fetch("/api/report?from=" + from + "&to=" + to, {
      method: "POST",
      headers,
      body: side ? new Blob([body, side]) : body,
    });
    if (!response.ok) throw Error((await response.text()).trim());
    return response;
  }
  function chooseExport() {
    exporting = Reporting.select(
      reportWithEdits(),
      $("exportScope").value === "view" ? filters : {},
    );
    showSummary(exporting);
  }
  $("exportScope").onchange = chooseExport;
  $("formats").onclick = $("save").onclick = () => {
    $("exportScope").value = "view";
    chooseExport();
  };
  $("closeExchange").onclick = () => dialog.close();
  dialog.onclose = () => {
    pending = null;
  };
  $("confirmReport").onclick = () => {
    if (!pending) return;
    load(pending);
    dialog.close();
  };
  for (const [id, to, ext] of [
    ["json", "json", "json"],
    ["xlsx", "xlsx", "xlsx"],
    ["csv", "csv", "csv"],
    ["sidecar", "coverage", "csv.coverage.json"],
  ]) {
    $(id).onclick = async () => {
      const content = JSON.stringify(exporting, null, 2);
      const name =
        "secretcompare." +
        (exporting.meta.filtered ? "filtered." : "") +
        "report." +
        ext;
      $("exchangeError").hidden = true;
      if (to === "json") {
        download(name, content, "application/json");
        dialog.close();
        return;
      }
      $(id).disabled = true;
      try {
        const response = await convert("json", to, content);
        download(
          name,
          await response.blob(),
          response.headers.get("Content-Type"),
        );
        if (to === "xlsx") dialog.close();
      } catch (err) {
        $("exchangeError").textContent = err.message;
        $("exchangeError").hidden = false;
      } finally {
        $(id).disabled = false;
      }
    };
  }
  $("import").onclick = () => $("file").click();
  $("file").onchange = (e) => readFiles(e, false);
  $("compareFile").onclick = () => $("baselineFile").click();
  $("baselineFile").onchange = (e) => readFiles(e, true);
  async function readFiles(e, compare) {
    const current = doc,
      trigger = $(compare ? "compareFile" : "import");
    const files = Array.from(e.target.files);
    e.target.value = "";
    if (!files.length) return;
    const side = files.find((f) => /\.coverage\.json$/i.test(f.name));
    const primary = files.filter((f) => f !== side);
    trigger.disabled = true;
    try {
      const file = primary[0],
        from = file?.name.split(".").pop().toLowerCase();
      if (
        primary.length !== 1 ||
        !["json", "csv", "xlsx"].includes(from) ||
        (side && from !== "csv")
      )
        throw Error(
          "Select one JSON, CSV or XLSX report. For CSV you can also select its .coverage.json file.",
        );
      if (
        files.some((f) => !f.size) ||
        files.reduce((sum, f) => sum + f.size, 0) > 32 * 1024 * 1024
      )
        throw Error("Choose non-empty files up to 32 MiB combined.");
      const response = await convert(from, "json", file, side);
      const data = await response.json();
      if (doc !== current) return;
      if (compare) {
        baseline = data;
        renderHistory();
        notice("");
        return;
      }
      pending = data;
      showSummary(pending, file.name);
    } catch (err) {
      notice(err.message);
    } finally {
      trigger.disabled = false;
    }
  }
})();
