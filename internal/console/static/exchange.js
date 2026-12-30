"use strict";
(() => {
  const dialog = $("exchange");
  const options = $("reportOptions");
  let pending;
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
    options.hidden = importing;
    $("confirmReport").hidden = !importing;
    $("replaceHint").hidden = !importing;
    $("exchangeHint").textContent = importing
      ? "Check the scope before importing"
      : "Sensitive inventory · Keep downloads private";
    $("exchangeError").hidden = true;
    dialog.showModal();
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
  $("formats").onclick = $("save").onclick = () => showSummary(doc);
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
      const remediation = Object.fromEntries(
        [...owners].map(([i, a]) => [groups[i].label, a]),
      );
      const content = JSON.stringify({ ...doc, remediation }, null, 2);
      const name = "secretcompare.report." + ext;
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
  $("file").onchange = async (e) => {
    const files = Array.from(e.target.files);
    e.target.value = "";
    if (!files.length) return;
    const side = files.find((f) => /\.coverage\.json$/i.test(f.name));
    const primary = files.filter((f) => f !== side);
    $("import").disabled = true;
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
      pending = await response.json();
      showSummary(pending, file.name);
    } catch (err) {
      notice(err.message);
    } finally {
      $("import").disabled = false;
    }
  };
})();
