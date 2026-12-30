"use strict";
const uniq = (xs) => [...new Set(xs)];
const cloud = (m) => (m.vault_id.startsWith("azure:") ? "Azure" : "AWS");
const region = (m) => m.vault_id.split(":")[2] || "Unknown";
const vault = (m) => m.vault_id.split(":").slice(3).join(":") || region(m);
const accounts = (f) => uniq(f.members.map((m) => m.account_id));
const vaults = (f) => uniq(f.members.map((m) => m.vault_id));
const category = (f) =>
  uniq(f.members.map(cloud)).length > 1
    ? "Cross-cloud"
    : {
        "cross-account": "Cross-account",
        "cross-region": "Cross-region",
        "cross-vault": "Cross-vault",
        "same-vault": "Same vault",
      }[f.classification] || "Other";
const status = (f) =>
  f.verified
    ? f.unverified
      ? "Partially verified"
      : "Verified"
    : "Unverified";
const priority = (f) =>
  accounts(f).length > 1 ? 1 : vaults(f).length > 1 ? 2 : 3;

// Pure query functions. Inputs are reports and declarative filters, never code.
const Reporting = (() => {
  const facets = {
    provider: "Cloud",
    account: "Account / subscription",
    region: "Region",
    environment: "Environment",
    age: "Last changed",
    coverage: "Coverage",
    risk: "Priority",
    verification: "Verification",
    minAccounts: "Min. accounts",
    minVaults: "Min. vaults",
    minSecrets: "Min. secrets",
    owner: "Owner",
    state: "Status",
    due: "Due",
    before: "Due by",
    query: "Search",
    filter: "Scope",
  };
  const environment = (m) => {
    const words = m.secret_name.toLowerCase().split(/[^a-z0-9]+/);
    const labels = Object.entries({
      Production: ["prod", "prd", "production"],
      Staging: ["stage", "staging", "stg"],
      Development: ["dev", "development"],
      Test: ["test", "uat", "qa", "sandbox"],
    }).filter(([, tokens]) => tokens.some((t) => words.includes(t)));
    return labels.length === 1 ? labels[0][0] : "Unknown";
  };
  const coverage = (c) =>
    !c || c.status === "unknown"
      ? "Unknown"
      : c.status === "skipped" || c.status === "error"
        ? "Inaccessible"
        : c.status !== "ok" ||
            c.skipped ||
            c.truncated ||
            c.capped ||
            c.region_fallback ||
            c.verification_failures
          ? "Incomplete"
          : "Complete";
  const today = () => {
    const d = new Date();
    return new Date(d.getTime() - d.getTimezoneOffset() * 60000)
      .toISOString()
      .slice(0, 10);
  };
  const due = (a, date) =>
    ["Resolved", "Accepted risk"].includes(a.status)
      ? "Closed"
      : !a.due
        ? "No date"
        : a.due < date
          ? "Overdue"
          : a.due === date
            ? "Today"
            : "Upcoming";
  const locationKey = (m) =>
    JSON.stringify([m.account_id, m.vault_id, m.secret_name]);
  const groupKey = (f) => JSON.stringify(f.members.map(locationKey).sort());
  function compare(current, baseline) {
    // Match multisets of locations. Labels and per-run digests are not stable.
    const counts = new Map();
    for (const f of baseline.findings || []) {
      const k = groupKey(f);
      counts.set(k, (counts.get(k) || 0) + 1);
    }
    const added = [],
      same = [];
    for (const f of current.findings || []) {
      const k = groupKey(f),
        n = counts.get(k) || 0;
      if (n) {
        counts.set(k, n - 1);
        same.push(f);
      } else added.push(f);
    }
    const absent = (baseline.findings || []).filter((f) => {
      const k = groupKey(f),
        n = counts.get(k);
      if (!n) return false;
      counts.set(k, n - 1);
      return true;
    });
    const ids = new Set(current.coverage.map((c) => c.vault_id));
    const comparable =
      !current.meta.incomplete &&
      !baseline.meta.incomplete &&
      !current.meta.filtered &&
      !baseline.meta.filtered &&
      ids.size === baseline.coverage.length &&
      baseline.coverage.every((c) => ids.has(c.vault_id));
    return { added, same, absent, comparable };
  }
  function validate(q) {
    if (!q || typeof q !== "object" || Array.isArray(q)) return false;
    return Object.entries(q).every(
      ([k, v]) =>
        Object.hasOwn(facets, k) &&
        (["account", "region"].includes(k)
          ? Array.isArray(v) &&
            v.length > 0 &&
            v.every((s) => typeof s === "string" && s.length > 0)
          : typeof v === "string" &&
            v !== "" &&
            (!k.startsWith("min") || /^[1-9]\d{0,6}$/.test(v)) &&
            (k !== "before" || /^\d{4}-\d\d-\d\d$/.test(v))),
    );
  }
  function select(report, query, date = today()) {
    if (!validate(query)) throw Error("Invalid report filters.");
    const q = query,
      findings = report.findings || [],
      source = report.meta;
    if (!Object.keys(q).length) return { ...report, findings };
    const byVault = new Map(report.coverage.map((c) => [c.vault_id, c])),
      term = q.query?.trim().toLowerCase();
    const ids = new Set(q.account),
      regions = new Set(q.region);
    const scope = (c) =>
      (!ids.size || ids.has(c.account_id)) &&
      (!regions.size || regions.has(region(c))) &&
      (!q.provider ||
        q.provider === "Cross-cloud" ||
        q.provider === cloud(c)) &&
      (!q.coverage || q.coverage === coverage(byVault.get(c.vault_id)));
    const ref =
      source.finished && !source.finished.startsWith("0001-")
        ? Date.parse(source.finished)
        : Date.parse(date + "T23:59:59.999");
    function age(m) {
      if (!q.age) return true;
      const days =
        !m.last_changed || m.last_changed.startsWith("0001-")
          ? NaN
          : Math.floor((ref - Date.parse(m.last_changed)) / 86400000);
      return q.age === "Unknown"
        ? !Number.isFinite(days) || days < 0
        : days >= Number(q.age);
    }
    const matches = findings.filter((f) => {
      const a = Object.hasOwn(report.remediation || {}, f.label)
        ? report.remediation[f.label]
        : {};
      if (
        (q.filter && category(f) !== q.filter) ||
        (q.provider === "Cross-cloud" && category(f) !== "Cross-cloud") ||
        (q.risk && q.risk !== "P" + priority(f)) ||
        (q.verification && status(f) !== q.verification) ||
        (q.minAccounts && accounts(f).length < +q.minAccounts) ||
        (q.minVaults && vaults(f).length < +q.minVaults) ||
        (q.minSecrets && f.members.length < +q.minSecrets) ||
        (q.owner && q.owner !== (a.owner || "Unassigned")) ||
        (q.state && q.state !== (a.status || "Open")) ||
        (q.due && q.due !== due(a, date)) ||
        (q.before && (!a.due || a.due > q.before))
      )
        return false;
      const labelMatch = !term || f.label.toLowerCase().includes(term);
      return f.members.some(
        (m) =>
          scope(m) &&
          (!q.environment || q.environment === environment(m)) &&
          age(m) &&
          (labelMatch ||
            [m.secret_name, m.account_id, m.vault_id, m.field].some((v) =>
              v?.toLowerCase().includes(term),
            )),
      );
    });
    const included = new Set(matches.flatMap(vaults));
    const locationOnly =
      q.provider !== "Cross-cloud" &&
      Object.keys(q).every((k) =>
        ["account", "region", "provider", "coverage"].includes(k),
      );
    const rows = report.coverage.filter(
      (c) => included.has(c.vault_id) || (locationOnly && scope(c)),
    );
    const includedAccounts = new Set(rows.map((c) => c.account_id));
    const meta = {
      ...source,
      filtered: true,
      incomplete: true,
      findings: matches.length,
      accounts: includedAccounts.size,
      vaults: rows.length,
      secrets_scanned: rows.reduce((n, c) => n + (c.scanned || 0), 0),
      secrets_skipped: rows.reduce((n, c) => n + (c.skipped || 0), 0),
      by_classification: {},
      buckets_total: matches.length,
      suppressed_low_entropy: 0,
    };
    delete meta.csv_sha256;
    for (const f of matches)
      meta.by_classification[f.classification] =
        (meta.by_classification[f.classification] || 0) + 1;
    return {
      meta,
      coverage: rows,
      findings: matches,
      read_only: report.read_only?.filter((r) =>
        includedAccounts.has(r.account_id),
      ),
      remediation: Object.fromEntries(
        matches
          .filter((f) => Object.hasOwn(report.remediation || {}, f.label))
          .map((f) => [f.label, report.remediation[f.label]]),
      ),
    };
  }
  return {
    facets,
    environment,
    coverage,
    due,
    today,
    compare,
    select,
    validate,
    locationKey,
  };
})();

if (typeof module !== "undefined") module.exports = Reporting;
