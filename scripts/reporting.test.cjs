const test = require("node:test");
const assert = require("node:assert/strict");
const R = require("../internal/console/static/reporting.js");
function fixture() {
  const coverage = ["aws:a:east", "azure:b:west:v", "aws:c:north"].map(
    (vault_id, i) => ({
      vault_id,
      account_id: vault_id.split(":")[1],
      status: i === 2 ? "error" : "ok",
      scanned: i === 2 ? 0 : 3,
    }),
  );
  const members = coverage.slice(0, 2).map((c, i) => ({
    account_id: c.account_id,
    vault_id: c.vault_id,
    secret_name: i ? "test/service" : "prod/service",
    last_changed: i ? undefined : "2026-01-01T00:00:00Z",
  }));
  return {
    meta: { finished: "2026-02-01T00:00:00Z", incomplete: true },
    coverage,
    findings: [
      { label: "H1", members, classification: "cross-account", verified: true },
    ],
    remediation: { H1: { owner: "Ops", status: "Blocked", due: "2026-01-03" } },
  };
}
test("Location predicates apply to one member. Matching groups retain every boundary", () => {
  const d = fixture();
  const q = {
    provider: "Cross-cloud",
    account: ["a", "c"],
    region: ["east", "north"],
    age: "30",
    environment: "Production",
    risk: "P1",
    minAccounts: "2",
    minSecrets: "2",
    minVaults: "2",
    owner: "Ops",
    state: "Blocked",
    due: "Overdue",
    before: "2026-01-03",
    verification: "Verified",
  };
  const view = R.select(d, q, "2026-02-02");
  assert.equal(view.findings[0].members.length, 2);
  assert.equal(view.coverage.length, 2);
  assert.equal(view.meta.secrets_scanned, 6);
  assert.equal(view.meta.filtered, true);
  assert.equal(R.select(d, { ...q, region: ["west"] }).findings.length, 0);
  assert.equal(
    R.select(d, { account: ["b"], age: "Unknown" }).findings.length,
    1,
  );
  assert.equal(R.environment({ secret_name: "prod/qa" }), "Unknown");
  assert.equal(R.environment({ secret_name: "product" }), "Unknown");
  assert.equal(
    R.due({ status: "Resolved", due: "2025-01-01" }, "2026-01-01"),
    "Closed",
  );
  assert.equal(R.validate({ minAccounts: "-2" }), false);
  assert.equal(R.validate({ script: "bad" }), false);
  assert.deepEqual(d, fixture());
});
test("Failed vaults without findings remain visible and unrelated edits stay private", () => {
  const v = R.select(fixture(), { coverage: "Inaccessible" });
  assert.equal(v.coverage[0].account_id, "c");
  assert.deepEqual(v.remediation, {});
  assert.equal(v.findings.length, 0);
});
test("Comparison ignores labels, order and digests, preserves multiplicity and flags changed locations", () => {
  const a = fixture(),
    b = fixture();
  b.findings[0].members.reverse();
  b.findings[0].label = "different";
  b.findings[0].digest = "value";
  a.findings.push(structuredClone(a.findings[0]));
  const diff = R.compare(a, b);
  assert.equal(diff.same.length, 1);
  assert.equal(diff.added.length, 1);
  assert.equal(diff.comparable, false);
  b.findings[0].members[0].secret_name = "new";
  assert.equal(R.compare(a, b).absent.length, 1);
  assert.equal(R.compare(a, b).added.length, 2);
});
test("Network counts groups once per pair across clouds and bounds large networks", () => {
  const f = fixture().findings[0];
  f.members.push({ ...f.members[0], secret_name: "other" });
  const second = { ...f, label: "H2", members: [...f.members].reverse() };
  const graph = R.network([f, second]);
  assert.equal(graph.edges.length, 1);
  assert.equal(graph.edges[0].groups.length, 2);
  assert.equal(graph.nodes.get("a").shared, 2);
  const members = Array.from({ length: 2000 }, (_, i) => ({
    account_id: String(i),
    vault_id: "aws:" + i + ":west",
  }));
  const large = R.network([{ members }], "31");
  assert.equal(large.center.id, "31");
  assert.equal(large.edges.length, 1999);
  assert(large.edges.every((e) => e.a === "31" && e.b !== "31"));
  assert.equal(
    R.network([{ members: [members[0], members[0]] }]).edges.length,
    0,
  );
});
test("Projected details exclude other locations without changing risk or comparison identity", () => {
  const d = fixture(),
    q = { provider: "Azure", risk: "P1" };
  const v = R.project(d, q);
  assert.equal(v.findings[0].members.length, 1);
  assert.equal(v.findings[0].members[0].account_id, "b");
  assert.equal(v.coverage.length, 1);
  assert.equal(v.meta.secrets_scanned, 3);
  assert(!JSON.stringify(v).includes("prod/service"));
  assert.equal(
    R.project(d, { ...q, environment: "Production" }).findings.length,
    0,
  );
  const b = fixture();
  b.findings[0].members[0].secret_name = "other";
  assert.equal(R.compare(v, R.project(b, q)).same.length, 0);
  assert.equal(R.select(d, q).findings[0].members.length, 2);
});
