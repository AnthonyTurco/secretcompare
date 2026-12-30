// Optional end-to-end test. Run from the repo root with a built ./secretcompare,
// playwright-core available to Node, and Chrome installed (or CHROME_PATH).
const { chromium } = require("playwright-core"),
  cp = require("child_process"),
  fs = require("fs"),
  assert = require("assert");
(async () => {
  const tmp = fs.mkdtempSync(
    require("node:path").join(require("node:os").tmpdir(), "secretcompare-ui-"),
  );
  const mock = require("http").createServer((req, res) => {
    const action = req.headers["x-amz-target"] || "";
    if (!action) {
      res.setHeader("Content-Type", "text/xml");
      return res.end(
        "<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>",
      );
    }
    if (action.endsWith("ListSecrets"))
      return res.end(
        JSON.stringify({ SecretList: [{ Name: "one" }, { Name: "two" }] }),
      );
    setTimeout(
      () =>
        res.end(
          JSON.stringify({
            SecretValues: ["one", "two"].map((Name) => ({
              Name,
              SecretString: "NEVER_IN_BROWSER",
            })),
          }),
        ),
      1100,
    );
  });
  await new Promise((r) => mock.listen(0, "127.0.0.1", r));
  const app = cp.spawn("./secretcompare", ["--gui"], {
    env: {
      PATH: process.env.PATH,
      HOME: tmp,
      AWS_EC2_METADATA_DISABLED: "true",
      AWS_ACCESS_KEY_ID: "fixture",
      AWS_SECRET_ACCESS_KEY: "fixture",
      AWS_ENDPOINT_URL: "http://127.0.0.1:" + mock.address().port,
    },
  });
  let browser;
  try {
    const url = await new Promise((res) =>
      app.stdout.on("data", (d) => res(d.toString().match(/http:\/\/\S+/)[0])),
    );
    browser = await chromium.launch({
      ...(process.env.CHROME_PATH
        ? { executablePath: process.env.CHROME_PATH }
        : { channel: "chrome" }),
      headless: true,
    });
    const p = await browser.newPage({
      viewport: { width: 1380, height: 1290 },
    });
    p.setDefaultTimeout(7000);
    const errors = [];
    p.on(
      "pageerror",
      (e) => errors.push(e.message) && console.error(e.message),
    );
    await p.goto(url);
    await p.waitForSelector(".group");
    await p.evaluate(() => document.fonts.ready);
    await p.click("#aboutButton");
    await p.waitForFunction(() =>
      document.querySelector("#buildInfo").textContent.startsWith("Version "),
    );
    const version = cp
      .execFileSync("./secretcompare", ["--version"], { encoding: "utf8" })
      .trim()
      .split(" ")[1];
    assert(
      (await p.innerText("#buildInfo")).startsWith(
        "Version " + version + " · Commit ",
      ),
    );
    await p.click("#aboutDialog summary");
    const links = await p
      .locator("#aboutDialog a")
      .evaluateAll((els) =>
        els.map((a) => [a.getAttribute("href"), a.rel, a.target]),
      );
    assert.equal(links.length, 10);
    for (const [path, rel, target] of links) {
      assert.equal(rel, "noopener noreferrer");
      assert.equal(target, "_blank");
      if (path.startsWith("/")) {
        const res = await p.request.get(new URL(path, url).href);
        assert.equal(res.status(), 200);
        assert((await res.text()).length > 1000);
      } else
        assert(
          path.startsWith("https://github.com/AnthonyTurco/secretcompare"),
        );
    }
    if (process.env.ABOUT_SCREENSHOT) {
      await p.mouse.move(0, 0);
      await p
        .locator("#aboutDialog")
        .screenshot({ path: process.env.ABOUT_SCREENSHOT });
    }
    await p.keyboard.press("Escape");
    assert(await p.isHidden("#aboutDialog"));
    await p.setViewportSize({ width: 320, height: 610 });
    await p.click("#aboutButton");
    assert(
      await p.evaluate(
        () =>
          document.querySelector("#aboutDialog").scrollWidth <=
            document.querySelector("#aboutDialog").clientWidth &&
          document.querySelector(".brand").scrollWidth <= 320,
      ),
    );
    await p.click("#closeAbout");
    await p.setViewportSize({ width: 1380, height: 1290 });
    for (const id of ["radius", "matrix", "network", "radius"]) {
      await p.click("#" + id);
      const active = await p.evaluate(() =>
        [...document.querySelectorAll("#overview .views button")]
          .filter(
            (b) => getComputedStyle(b).borderBottomColor !== "rgba(0, 0, 0, 0)",
          )
          .map((b) => b.id),
      );
      assert.deepStrictEqual(active, [id]);
      assert(
        await p.isVisible(
          id === "network"
            ? "#networkPanel"
            : id === "matrix"
              ? "#exposure"
              : "#groups",
        ),
      );
      if (process.env.UPDATE_SCREENSHOTS === "1") {
        await p.mouse.move(0, 0);
        const name =
          id === "network"
            ? "reuse-network"
            : id === "matrix"
              ? "account-matrix"
              : "secret-reuse";
        await p.screenshot({
          path: "docs/images/" + name + ".png",
          clip: { x: 0, y: 0, width: 1380, height: 1090 },
          animations: "disabled",
        });
      }
    }
    if (process.env.UPDATE_SCREENSHOTS === "1") {
      await p.click("#formats");
      await p.mouse.move(0, 0);
      await p.locator("#exchange").screenshot({
        path: "internal/console/static/guide/exchange.png",
        animations: "disabled",
      });
      await p.click("#closeExchange");
    }
    const [guide] = await Promise.all([
      p.waitForEvent("popup"),
      p.click(".brand a"),
    ]);
    await guide.waitForLoadState();
    assert(
      await guide.evaluate(
        () =>
          document.images.length === 13 &&
          [...document.images].every((i) => i.naturalWidth > 0),
      ),
    );
    await guide.close();
    const id = "01234567-1234-1234-1234-012345678901";
    await p.route("**/api/discover", async (route) => {
      const kind = route.request().postDataJSON().kind;
      if (kind === "aws") return route.continue();
      return route.fulfill({
        json: {
          items: {
            azure: [],
            accounts: ["111122223333", "444455556666"],
            subscriptions: [id],
            vaults: ["analytics-prod", "payments-prod"],
          }[kind],
        },
      });
    });
    const click = async (id) => p.click("#" + id);
    const next = async () => click("start");
    await p.evaluate(() => document.fonts.ready);
    const download = async (id, file) => {
      const [d] = await Promise.all([p.waitForEvent("download"), click(id)]);
      await d.saveAs(file);
      return fs.readFileSync(file, "utf8");
    };
    await click("save");
    const sample = JSON.parse(await download("json", tmp + "/example.json"));

    const advisorCalls = [];
    await p.route("**/api/advisor", async (route) => {
      const data = route.request().postDataJSON();
      advisorCalls.push(data);
      await route.fulfill({
        json: data.question
          ? {
              guidance: "Review <script>example</script>",
              filters: { risk: "P1", provider: "Azure" },
            }
          : data.operation === "info"
            ? { host: "ai.example.test", model: "corp" }
            : ["test", "check"].includes(data.operation)
              ? {}
              : data.provider === "azure"
                ? ["audit-chat"]
                : ["fixture:local"],
      });
    });
    await p.click('[data-tab="advisor"]');
    assert.match(
      await p.innerText("#aiContent"),
      /production and non-production/,
    );
    await p.locator("#aiPrompts button").first().click();
    assert.match(await p.innerText("#aiThread"), /Reuse alone/);
    assert.equal(advisorCalls.length, 0);
    if (
      process.env.UPDATE_SCREENSHOTS === "1" ||
      process.env.UPDATE_AI_SCREENSHOTS
    ) {
      await p.mouse.move(0, 0);
      await p.screenshot({
        path: "docs/images/ai-advisor.png",
        clip: { x: 0, y: 0, width: 1380, height: 1250 },
      });
    }
    await click("aiEvidence");
    assert.equal(await p.locator("#aiModal tbody tr").count(), 7);
    await click("aiClose");
    await click("aiReview");
    await p.locator(".aiTask input").first().uncheck();
    await click("aiDraft");
    const ticket = await download("aiTicket", tmp + "/ticket.txt");
    assert.equal(ticket.split("☐").length, 4);
    assert(!ticket.includes("prod/payments/db"));
    await click("aiClose");
    await click("aiBrief");
    const brief = await download("aiDownload", tmp + "/brief.txt");
    assert.match(brief, /23 distinct matching locations/);
    await click("aiRisk");
    await click("aiControls");
    const nextAI = () => click("aiEnable");
    await p.selectOption("#aiProvider", "ollama");
    await nextAI();
    await nextAI();
    await click("aiDiscover");
    await p.selectOption("#aiModel", "fixture:local");
    await nextAI();
    await click("aiEnable");
    await p.waitForSelector("#aiDialog", { state: "hidden" });
    await p.fill("#aiQuestion", "Show P1 in Azure");
    await click("aiSend");
    await p.waitForSelector("#aiThread button");
    assert(!JSON.stringify(advisorCalls).includes("prod/payments/db"));
    assert(!JSON.stringify(advisorCalls).includes("184205731609"));
    assert.equal(advisorCalls.find((c) => c.question).facts.groups, 7);
    assert.equal(await p.locator("#aiThread script").count(), 0);
    assert.match(
      await p.innerText("#aiThread"),
      /2 groups · 5 affected secrets/,
    );
    assert.equal(await p.locator("#stats .number").nth(2).innerText(), "23");
    await p.click("#aiThread button");
    assert.equal(await p.locator("#stats .number").nth(2).innerText(), "5");
    await p.click('[data-tab="advisor"]');
    await click("aiEvidence");
    assert.equal(await p.locator("#aiModal tbody tr").count(), 3);
    await click("aiClose");
    await click("aiControls");
    await p.selectOption("#aiProvider", "enterprise");
    await nextAI();
    await nextAI();
    await nextAI();
    assert(await p.isDisabled("#aiEnable"));
    await p.check("#aiConsent");
    await click("aiEnable");
    await p.waitForSelector("#aiDialog", { state: "hidden" });
    assert.equal(
      advisorCalls.filter((c) => c.provider === "enterprise").length,
      0,
    );
    await p.fill("#aiQuestion", "Show P1 in Azure");
    await click("aiSend");
    await p.waitForSelector("#aiThread button");
    assert(
      advisorCalls.some(
        (c) => c.provider === "enterprise" && c.consent && c.model === "corp",
      ),
    );
    await click("aiControls");
    await p.waitForFunction(
      () => document.querySelector("#aiProvider").value === "enterprise",
    );
    await p.selectOption("#aiProvider", "azure");
    await nextAI();
    await p.selectOption("#cfg-auth", "managed");
    await p.fill("#cfg-resource", "finance-advisor");
    await p.fill("#cfg-subscription", "00000000-0000-0000-0000-000000000001");
    await p.fill("#cfg-resourceGroup", "security-platform");
    if (process.env.UPDATE_AI_SCREENSHOTS) {
      await p.mouse.move(0, 0);
      await p.locator("#aiDialog").screenshot({
        path: "internal/console/static/guide/ai-configuration.png",
      });
    }
    await nextAI();
    await click("aiDiscover");
    await p.selectOption("#aiChoices", "audit-chat");
    await click("aiTest");
    await p.waitForFunction(() =>
      document.querySelector("#aiStatus").innerText.includes("successful"),
    );
    const probe = advisorCalls.find((c) => c.operation === "test");
    assert(
      !probe.question && !probe.facts && probe.connection.auth === "managed",
    );
    await nextAI();
    assert(await p.isDisabled("#aiEnable"));
    const profile = JSON.parse(
      await download("aiSave", tmp + "/ai-profile.json"),
    );
    assert(!("consent" in profile));
    await click("aiClose");
    await click("aiControls");
    const beforeImport = advisorCalls.length;
    const loadProfile = (obj) =>
      p.setInputFiles("#aiLoad", {
        name: "test.json",
        mimeType: "application/json",
        buffer: Buffer.from(JSON.stringify(obj)),
      });
    await loadProfile({
      ...profile,
      connection: { ...profile.connection, key: "forbidden" },
    });
    await p.waitForFunction(() =>
      document.querySelector("#aiStatus").innerText.includes("Invalid"),
    );
    await loadProfile(profile);
    await p.waitForFunction(
      () => document.querySelector("#aiProvider").value === "azure",
    );
    assert.equal(advisorCalls.length, beforeImport);
    await nextAI();
    assert.equal(await p.inputValue("#cfg-resource"), "finance-advisor");
    await nextAI();
    await nextAI();
    assert(await p.isDisabled("#aiEnable"));
    await click("aiClose");
    await click("aiControls");
    await p.selectOption("#aiProvider", "bedrock");
    await nextAI();
    await p.setViewportSize({ width: 375, height: 740 });
    assert(
      await p
        .locator("#aiModal")
        .evaluate((el) => el.scrollWidth <= el.clientWidth),
    );
    await p.setViewportSize({ width: 1380, height: 1290 });
    await p.fill("#cfg-region", "us-east-1");
    await p.fill("#cfg-profile", "audit");
    await p.fill("#cfg-role", "arn:aws:iam::123456789012:role/Advisor");
    await nextAI();
    await p.fill("#aiModel", "us.example-v1:0");
    await nextAI();
    await p.check("#aiConsent");
    await nextAI();
    await p.fill("#aiQuestion", "Show P1");
    await click("aiSend");
    await p.waitForSelector("#aiThread button");
    assert(
      advisorCalls.some(
        (c) =>
          c.provider === "bedrock" &&
          c.consent &&
          c.connection.profile === "audit",
      ),
    );
    await click("aiControls");
    await p.selectOption("#aiProvider", "builtin");
    await click("aiEnable");
    await p.waitForSelector("#aiDialog", { state: "hidden" });
    await p.fill("#query", "no-match-987");
    assert.match(await p.innerText("#aiContent"), /No matching/);
    await click("clearAll");
    await p.click('[data-tab="overview"]');
    const extractRows = async (trigger = "saveFiltered") => {
      await click(trigger);
      const result = JSON.parse(
        await download("filteredJSON", tmp + "/filtered.json"),
      );
      await click("closeFiltered");
      return result;
    };
    await click("network");
    assert.equal(await p.locator("[data-node]").count(), 5);
    assert.equal(await p.locator("[data-edge]").count(), 8);
    await p.locator("[data-edge]").first().press("Enter");
    assert.equal(await p.locator("#focusGroup option").count(), 2);
    const connection = await extractRows();
    assert.equal(
      new Set(
        connection.rows.map((r) => r[connection.columns.indexOf("Account")]),
      ).size,
      2,
    );
    await p.selectOption("#focusGroup", "1");
    assert.equal(await p.locator("#locations tbody tr").count(), 3);
    assert.equal((await extractRows()).rows.length, 3);
    assert.equal(await p.locator("[data-edge].related").count(), 2);
    await p.locator("[data-node]").first().click();
    assert.equal(await p.locator("[data-node]").count(), 5);
    await click("resetNetwork");
    await p.fill("#query", "dev/crm");
    assert.equal(await p.locator("[data-node]").count(), 1);
    assert.equal(await p.locator("[data-edge]").count(), 0);
    await p.fill("#query", "no-such-secret");
    assert.equal(await p.locator("#locations tbody tr").count(), 0);
    await p.fill("#query", "");
    await p.setViewportSize({ width: 375, height: 780 });
    assert(await p.evaluate(() => document.documentElement.scrollWidth <= 375));
    await p.setViewportSize({ width: 1380, height: 1290 });
    await p.evaluate(() => {
      const data = demo();
      for (let i = 0; i < 5; i++) {
        const account_id = "extra" + i,
          vault_id = "aws:" + account_id + ":us-east-1";
        data.coverage.push({ account_id, vault_id, status: "ok", scanned: 1 });
        data.meta.secrets_scanned++;
        data.findings[0].members.push({
          account_id,
          vault_id,
          secret_name: "example",
        });
      }
      load(data, true);
    });
    assert.equal(await p.locator("[data-node]").count(), 6);
    await click("netNext");
    assert.equal(await p.locator("[data-node]").count(), 5);
    await click("netPrev");
    await p.evaluate(() => load(demo(), true));
    await click("netRadius");
    assert(await p.isVisible("#diagram"));
    await click("matrix");
    await p.click("button.heat");
    assert.equal(await p.locator("#locations tbody tr").count(), 3);
    assert.equal((await extractRows()).rows.length, 3);
    assert.equal((await extractRows("save")).rows.length, 3);
    await click("allLocations");
    assert.equal(await p.locator("#locations tbody tr").count(), 7);
    await click("radius");
    await p.locator("#diagram g[data-account]").first().press("Enter");
    await click("allLocations");
    await click("toggleFilters");
    await p.selectOption("#facet-risk", "P1");
    await p.selectOption("#facet-provider", "Azure");
    assert.equal(await p.locator(".group").count(), 2);
    assert.equal(await p.locator("#locations tbody tr").count(), 3);
    assert.equal(await p.locator("#stats .number").nth(2).innerText(), "5");
    assert.equal((await extractRows("save")).rows.length, 3);
    const azure = await extractRows();
    assert.equal(azure.rows.length, 5);
    assert(
      azure.rows.every(
        (r) =>
          r[azure.columns.indexOf("Cloud")] === "Azure" &&
          r[azure.columns.indexOf("Priority")] === "P1",
      ),
    );
    await click("saveFiltered");
    const csvRows = await download("filteredCSV", tmp + "/rows.csv");
    assert.equal(csvRows.trim().split("\n").length, 6);
    assert(!csvRows.includes("prod/payments/db"));
    await download("filteredXLSX", tmp + "/rows.xlsx");
    const htmlRows = await download("filteredHTML", tmp + "/rows.html");
    assert(!htmlRows.includes("prod/payments/db"));
    await click("closeFiltered");
    await p.click('[data-tab="coverage"]');
    assert.equal((await extractRows()).rows.length, 3);
    await p.click('[data-tab="plan"]');
    assert.equal((await extractRows()).rows.length, 5);
    await p.click('[data-tab="overview"]');
    await p.selectOption("#facet-environment", "Production");
    assert.equal(await p.locator(".group").count(), 0);
    await click("saveFiltered");
    assert(await p.isDisabled("#filteredCSV"));
    await click("closeFiltered");
    await p.selectOption("#facet-environment", "");
    await click("toggleFilters");
    await click("savedViews");
    await p.fill("#viewName", "Azure exposure");
    await click("saveView");
    await p
      .locator("#viewList button")
      .nth(1)
      .evaluate((b) => (b.id = "getView"));
    await download("getView", tmp + "/test.view.json");
    await p.locator("#viewList button").last().click();
    await click("closeViews");
    await click("clearAll");
    await click("savedViews");
    await p.setInputFiles("#viewFile", tmp + "/test.view.json");
    await p.waitForSelector("#viewDialog", { state: "hidden" });
    await p.click('[data-tab="reports"]');
    assert.match(await p.innerText("#reportBody"), /Azure exposure/);
    assert.equal(await p.locator("#reportBody tbody tr").count(), 2);
    if (process.env.UPDATE_SCREENSHOTS === "1") {
      await p.mouse.move(0, 0);
      await p.screenshot({
        path: "internal/console/static/guide/reporting.png",
        clip: { x: 0, y: 0, width: 1380, height: 1070 },
      });
      await p.pdf({
        path: "/private/tmp/sc-reports.hiQnDc/executive.pdf",
        format: "A4",
        printBackground: true,
      });
    }
    assert.equal((await extractRows()).rows.length, 2);
    await click("operational");
    assert.equal((await extractRows()).rows.length, 5);
    assert.equal(await p.locator("#reportBody .work").count(), 2);
    await click("formats");
    await p.selectOption("#exportScope", "all");
    assert.match(await p.innerText("#reportSummary"), /7 groups/);
    await p.selectOption("#exportScope", "view");
    const subset = JSON.parse(await download("json", tmp + "/subset.json"));
    assert(subset.meta.filtered && subset.meta.incomplete);
    assert.equal(subset.findings.length, 2);
    assert.equal(subset.findings[0].members.length, 7);
    await click("formats");
    await download("xlsx", tmp + "/subset.xlsx");
    await click("formats");
    await download("csv", tmp + "/subset.csv");
    await download("sidecar", tmp + "/subset.csv.coverage.json");
    await click("closeExchange");
    for (const paths of [
      ["subset.json"],
      ["subset.xlsx"],
      ["subset.csv"],
      ["subset.csv", "subset.csv.coverage.json"],
    ]) {
      await p.setInputFiles(
        "#file",
        paths.map((path) => tmp + "/" + path),
      );
      await p.waitForSelector("#exchange");
      assert.match(await p.innerText("#reportSummary"), /Filtered subset/);
      await click("closeExchange");
    }
    await p.click('[data-tab="history"]');
    await p.setInputFiles("#baselineFile", tmp + "/example.json");
    await p.waitForSelector("#forget");
    const diffRows = await extractRows();
    assert.equal(diffRows.rows.length, 5);
    assert(diffRows.rows.every((r) => r.includes("Recurring")));
    assert.deepStrictEqual(
      await p
        .locator("#comparison table")
        .first()
        .locator("td")
        .allTextContents(),
      ["0", "2", "0"],
    );
    await click("clearAll");
    assert.deepStrictEqual(
      await p
        .locator("#comparison table")
        .first()
        .locator("td")
        .allTextContents(),
      ["0", "7", "0"],
    );
    await click("forget");
    await p.click('[data-tab="plan"]');
    await click("toggleFilters");
    await p.selectOption("#facet-state", "Open");
    await p.selectOption('[data-name="status"][data-i="1"]', "Blocked");
    assert.equal(await p.locator("#planbody .work").count(), 6);
    await click("clearAll");
    await click("toggleFilters");
    assert.equal(
      await p.inputValue('[data-name="status"][data-i="1"]'),
      "Blocked",
    );
    await p.selectOption('[data-name="status"][data-i="1"]', "Open");
    await p.fill('[data-name="owner"][data-i="0"]', "Platform");
    await p.fill('[data-name="due"][data-i="0"]', "2028-03-02");
    await p.selectOption('[data-name="status"][data-i="0"]', "In progress");
    await p.fill('[data-name="comments"][data-i="0"]', "=literal, <test>");
    await click("formats");
    await download("xlsx", tmp + "/example.xlsx");
    await click("formats");
    await download("csv", tmp + "/example.csv");
    await download("sidecar", tmp + "/example.csv.coverage.json");
    await click("closeExchange");
    for (const files of [
      ["example.csv"],
      ["example.csv", "example.csv.coverage.json"],
      ["example.xlsx"],
    ]) {
      await p.setInputFiles(
        "#file",
        files.map((f) => tmp + "/" + f),
      );
      await p.waitForSelector("#confirmReport");
      const unknown = files.length === 1 && files[0].endsWith(".csv");
      assert(
        (await p.textContent("#reportSummary")).includes(
          unknown ? "Unknown coverage" : "Complete coverage",
        ),
      );
      await click("confirmReport");
      assert.equal(await p.locator(".group").count(), 7);
      assert.equal(await p.isVisible("#incomplete"), unknown);
      await p.click('[data-tab="plan"]');
      for (const [field, expected] of Object.entries({
        owner: "Platform",
        due: "2028-03-02",
        status: "In progress",
        comments: "=literal, <test>",
      }))
        assert.equal(
          await p.inputValue('[data-name="' + field + '"][data-i="0"]'),
          expected,
        );
    }
    await p.click('[data-tab="overview"]');
    await p.setInputFiles(
      "#file",
      "internal/report/testdata/legacy-fields.csv",
    );
    await p.waitForSelector("#confirmReport");
    const preview = await p.textContent("#reportSummary");
    assert(
      preview.includes("Unknown coverage") &&
        preview.includes("Combined 2 repeated fields") &&
        preview.includes("Excluded 1 single-secret group"),
    );
    await click("confirmReport");
    assert.equal(await p.locator(".group").count(), 1);
    assert(await p.isVisible("#incomplete"));
    const importReport = (data) =>
      p.setInputFiles("#file", {
        name: "scan.json",
        mimeType: "application/json",
        buffer: Buffer.from(JSON.stringify(data)),
      });
    await importReport({
      ...sample,
      meta: { ...sample.meta, only: "same-vault" },
    });
    await p.waitForSelector("#notice");
    assert((await p.textContent("#notice")).includes("--only"));
    await importReport({
      ...sample,
      meta: { ...sample.meta, findings: 0, incomplete: true },
      findings: [],
    });
    await click("confirmReport");
    await p.waitForSelector("#incomplete");
    assert((await p.textContent("#diagram")).includes("incomplete"));
    await click("new");
    await p.check("#azure");
    await next();
    await p.fill("#role", "arn:aws:iam::{{account_id}}:role/SecretCompareRead");
    await click("checkAWS");
    await p.waitForFunction(() =>
      document.querySelector("#awsCheck").textContent.includes("123456789012"),
    );
    await click("checkAzure");
    await p.waitForSelector("#azureCheck:not(:empty)");
    await p.fill("#external", "PRIVATE_EXTERNAL");
    await next();
    await p.selectOption("#mode", "organization");
    await click("findAWS");
    await p.waitForSelector("#awsList input");
    await click("findAzure");
    await p.check("#azureList input");
    await next();
    await click("findVaults");
    await p.check("#vaultList label:last-child input");
    await next();
    await p.check("#fields");
    await p.check("#verify");
    await next();
    await p.waitForSelector("#review dt");
    await p.fill("#profileName", "Global audit");
    await next();
    await p.waitForSelector("#formError");
    assert((await p.textContent("#formError")).includes("Confirm"));
    await p.click("#back");
    await next();
    await p.waitForSelector("#review dt");
    await p.check("#approveAll");
    await p.click("#wizardTitle");
    const aligned = async (mobile) => {
      const [field, save, yaml] = await p.evaluate(() =>
        ["profileName", "saveProfile", "yaml"].map((id) =>
          document.getElementById(id).getBoundingClientRect().toJSON(),
        ),
      );

      assert.equal(save.top, yaml.top);
      assert.equal(save.height, 40);
      assert.equal(yaml.height, 40);
      assert.equal(field.height, 40);
      if (mobile) {
        assert(save.top > field.bottom);
        assert.equal(save.width, yaml.width);
      } else assert.equal(save.top, field.top);
    };
    await aligned(false);
    const prof = await download("saveProfile", tmp + "/saved.json");
    assert(!prof.includes("PRIVATE_EXTERNAL"));
    assert(!prof.includes("external"));
    const yaml = await download("yaml", tmp + "/export.yaml");
    assert(
      yaml.includes("PRIVATE_EXTERNAL") &&
        yaml.includes("payments-prod") &&
        !yaml.includes("analytics-prod"),
    );
    await click("close");
    await p.goto(url);
    await click("configure");
    await p.setInputFiles("#profileFile", tmp + "/saved.json");
    await p.waitForFunction(() =>
      document.querySelector("#profileHint").textContent.includes("Loaded"),
    );
    assert(await p.isChecked("#azure"));
    assert.equal(await p.inputValue("#external"), "");
    for (let i = 0; i < 5; i++) await next();
    await p.waitForSelector("#review dt");
    assert((await p.textContent("#review")).includes("payments-prod"));
    await click("resetWizard");
    await next();
    await next();
    await next();
    await p.waitForSelector("#formError");
    await p.fill("#accounts", "123456789012");
    await next();
    await p.uncheck("#all");
    await p.fill("#regions", "us-east-1");
    await next();
    await next();
    await p.waitForSelector("#review dt");
    await next();
    await p.waitForSelector("#liveCounts:not(:empty)");
    await click("cancel");
    await p.waitForSelector("#formError");
    assert((await p.textContent("#formError")).includes("Cancelled"));
    const [r] = await Promise.all([
      p.waitForResponse((r) => r.url().endsWith("/api/scan")),
      next(),
    ]);
    const data = await r.text();
    assert(!data.includes("NEVER_IN_BROWSER"));
    assert(data.includes('"Done":1'));
    assert(data.includes('"Report"'));
    await p.waitForSelector("#setup", { state: "hidden" });
    assert.equal(await p.locator(".group").count(), 1);
    await p.setViewportSize({ width: 375, height: 720 });
    await click("new");
    await p.check("#azure");
    for (let i = 0; i < 6; i++) {
      assert(
        await p.evaluate(
          () =>
            document.querySelector("#stage").scrollWidth <=
            document.querySelector("#stage").clientWidth + 2,
        ),
        "mobile width step " + i,
      );
      if (i === 2) await p.fill("#subs", id);
      if (i < 5) await next();
    }
    await p.waitForSelector("#review dt");
    await p.locator("#yaml").scrollIntoViewIfNeeded();
    await aligned(true);
    assert.deepEqual(errors, []);
    console.log("Wizard checks passed");
  } finally {
    app.kill();
    mock.close();
    if (browser) await browser.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
