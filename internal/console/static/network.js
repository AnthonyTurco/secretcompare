"use strict";
let networkFocus, networkEdge, networkPage, networkSelection;
function resetNetwork() {
  networkSelection = null;
  detailFocus = null;
  networkFocus = null;
  networkEdge = null;
  networkPage = 0;
  $("networkContent").replaceChildren();
}
$("resetNetwork").onclick = () => {
  resetNetwork();
  renderNetwork();
};
function renderNetwork() {
  const target = $("networkContent");
  const { nodes, ranked, center, edges } = Reporting.network(
    groups,
    networkFocus,
  );
  if (!ranked.length) {
    target.innerHTML =
      '<div class="empty">No matching groups. Review the filters and coverage.</div>';
    selected = undefined;
    $("locations").replaceChildren();
    $("save").hidden = true;
    $("locationTitle").textContent = "Affected secrets";
    return;
  }
  const size = 5;
  const edge = networkEdge == null ? null : edges[networkEdge];
  const subset = edge?.groups || center?.groups || groups;
  networkSelection = edge
    ? { ids: [edge.a, edge.b], groups: subset }
    : center
      ? { ids: [center.id], groups: subset }
      : null;
  if (!subset.includes(selected)) selected = subset[0];
  if (center && !edge) {
    const first = edges.findIndex((e) => e.groups.includes(selected));
    networkPage = first < 0 ? 0 : Math.floor(first / size);
  }
  const visible = center
    ? edges.slice(networkPage * size, (networkPage + 1) * size)
    : edges;
  const displayed = center
    ? [center, ...visible.map((e) => nodes.get(e.b))]
    : ranked;
  const positions = new Map();
  const height = center ? Math.max(320, visible.length * 84 + 18) : 434;
  displayed.forEach((n, i) => {
    const angle = -Math.PI / 2 + (2 * Math.PI * i) / displayed.length;
    const point = center
      ? i
        ? [501, ((i - 0.5) * height) / visible.length]
        : [110, height / 2]
      : displayed.length === 1
        ? [310, height / 2]
        : displayed.length === 2
          ? [118 + i * 384, height / 2]
          : [310 + 208 * Math.cos(angle), height / 2 + 167 * Math.sin(angle)];
    positions.set(n.id, point);
  });
  const highlights = new Set(accounts(selected));
  const pair = (e) => e.a + " ↔ " + e.b;
  const links = visible
    .map((e, i) => {
      const [x, y] = positions.get(e.a),
        [u, v] = positions.get(e.b);
      const label =
        e.a + " ↔ " + e.b + " · " + plural(e.groups.length, "shared group");
      const line =
        ' x1="' + x + '" y1="' + y + '" x2="' + u + '" y2="' + v + '"';
      return (
        '<g role="button" tabindex="0" data-edge="' +
        (networkPage * size + i) +
        '" aria-label="' +
        esc(label) +
        '" class="' +
        (edge === e ? "picked" : e.groups.includes(selected) ? "related" : "") +
        '"><title>' +
        esc(label) +
        "</title><line" +
        line +
        ' stroke="transparent" stroke-width="20"/><line class="wire"' +
        line +
        ' stroke-width="' +
        Math.min(13, 2 + 2 * Math.log2(e.groups.length)) +
        '"/></g>'
      );
    })
    .join("");
  const cards = displayed
    .map((n, i) => {
      const [x, y] = positions.get(n.id),
        color = n.provider === "AWS" ? "#0043ce" : "#6929c4";
      const label =
        n.provider + " · " + n.id + " · " + plural(n.groups.length, "group");
      return (
        '<g role="button" tabindex="0" data-node="' +
        i +
        '" aria-label="' +
        esc(label) +
        '" transform="translate(' +
        (x - 91) +
        " " +
        (y - 31) +
        ')"><title>' +
        esc(label) +
        '</title><rect width="182" height="62" fill="' +
        (highlights.has(n.id) ? "#edf5ff" : "white") +
        '" stroke="' +
        (highlights.has(n.id) ? "#0f62fe" : "#a8a8a8") +
        '"/><rect width="5" height="62" fill="' +
        color +
        '"/><text x="15" y="23" fill="' +
        color +
        '" font-weight="600">' +
        n.provider +
        '</text><text x="169" y="23" text-anchor="end" fill="#525252">' +
        plural(n.groups.length, "group") +
        '</text><text x="15" y="46" fill="#161616" font-weight="600">' +
        esc(idShort(n.id)) +
        "</text></g>"
      );
    })
    .join("");
  const option = (v, label, active) =>
    '<option value="' +
    v +
    '"' +
    (active ? " selected" : "") +
    ">" +
    esc(label) +
    "</option>";
  const pages = Math.ceil(edges.length / size);
  target.innerHTML =
    '<div class="networkGrid"><div><div class="networkCanvas"><svg viewBox="0 0 620 ' +
    height +
    '" role="group" aria-label="Accounts sharing reuse groups">' +
    links +
    cards +
    "</svg></div>" +
    '<p class="networkKey"><span>AWS</span><span>Azure</span>Thicker lines indicate more shared groups. Blue shows the selected group.</p></div>' +
    '<div class="networkDetail"><label>Account focus<select id="focusAccount">' +
    (ranked.length <= 6 ? option("", "All accounts", !center) : "") +
    ranked
      .map((n, i) => option(i, n.provider + " · " + n.id, n === center))
      .join("") +
    "</select></label>" +
    (ranked.length > 6
      ? "<small>Large network · Showing neighbours of one account at a time.</small>"
      : "") +
    (edges.length
      ? '<label>Connection<select id="focusEdge">' +
        option("", "All connections", !edge) +
        edges
          .map((e, i) =>
            option(
              i,
              pair(e) + " · " + plural(e.groups.length, "group"),
              edge === e,
            ),
          )
          .join("") +
        "</select></label>"
      : "<p>No cross-account reuse in this selection.</p>") +
    (center && pages > 1
      ? '<div class="networkPages"><button id="netPrev" ' +
        (!networkPage ? "disabled" : "") +
        ">Previous</button> " +
        (networkPage + 1) +
        " / " +
        pages +
        ' <button id="netNext" ' +
        (networkPage + 1 === pages ? "disabled" : "") +
        ">Next</button></div>"
      : "") +
    '<label>Reuse group<select id="focusGroup">' +
    subset
      .map((f, i) =>
        option(
          i,
          f.label + " · " + plural(f.members.length, "secret"),
          selected === f,
        ),
      )
      .join("") +
    "</select></label>" +
    '<div class="networkInfo" aria-live="polite"><b>' +
    esc(selected.label) +
    " · " +
    status(selected) +
    "</b><p>" +
    plural(selected.members.length, "secret") +
    " across " +
    plural(highlights.size, "account") +
    " and " +
    plural(vaults(selected).length, "vault") +
    '</p><small>Matching locations appear below. One group can connect several pairs.</small></div><button class="link" id="netRadius">Open blast radius →</button></div></div>';
  $("locationTitle").textContent = "Affected secrets · " + selected.label;
  showLocations(
    selected,
    null,
    networkEdge != null || networkFocus ? networkSelection?.ids : null,
  );
  function redraw(id) {
    renderNetwork();
    $(id).focus({ preventScroll: true });
  }
  function focusAccount(id) {
    detailFocus = id ? "network" : null;
    networkFocus = id;
    networkEdge = null;
    networkPage = 0;
    redraw("focusAccount");
  }
  function focusEdge(i) {
    detailFocus = i != null || center ? "network" : null;
    networkEdge = i;
    networkPage = center && i !== null ? Math.floor(i / size) : 0;
    redraw("focusEdge");
  }
  $("focusAccount").onchange = (e) => focusAccount(ranked[e.target.value]?.id);
  if ($("focusEdge"))
    $("focusEdge").onchange = (e) =>
      focusEdge(e.target.value === "" ? null : Number(e.target.value));
  $("focusGroup").onchange = (e) => {
    detailFocus = "group";
    selected = subset[Number(e.target.value)];
    redraw("focusGroup");
  };
  $("netRadius").onclick = () => $("radius").click();
  for (const [id, delta] of [
    ["netPrev", -1],
    ["netNext", 1],
  ])
    if ($(id)) $(id).onclick = () => focusEdge((networkPage + delta) * size);
  for (const el of target.querySelectorAll("g[role=button]")) {
    el.onclick = () =>
      el.hasAttribute("data-edge")
        ? focusEdge(Number(el.dataset.edge))
        : focusAccount(displayed[el.dataset.node].id);
    el.onkeydown = (e) => {
      if (["Enter", " "].includes(e.key)) {
        e.preventDefault();
        el.onclick();
      }
    };
  }
}
