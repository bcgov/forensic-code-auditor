/* Offline D3.js v7.9.0 dashboard renderer for forensic-code-auditor.
 * Single source of truth: reads policy_metadata, summary, populations, decisions,
 * components, and historical_research directly from #remediation-assessment-data.
 * Contains zero duplicated policy tables or priority calculations.
 */
(function () {
  "use strict";
  var dataEl = document.getElementById("remediation-assessment-data");
  if (!dataEl || typeof d3 === "undefined") return;
  var payload = JSON.parse(dataEl.textContent || "{}");
  var meta = payload.policy_metadata || {};
  var allDecisions = payload.decisions || [];
  var summary = payload.summary || {};
  var populations = payload.populations || {};
  var components = payload.components || [];
  var historical = payload.historical_research || [];
  var tooltip = document.getElementById("d3-tooltip");

  var URGENCY_COLOR = meta.urgency_colors || {};
  var URGENCY_LABEL = meta.urgency_labels || {};
  var PRIORITY_RANK = meta.priority_rank || {};
  var SEVERITIES = meta.severity_bands || [];
  var BUCKETS = meta.deployment_buckets || [];
  var MATRIX_CELLS = meta.matrix_cells || {};

  function esc(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  }

  function jumpToFinding(id) {
    var target = document.getElementById(id);
    if (target && target.tagName === "ARTICLE") {
      history.replaceState(null, "", "#" + id);
      window.dispatchEvent(new HashChangeEvent("hashchange"));
    }
  }

  function showTooltip(evt, html) {
    if (!tooltip) return;
    tooltip.innerHTML = html;
    tooltip.hidden = false;
    var x = Math.min(window.innerWidth - 360, evt.clientX + 14);
    var y = Math.min(window.innerHeight - 280, evt.clientY + 14);
    tooltip.style.left = Math.max(10, x) + "px";
    tooltip.style.top = Math.max(10, y) + "px";
  }

  function hideTooltip() {
    if (tooltip) tooltip.hidden = true;
  }

  /* Visualization C — Executive Remediation Summary & 6 Populations */
  function renderExecSummary() {
    var container = d3.select("#d3-exec-summary");
    container.html("");
    var cards = [
      { label: "Emergency action required", val: summary.emergency_action_required || 0, color: URGENCY_COLOR.EMERGENCY_ACTION || "#7f1d1d", filter: "EMERGENCY_ACTION" },
      { label: "Critical remediation", val: summary.critical_remediation_required || 0, color: URGENCY_COLOR.CRITICAL_REMEDIATION || "#b91c1c", filter: "CRITICAL_REMEDIATION" },
      { label: "Expedited remediation", val: summary.expedited_remediation_required || 0, color: URGENCY_COLOR.EXPEDITED_REMEDIATION || "#c2410c", filter: "EXPEDITED_REMEDIATION" },
      { label: "Awaiting host verification*", val: summary.awaiting_host_verification || 0, color: "#92400e", filter: null },
      { label: "No vendor patch (EoS)*", val: summary.no_vendor_patch_available || 0, color: "#9a3412", filter: null },
      { label: "Known exploited (KEV)*", val: summary.known_exploited_vulnerabilities || 0, color: "#7f1d1d", filter: null },
      { label: "Verified remediated", val: summary.verified_remediated || 0, color: URGENCY_COLOR.VERIFIED_REMEDIATED || "#15803d", filter: null },
      { label: "Verified not applicable", val: summary.verified_not_applicable || 0, color: URGENCY_COLOR.VERIFIED_NOT_APPLICABLE || "#166534", filter: null }
    ];
    var sel = container.selectAll(".d3-kpi-card").data(cards).enter().append("button")
      .attr("type", "button")
      .attr("class", "d3-kpi-card")
      .style("border-top-color", function (d) { return d.color; })
      .on("click", function (_evt, d) {
        if (d.filter) {
          document.getElementById("d3-f-prio").value = d.filter;
          refresh();
        }
      });
    sel.append("span").attr("class", "d3-kpi-val").style("color", function (d) { return d.color; }).text(function (d) { return d.val; });
    sel.append("span").attr("class", "d3-kpi-lbl").text(function (d) { return d.label; });

    var note = document.getElementById("d3-overlap-note");
    if (note) note.textContent = "* " + (summary.overlap_note || "");

    var popEl = document.getElementById("d3-populations");
    if (popEl && populations) {
      var pops = [
        ["1. Raw discovery candidates", populations.raw_discovery_candidates],
        ["2. Validated product matches", populations.validated_product_matches],
        ["3. Direct version-applicable", populations.version_applicable],
        ["4. Credibly inferred (EoS)", populations.credibly_inferred],
        ["5. Deployment-confirmed", populations.deployment_confirmed],
        ["6. Verified closed", populations.verified_closed]
      ];
      popEl.innerHTML = "<strong>Vulnerability populations (deduplicated):</strong> "
        + pops.map(function (p) { return '<span class="badge b-status">' + esc(p[0]) + ": " + esc(p[1]) + "</span>"; }).join(" ")
        + (populations.deduplication_note ? '<span class="d3-note" style="width:100%">' + esc(populations.deduplication_note) + "</span>" : "");
    }
  }

  function showCellDrilldown(title, items) {
    var box = document.getElementById("d3-cell-drilldown");
    if (!box) return;
    if (!items.length) {
      box.hidden = true;
      box.innerHTML = "";
      return;
    }
    var pills = items.map(function (d) {
      var fill = URGENCY_COLOR[d.remediation_priority] || "#013366";
      return '<button type="button" class="id-pill d3-drill-btn" data-fid="' + esc(d.id) + '" style="border-color:' + fill + '">'
        + esc(d.id) + " (" + (d.cvss_score != null ? d.cvss_score.toFixed(1) : "Unscored") + " — " + esc(URGENCY_LABEL[d.remediation_priority] || d.remediation_priority) + ")"
        + "</button>";
    }).join(" ");
    box.innerHTML = '<div class="bc-head-row"><strong>' + esc(title) + " (" + items.length + " findings)</strong>"
      + '<button type="button" class="chip" id="d3-drill-close">Clear selection</button></div>'
      + '<div class="d3-drill-pills">' + pills + "</div>";
    box.hidden = false;
    box.querySelectorAll(".d3-drill-btn").forEach(function (btn) {
      btn.addEventListener("click", function () { jumpToFinding(btn.dataset.fid); });
    });
    var cls = document.getElementById("d3-drill-close");
    if (cls) cls.addEventListener("click", function () { box.hidden = true; });
  }

  /* Visualization A — Primary Remediation Priority Matrix */
  function renderPriorityMatrix(filtered) {
    var host = d3.select("#d3-priority-matrix");
    host.html("");
    var W = 780, H = 310, m = { top: 44, right: 16, bottom: 16, left: 148 };
    var iw = W - m.left - m.right, ih = H - m.top - m.bottom;
    var cw = iw / (BUCKETS.length || 1), ch = ih / (SEVERITIES.length || 1);

    var svg = host.append("svg").attr("class", "matrix-svg").attr("viewBox", "0 0 " + W + " " + H).attr("width", "100%");
    var g = svg.append("g").attr("transform", "translate(" + m.left + "," + m.top + ")");

    BUCKETS.forEach(function (b, bi) {
      g.append("text").attr("x", bi * cw + cw / 2).attr("y", -14).attr("text-anchor", "middle")
        .attr("font-size", 10.5).attr("font-weight", 700).attr("fill", "#013366").text(b.label);
    });

    SEVERITIES.forEach(function (s, si) {
      g.append("text").attr("x", -10).attr("y", si * ch + ch / 2 + 4).attr("text-anchor", "end")
        .attr("font-size", 11).attr("font-weight", 700).attr("fill", "#1f2937").text(s.label);

      BUCKETS.forEach(function (b, bi) {
        var key = s.key + "|" + b.key;
        var def = MATRIX_CELLS[key] || { priority: "ROUTINE_INVESTIGATION", label: "Review" };
        var items = filtered.filter(function (d) { return d.technical_severity === s.key && d.deployment_bucket === b.key; });
        var topPrio = def.priority;
        var derivedLabel = def.label;
        var escRules = [];
        items.forEach(function (d) {
          if ((PRIORITY_RANK[d.remediation_priority] || 0) >= (PRIORITY_RANK[topPrio] || 0)) {
            topPrio = d.remediation_priority;
            derivedLabel = d.remediation_action_label || derivedLabel;
          }
          (d.triggered_policy_rules || []).forEach(function (r) {
            if (r.indexOf("ESC-") === 0 && escRules.indexOf(r) === -1) escRules.push(r);
          });
        });
        var bg = URGENCY_COLOR[topPrio] || "#4b5563";
        var cell = g.append("g").attr("transform", "translate(" + (bi * cw) + "," + (si * ch) + ")")
          .style("cursor", items.length ? "pointer" : "default")
          .on("click", function () {
            if (!items.length) return;
            showCellDrilldown(s.label + " × " + b.label + " — " + (URGENCY_LABEL[topPrio] || topPrio), items);
          })
          .on("mousemove", function (evt) {
            if (!items.length) return;
            var ids = items.slice(0, 8).map(function (i) { return esc(i.id); }).join(", ");
            if (items.length > 8) ids += " +" + (items.length - 8) + " more";
            showTooltip(evt, "<strong>" + esc(s.label) + " × " + esc(b.label) + "</strong><br>"
              + "<strong>Derived urgency:</strong> " + esc(URGENCY_LABEL[topPrio] || topPrio) + "<br>"
              + "<strong>Action:</strong> " + esc(derivedLabel) + "<br>"
              + (escRules.length ? "<strong>Escalation overrides:</strong> " + esc(escRules.join(", ")) + "<br>" : "")
              + "<strong>Count:</strong> " + items.length + " (" + ids + ")<br><em>Click to list all matching findings</em>");
          })
          .on("mouseleave", hideTooltip);

        cell.append("rect").attr("x", 2).attr("y", 2).attr("width", cw - 4).attr("height", ch - 4).attr("rx", 6)
          .attr("fill", bg).attr("fill-opacity", items.length ? 0.92 : 0.2)
          .attr("stroke", bg).attr("stroke-width", items.length ? 1.5 : 1);

        var textFill = items.length ? "#ffffff" : "#1f2937";
        var displayLbl = items.length ? derivedLabel : def.label;
        cell.append("text").attr("x", 10).attr("y", 21).attr("font-size", 10.2).attr("font-weight", 700).attr("fill", textFill)
          .text(displayLbl.length > 34 ? displayLbl.slice(0, 32) + "…" : displayLbl);
        cell.append("text").attr("x", cw - 12).attr("y", ch - 12).attr("text-anchor", "end")
          .attr("font-size", 18).attr("font-weight", 800).attr("fill", textFill).text(items.length);
      });
    });

    var sep = document.getElementById("d3-separate-states");
    if (sep) {
      var separateKeys = [
        ["VERIFIED_REMEDIATED", "Verified remediated"],
        ["VERIFIED_NOT_APPLICABLE", "Verified N/A"],
        ["VERIFIED_MITIGATED", "Verified mitigated"],
        ["APPLICABILITY_NOT_ESTABLISHED", "Applicability not established"],
        ["ACCEPTED_RESIDUAL_RISK", "Accepted residual risk"]
      ];
      sep.innerHTML = "<strong>Separate non-active states:</strong> "
        + separateKeys.map(function (pair) {
          var c = allDecisions.filter(function (d) { return d.deployment_bucket === pair[0]; }).length;
          return '<span class="badge b-status">' + esc(pair[1]) + ": " + c + "</span>";
        }).join(" ");
    }
  }

  /* Visualization B — CVSS Distribution & Deployment Verification */
  function renderCvssScatter(filtered) {
    var host = d3.select("#d3-cvss-scatter");
    host.html("");
    var W = 780, H = 380, m = { top: 28, right: 24, bottom: 54, left: 68 };
    var iw = W - m.left - m.right, ih = H - m.top - m.bottom;

    var activeBuckets = BUCKETS.map(function (b) { return b.key; });
    var active = filtered.filter(function (d) {
      return d.cvss_score !== null && d.cvss_score !== undefined && activeBuckets.indexOf(d.deployment_bucket) !== -1;
    });
    var unscored = filtered.filter(function (d) { return d.cvss_score === null || d.cvss_score === undefined; });

    var svg = host.append("svg").attr("class", "matrix-svg").attr("viewBox", "0 0 " + W + " " + H).attr("width", "100%");
    var g = svg.append("g").attr("transform", "translate(" + m.left + "," + m.top + ")");

    var x = d3.scaleBand().domain(activeBuckets).range([0, iw]).paddingInner(0.08).paddingOuter(0.04);
    var y = d3.scaleLinear().domain([0, 10]).range([ih, 0]);

    [9.0, 7.0, 4.0].forEach(function (t) {
      g.append("line").attr("x1", 0).attr("x2", iw).attr("y1", y(t)).attr("y2", y(t))
        .attr("stroke", t === 7.0 ? "#9b1c1c" : "#d1d5db").attr("stroke-dasharray", "4,4");
    });

    BUCKETS.forEach(function (b, idx) {
      if (idx > 0) {
        g.append("line").attr("x1", x(b.key) - 6).attr("x2", x(b.key) - 6).attr("y1", 0).attr("y2", ih)
          .attr("stroke", "#cbd5e1").attr("stroke-dasharray", "3,3");
      }
      g.append("text").attr("x", x(b.key) + x.bandwidth() / 2).attr("y", ih + 22).attr("text-anchor", "middle")
        .attr("font-size", 10.5).attr("font-weight", 700).attr("fill", "#1f2937").text(b.label);
    });

    g.append("g").call(d3.axisLeft(y).tickValues([0, 2, 4, 7, 9, 10]).tickFormat(d3.format(".1f")));
    g.append("rect").attr("width", iw).attr("height", ih).attr("fill", "none").attr("stroke", "#013366").attr("stroke-width", 1.2);
    g.append("text").attr("transform", "rotate(-90)").attr("x", -ih / 2).attr("y", -46).attr("text-anchor", "middle")
      .attr("font-size", 11).attr("font-weight", 700).attr("fill", "#013366").text("PUBLISHED CVSS SCORE (0.0–10.0)");

    var placed = [];
    var nodes = active.slice().sort(function (a, b) { return b.cvss_score - a.cvss_score || a.id.localeCompare(b.id); });
    nodes.forEach(function (d) {
      var bx = x(d.deployment_bucket) + x.bandwidth() / 2;
      var minX = x(d.deployment_bucket) + 14, maxX = x(d.deployment_bucket) + x.bandwidth() - 14;
      var py = y(d.cvss_score);
      var px = bx;
      for (var step = 0; step < 30; step++) {
        var cand = step === 0 ? bx : bx + (step % 2 === 1 ? 1 : -1) * Math.ceil(step / 2) * 23;
        if (cand < minX || cand > maxX) continue;
        var ok = placed.every(function (p) { return Math.hypot(cand - p[0], py - p[1]) >= 21; });
        if (ok) { px = cand; break; }
      }
      placed.push([px, py]);
      var fill = URGENCY_COLOR[d.remediation_priority] || "#4b5563";
      var isKev = d.known_exploitation === "CISA_KEV" || d.known_exploitation === "CONFIRMED_IN_WILD";
      var node = g.append("g").attr("class", "matrix-dot").attr("transform", "translate(" + px + "," + py + ")")
        .on("click", function () { jumpToFinding(d.id); })
        .on("mousemove", function (evt) {
          showTooltip(evt,
            "<strong>" + esc(d.id) + "</strong> (" + esc(d.product) + " / " + esc(d.component) + ")<br>"
            + "<strong>CVSS:</strong> " + d.cvss_score.toFixed(1) + " (v" + esc(d.cvss_version) + ") — " + esc(d.technical_severity) + "<br>"
            + "<strong>Applicability basis:</strong> " + esc(d.applicability_basis) + "<br>"
            + "<strong>Exploit / Threat:</strong> " + esc(d.exploit_maturity) + " / " + esc(d.known_exploitation) + "<br>"
            + "<strong>Affected versions:</strong> " + esc((d.affected_versions || []).join(", ") || "See advisory") + "<br>"
            + "<strong>Installed patch / Vendor patch:</strong> " + esc(d.installed_patch_verification) + " / " + esc(d.vendor_patch_availability) + "<br>"
            + "<strong>Remediation priority:</strong> <span style='color:#fca5a5;font-weight:700'>" + esc(URGENCY_LABEL[d.remediation_priority] || d.remediation_priority) + "</span><br>"
            + "<strong>Why:</strong> " + esc(d.decision_rationale) + "<br>"
            + "<strong>Evidence:</strong> " + esc((d.evidence_references || []).join(", ") || "None")
          );
        })
        .on("mouseleave", hideTooltip);

      if (isKev) {
        node.append("path").attr("d", d3.symbol().type(d3.symbolDiamond).size(320))
          .attr("fill", fill).attr("stroke", "#fcba19").attr("stroke-width", 2.2);
      } else {
        node.append("circle").attr("r", 10.5).attr("fill", fill)
          .attr("stroke", d.exploit_maturity === "DEMONSTRATED_POC" ? "#fcba19" : "#ffffff")
          .attr("stroke-width", d.exploit_maturity === "DEMONSTRATED_POC" ? 2.2 : 1.4);
      }
      node.append("text").attr("y", 3).attr("text-anchor", "middle").attr("font-size", 7.2)
        .attr("font-weight", 700).attr("fill", "#ffffff").text(d.cvss_score.toFixed(1));
    });

    var unEl = document.getElementById("d3-unscored-strip");
    if (unEl) {
      unEl.textContent = unscored.length
        ? "Unscored findings (CVSS unavailable — never fabricated): " + unscored.map(function (u) { return u.id; }).join(", ")
        : "All active findings carry published CVSS scores (zero fabricated midpoints). Diamond = Known Exploited / KEV; gold ring = Demonstrated PoC.";
    }
  }

  /* Visualization D — Vulnerability Evidence & Deterministic Decision Flow */
  function renderDecisionFlow() {
    var host = d3.select("#d3-decision-flow");
    host.html("");
    var W = 820, H = 250;
    var svg = host.append("svg").attr("class", "matrix-svg").attr("viewBox", "0 0 " + W + " " + H).attr("width", "100%");
    var steps = [
      { x: 10, y: 20, w: 145, h: 48, t: "1. Authoritative Evidence", sub: "NVD / Vendor / KEV", c: "#013366" },
      { x: 175, y: 20, w: 145, h: 48, t: "2. Version & Lifecycle", sub: "Basis & Patch Availability", c: "#013366" },
      { x: 340, y: 20, w: 145, h: 48, t: "3. Exploit & Threat", sub: "PoC / KEV / In-Wild", c: "#013366" },
      { x: 505, y: 20, w: 145, h: 48, t: "4. Applicability & Impact", sub: "Surface & Controls", c: "#013366" },
      { x: 670, y: 20, w: 140, h: 48, t: "5. Policy Engine", sub: "remediation_policy.py", c: "#7f1d1d" },
      { x: 110, y: 112, w: 185, h: 52, t: "6A. Parallel Verification", sub: "opatch / config / reachability", c: "#92400e" },
      { x: 320, y: 112, w: 185, h: 52, t: "6B. Parallel Containment", sub: "Segment / WAF / Block T3", c: "#b91c1c" },
      { x: 530, y: 112, w: 195, h: 52, t: "6C. Parallel Remediation", sub: "SPB / Upgrade 14c / Change Req", c: "#b91c1c" },
      { x: 265, y: 192, w: 295, h: 44, t: "7. Typed Evidence Closure", sub: "Fresh, Affirmative, Asset-Matched Only", c: "#15803d" }
    ];
    [[0, 1], [1, 2], [2, 3], [3, 4], [4, 5], [4, 6], [4, 7], [5, 8], [6, 8], [7, 8]].forEach(function (e) {
      var a = steps[e[0]], b = steps[e[1]];
      svg.append("line").attr("x1", a.x + a.w / 2).attr("y1", a.y + a.h).attr("x2", b.x + b.w / 2).attr("y2", b.y)
        .attr("stroke", "#64748b").attr("stroke-width", 1.5);
    });
    steps.forEach(function (s) {
      var g = svg.append("g").attr("transform", "translate(" + s.x + "," + s.y + ")");
      g.append("rect").attr("width", s.w).attr("height", s.h).attr("rx", 6).attr("fill", "#ffffff").attr("stroke", s.c).attr("stroke-width", 2);
      g.append("text").attr("x", s.w / 2).attr("y", 20).attr("text-anchor", "middle").attr("font-size", 10.5).attr("font-weight", 700).attr("fill", s.c).text(s.t);
      g.append("text").attr("x", s.w / 2).attr("y", 36).attr("text-anchor", "middle").attr("font-size", 9.2).attr("fill", "#374151").text(s.sub);
    });
  }

  /* Visualization E — Component Inventory & Assessment Coverage (No Misleading Product-Wide Bars) */
  function renderComponents() {
    var covHost = document.getElementById("d3-component-coverage");
    var tableHost = document.getElementById("d3-component-table");
    if (covHost) {
      var statusColor = {
        VERIFIED_INSTALLED: "#15803d",
        OWNER_STATED: "#013366",
        VERSION_UNKNOWN: "#b45309",
        INSTALLATION_UNVERIFIED: "#6b7280"
      };
      covHost.innerHTML = components.map(function (c) {
        var status = c.inventory_status || "INSTALLATION_UNVERIFIED";
        var col = statusColor[status] || "#4b5563";
        var countText = (c.deployment_critical_count == null && c.deployment_high_count == null)
          ? "Deployment exposure: UNKNOWN (inventory required)"
          : "Deployment exposure: " + c.deployment_critical_count + " Critical / " + c.deployment_high_count + " High";
        return '<div class="cov-card" style="border-top-color:' + col + '">'
          + "<strong>" + esc(c.name || c.component || "Unknown component") + "</strong>"
          + '<span class="badge b-status" style="margin:.25rem 0;display:inline-block">' + esc(status.replace(/_/g, " ")) + "</span>"
          + "<p><strong>Version:</strong> " + esc(c.version || c.installed_version || "Unknown") + "</p>"
          + "<p><strong>" + esc(countText) + "</strong></p>"
          + "<p>" + esc(c.support_status || c.lifecycle_status || "") + "</p></div>";
      }).join("");
    }
    if (tableHost) {
      var rows = components.map(function (c) {
        var status = c.inventory_status || "INSTALLATION_UNVERIFIED";
        var critHigh = (c.deployment_critical_count == null && c.deployment_high_count == null)
          ? "UNKNOWN"
          : (c.deployment_critical_count + " / " + c.deployment_high_count);
        return "<tr><td><strong>" + esc(c.name || c.component || "Unknown component") + "</strong></td>"
          + "<td>" + esc(c.version || c.installed_version || "Unknown") + "</td>"
          + "<td>" + esc(status) + "</td>"
          + "<td>" + esc(c.support_status || c.lifecycle_status || "") + "</td>"
          + "<td>" + esc(c.patch_eligibility || "Unknown") + "</td>"
          + "<td><strong>" + esc(critHigh) + "</strong></td>"
          + "<td>" + esc(c.recommended_path || "") + "</td></tr>";
      }).join("");
      tableHost.innerHTML = '<table class="hm-table"><thead><tr>'
        + "<th>Component</th><th>Version</th><th>Inventory Status</th><th>Support Status</th>"
        + "<th>Patch Eligibility</th><th>Deployment Crit / High</th><th>Recommended Path</th>"
        + "</tr></thead><tbody>" + rows + "</tbody></table>";
    }

    var histHost = document.getElementById("d3-historical-research");
    if (histHost) {
      if (!historical.length) {
        histHost.innerHTML = "<p>No historical research records attached.</p>";
      } else {
        var hrows = historical.map(function (h) {
          return "<tr><td><strong>" + esc(h.component) + "</strong></td>"
            + "<td>" + esc(h.source) + "</td>"
            + "<td>" + esc(h.scope) + "</td>"
            + "<td>" + esc(h.raw_total) + "</td>"
            + "<td>" + esc(h.raw_critical) + " / " + esc(h.raw_high) + "</td>"
            + "<td>" + esc(h.deduplication_note) + "</td></tr>";
        }).join("");
        histHost.innerHTML = '<table class="hm-table"><thead><tr>'
          + "<th>Product / Family</th><th>Source</th><th>Query Scope</th><th>Raw Total</th>"
          + "<th>Raw Crit / High</th><th>Deduplication &amp; Overlap Warning</th>"
          + "</tr></thead><tbody>" + hrows + "</tbody></table>";
      }
    }
  }

  function populateComponentFilter() {
    var sel = document.getElementById("d3-f-comp");
    if (!sel) return;
    Array.from(new Set(allDecisions.map(function (d) { return d.component; }))).sort().forEach(function (c) {
      var opt = document.createElement("option");
      opt.value = c;
      opt.textContent = c;
      sel.appendChild(opt);
    });
  }

  function getFiltered() {
    var minCvss = document.getElementById("d3-f-cvss").value;
    var comp = document.getElementById("d3-f-comp").value;
    var prio = document.getElementById("d3-f-prio").value;
    var exp = document.getElementById("d3-f-exp").value;
    var patch = document.getElementById("d3-f-patch").value;
    return allDecisions.filter(function (d) {
      if (minCvss && (d.cvss_score == null || d.cvss_score < Number(minCvss))) return false;
      if (comp && d.component !== comp) return false;
      if (prio && d.remediation_priority !== prio) return false;
      if (exp && d.exploit_maturity !== exp) return false;
      if (patch && d.installed_patch_verification !== patch) return false;
      return true;
    });
  }

  function refresh() {
    var filtered = getFiltered();
    var cnt = document.getElementById("d3-filter-count");
    if (cnt) cnt.textContent = "Showing " + filtered.length + " of " + allDecisions.length + " evaluated findings";
    renderPriorityMatrix(filtered);
    renderCvssScatter(filtered);
  }

  var expBtn = document.getElementById("bc-acc-expand");
  var colBtn = document.getElementById("bc-acc-collapse");
  if (expBtn) expBtn.addEventListener("click", function () { document.querySelectorAll("details.bc-accordion").forEach(function (d) { d.open = true; }); });
  if (colBtn) colBtn.addEventListener("click", function () { document.querySelectorAll("details.bc-accordion").forEach(function (d) { d.open = false; }); });

  populateComponentFilter();
  renderExecSummary();
  renderDecisionFlow();
  renderComponents();
  refresh();

  ["d3-f-cvss", "d3-f-comp", "d3-f-prio", "d3-f-exp", "d3-f-patch"].forEach(function (id) {
    var el = document.getElementById(id);
    if (el) el.addEventListener("change", refresh);
  });
  var rst = document.getElementById("d3-f-reset");
  if (rst) {
    rst.addEventListener("click", function () {
      ["d3-f-cvss", "d3-f-comp", "d3-f-prio", "d3-f-exp", "d3-f-patch"].forEach(function (id) {
        var el = document.getElementById(id);
        if (el) el.value = "";
      });
      var box = document.getElementById("d3-cell-drilldown");
      if (box) box.hidden = true;
      refresh();
    });
  }
})();
