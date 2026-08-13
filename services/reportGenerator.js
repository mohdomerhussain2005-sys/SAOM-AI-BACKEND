const PDFDocument = require("pdfkit");
/**
 * SAOM-AI
 * Professional Security Audit Report Generator
 *
 * Converts an Audit document into a structured report payload,
 * then renders that payload into a styled PDF with PDFKit.
 */

function buildAuditReport(audit) {
  if (!audit) {
    throw new Error("Audit data is required.");
  }

  return {
    report: {
      title: "SAOM-AI Security Audit Report",
      reference: audit.audit_id,
      audit_name: audit.audit_name,
      audit_date: audit.created_at,
      completed_at: audit.completed_at,
      trigger_type: audit.trigger_type,
      generated_by: audit.generated_by,
      version: audit.report_version,
    },

    executive_summary: {
      overall_score: audit.overall_score,
      security_grade: audit.security_grade,
      security_posture: audit.security_posture,
      total_assets: audit.total_assets,
      assets_at_risk: audit.assets_at_risk,
      open_alerts: audit.open_alerts,
      resolved_alerts: audit.resolved_alerts,
      critical_findings: audit.critical_findings,
      warnings: audit.warnings,
      passed_checks: audit.passed_checks,
      ai_summary: audit.ai_summary,
    },

    security_modules: audit.module_scores || [],

    department_scores: audit.department_scores || {},

    findings: audit.checks || [],

    recommendations: audit.recommendations || [],
  };
}

// ------------------------------------------------------------
// DESIGN TOKENS
// ------------------------------------------------------------

const COLORS = {
  navy: "#0F1F3D",
  navyLight: "#1F3864",
  gray: "#595959",
  lightGray: "#F2F2F2",
  border: "#D9D9D9",
  green: "#1E7B34",
  greenBg: "#E6F4EA",
  amber: "#B7791F",
  amberBg: "#FFF4E0",
  orange: "#C2570C",
  orangeBg: "#FCE9DA",
  red: "#B42318",
  redBg: "#FBEAE9",
};

function scoreColor(score) {
  const n = Number(score) || 0;
  if (n >= 80) return COLORS.green;
  if (n >= 60) return COLORS.amber;
  if (n >= 40) return COLORS.orange;
  return COLORS.red;
}

// Four-tier module status classification, driven purely by the
// existing numeric score - no data is invented or hardcoded.
function moduleStatus(score) {
  const n = Number(score) || 0;
  if (n >= 80) return { label: "Excellent", color: COLORS.green, bg: COLORS.greenBg };
  if (n >= 60) return { label: "Moderate", color: COLORS.amber, bg: COLORS.amberBg };
  if (n >= 40) return { label: "Weak", color: COLORS.orange, bg: COLORS.orangeBg };
  return { label: "Critical", color: COLORS.red, bg: COLORS.redBg };
}

function findingStatusStyle(status) {
  const s = (status || "").toString().toLowerCase();
  if (s.includes("fail") || s.includes("critical")) {
    return { color: COLORS.red, bg: COLORS.redBg, label: status || "FAIL" };
  }
  if (s.includes("warn")) {
    return { color: COLORS.amber, bg: COLORS.amberBg, label: status || "WARNING" };
  }
  if (s.includes("pass")) {
    return { color: COLORS.green, bg: COLORS.greenBg, label: status || "PASS" };
  }
  return { color: COLORS.gray, bg: COLORS.lightGray, label: status || "N/A" };
}

function generateAuditPDF(report, res) {
  if (!report) {
    throw new Error("Report data is required.");
  }

  const doc = new PDFDocument({
    size: "A4",
    bufferPages: true, // required so we can draw header/footer + correct page totals after content is built
    margins: {
      top: 70,
      bottom: 60,
      left: 55,
      right: 55,
    },
  });

  res.setHeader("Content-Type", "application/pdf");
  res.setHeader(
    "Content-Disposition",
    `inline; filename="${report.report.reference || "SAOM-AI-Audit"}.pdf"`
  );

  doc.pipe(res);

  const pageWidth = doc.page.width;
  const pageHeight = doc.page.height;
  const CONTENT_X = 55;
  const CONTENT_W = pageWidth - 110;
  const BOTTOM_LIMIT = pageHeight - 95;

  // ------------------------------------------------------------
  // LAYOUT HELPERS
  // ------------------------------------------------------------

  function reset() {
    doc.fillColor("black").strokeColor("black").font("Helvetica").fontSize(10);
  }

  function ensureSpace(needed) {
    if (doc.y + needed > BOTTOM_LIMIT) {
      doc.addPage();
    }
  }

  function sectionTitle(title) {
    ensureSpace(40);
    const y = doc.y;
    doc.rect(CONTENT_X, y, 4, 20).fill(COLORS.navy);
    doc
      .fillColor(COLORS.navy)
      .font("Helvetica-Bold")
      .fontSize(16)
      .text(title, CONTENT_X + 11, y);
    reset();
    const lineY = y + 26;
    doc
      .moveTo(CONTENT_X, lineY)
      .lineTo(pageWidth - CONTENT_X, lineY)
      .lineWidth(0.75)
      .strokeColor(COLORS.border)
      .stroke();
    reset();
    doc.y = lineY + 14;
  }

  function subsectionTitle(title) {
    ensureSpace(20);
    doc
      .fillColor(COLORS.navyLight)
      .font("Helvetica-Bold")
      .fontSize(11)
      .text(title, CONTENT_X, doc.y);
    reset();
    doc.moveDown(0.5);
  }

  function emptyNote(text) {
    ensureSpace(18);
    doc
      .fillColor(COLORS.gray)
      .font("Helvetica-Oblique")
      .fontSize(9.5)
      .text(text, CONTENT_X, doc.y, { width: CONTENT_W });
    reset();
    doc.moveDown(0.5);
  }

  function metricCards(items) {
    if (!items.length) return;
    const gap = 8;
    const cardW = (CONTENT_W - gap * (items.length - 1)) / items.length;

    // Measure the tallest wrapped value first (e.g. "Needs Improvement")
    // and pick a font size that keeps it readable, so no card ever clips
    // or overflows regardless of how long the underlying value is.
    const measured = items.map((item) => {
      const text = String(item.value ?? 0);
      const fontSize = text.length > 10 ? 11 : text.length > 6 ? 13 : 16;
      doc.font("Helvetica-Bold").fontSize(fontSize);
      const h = doc.heightOfString(text, { width: cardW - 12, align: "center" });
      return { text, fontSize, h };
    });
    const maxValueH = Math.max(16, ...measured.map((m) => m.h));
    const valueTop = 26;
    const cardH = valueTop + maxValueH + 12;

    ensureSpace(cardH + 12);
    const y = doc.y;
    items.forEach((item, i) => {
      const x = CONTENT_X + i * (cardW + gap);
      const color = item.color || COLORS.navy;
      const { text, fontSize } = measured[i];
      doc.roundedRect(x, y, cardW, cardH, 3).lineWidth(1).stroke(COLORS.border);
      doc.rect(x + 1, y + 1, cardW - 2, 4).fill(color);
      doc
        .fillColor(COLORS.gray)
        .font("Helvetica")
        .fontSize(7.5)
        .text(String(item.label).toUpperCase(), x + 6, y + 14, {
          width: cardW - 12,
          align: "center",
        });
      doc
        .fillColor(color)
        .font("Helvetica-Bold")
        .fontSize(fontSize)
        .text(text, x + 6, y + valueTop, {
          width: cardW - 12,
          align: "center",
        });
      reset();
    });
    doc.y = y + cardH + 14;
  }

  function aiSummaryBox(text) {
    const width = CONTENT_W;
    doc.font("Helvetica").fontSize(9.5);
    const textH = doc.heightOfString(text, { width: width - 32, lineGap: 3 });
    const boxH = textH + 24;
    ensureSpace(boxH + 12);
    const y = doc.y;
    doc.rect(CONTENT_X, y, width, boxH).fill(COLORS.lightGray);
    doc.rect(CONTENT_X, y, 4, boxH).fill(COLORS.navy);
    doc
      .fillColor("#333333")
      .font("Helvetica")
      .fontSize(9.5)
      .text(text, CONTENT_X + 18, y + 12, { width: width - 34, lineGap: 3 });
    reset();
    doc.y = y + boxH + 14;
  }

  // ------------------------------------------------------------
  // SECURITY MODULES — fixed-height, row-major two-column grid
  // ------------------------------------------------------------

  function moduleCardsGrid(modules) {
    if (!modules.length) {
      emptyNote("No security module scores recorded for this audit.");
      return;
    }

    const cols = 2;
    const gap = 12;
    const cardW = (CONTENT_W - gap) / cols;

    // Internal card geometry (fixed offsets, not per-card estimates)
    const PAD = 12;
    const NAME_W = cardW - PAD * 2 - 66; // reserve space for the badge chip
    const BADGE_W = 62;
    const BADGE_H = 16;

    doc.font("Helvetica-Bold").fontSize(10);
    // Measure the tallest wrapped module name (capped at 2 lines) so every
    // card in the grid can share one uniform height - this is what keeps
    // the grid aligned and guarantees nothing gets clipped.
    let maxNameH = 0;
    modules.forEach((m) => {
      const name = m.module || m.name || m.category || "Security Module";
      const h = doc.heightOfString(name, { width: NAME_W, lineGap: 2 });
      maxNameH = Math.max(maxNameH, Math.min(h, 26)); // cap at ~2 lines
    });
    const nameZoneH = Math.max(maxNameH, 13) + 6;

    const scoreZoneH = 22; // score text line
    const barZoneH = 8; // progress bar track height
    const barGap = 8; // space above the bar
    const cardH = PAD + nameZoneH + scoreZoneH + barGap + barZoneH + PAD;
    const rowGap = 14;

    // Draws one card at an EXPLICIT, caller-supplied (x, y) — it never
    // reads or relies on doc.y, so it cannot drift regardless of how many
    // .text() calls run inside it (PDFKit advances doc.y after every
    // .text() call even when an explicit x/y is passed in, which is what
    // caused the previous misalignment between the two columns).
    function drawModuleCard(moduleData, x, y) {
      const name = moduleData.module || moduleData.name || moduleData.category || "Security Module";
      const score = Math.max(0, Math.min(100, Number(moduleData.score) || 0));
      const status = moduleStatus(score);

      doc.roundedRect(x, y, cardW, cardH, 4).lineWidth(1).stroke(COLORS.border);

      doc
        .fillColor(COLORS.navy)
        .font("Helvetica-Bold")
        .fontSize(10)
        .text(name, x + PAD, y + PAD, { width: NAME_W, lineGap: 2 });

      const badgeX = x + cardW - PAD - BADGE_W;
      const badgeY = y + PAD;
      doc.roundedRect(badgeX, badgeY, BADGE_W, BADGE_H, 8).fill(status.bg);
      doc
        .fillColor(status.color)
        .font("Helvetica-Bold")
        .fontSize(7.5)
        .text(status.label.toUpperCase(), badgeX, badgeY + 4.5, {
          width: BADGE_W,
          align: "center",
        });

      const scoreY = y + PAD + nameZoneH;
      doc
        .fillColor(status.color)
        .font("Helvetica-Bold")
        .fontSize(15)
        .text(`${score}/100`, x + PAD, scoreY, { width: cardW - PAD * 2 });

      const trackY = scoreY + scoreZoneH + barGap - 8;
      const trackW = cardW - PAD * 2;
      doc.roundedRect(x + PAD, trackY, trackW, barZoneH, 4).fill(COLORS.lightGray);
      if (score > 0) {
        const fillW = Math.max(barZoneH, (trackW * score) / 100);
        doc.roundedRect(x + PAD, trackY, fillW, barZoneH, 4).fill(status.color);
      }

      reset();
    }

    // Row-major layout: item 0/1 = row 1 (left/right), item 2/3 = row 2, etc.
    // The row's Y is captured ONCE, before either card is drawn, and both
    // columns are drawn against that same fixed anchor.
    for (let i = 0; i < modules.length; i += 2) {
      ensureSpace(cardH + rowGap);
      const rowY = doc.y;

      drawModuleCard(modules[i], CONTENT_X, rowY);
      if (modules[i + 1]) {
        drawModuleCard(modules[i + 1], CONTENT_X + cardW + gap, rowY);
      }

      doc.y = rowY + cardH + rowGap;
    }
  }

  function departmentRow(name, score) {
    const n = Number(score) || 0;
    ensureSpace(20);
    const y = doc.y;
    doc.circle(CONTENT_X + 5, y + 6, 3).fill(scoreColor(n));
    doc
      .fillColor("black")
      .font("Helvetica")
      .fontSize(9.5)
      .text(name, CONTENT_X + 16, y, { width: CONTENT_W - 100 });
    doc
      .fillColor(scoreColor(n))
      .font("Helvetica-Bold")
      .fontSize(9.5)
      .text(`${n}/100`, CONTENT_X, y, { width: CONTENT_W, align: "right" });
    reset();
    doc.y = y + 18;
  }

  function findingCard(finding, index) {
    const style = findingStatusStyle(finding.status);
    const category = finding.category || "General";
    const checkName = finding.check_name || "Security Check";
    const remarks = finding.remarks || "No remarks available.";

    const textX = CONTENT_X + 18;
    const textW = CONTENT_W - 30;

    doc.font("Helvetica").fontSize(9);
    const remarksH = doc.heightOfString(remarks, { width: textW, lineGap: 2 });
    const boxH = 46 + remarksH;

    ensureSpace(boxH + 12);
    const y = doc.y;

    doc.roundedRect(CONTENT_X, y, CONTENT_W, boxH, 4).fillAndStroke("#FFFFFF", COLORS.border);
    doc.rect(CONTENT_X, y, 5, boxH).fill(style.color);

    doc
      .fillColor(COLORS.navy)
      .font("Helvetica-Bold")
      .fontSize(10)
      .text(
        `${String(index + 1).padStart(3, "0")}   ${category} — ${checkName}`,
        textX,
        y + 12,
        { width: textW - 80 }
      );

    const badgeW = 72;
    const badgeH = 18;
    const badgeX = CONTENT_X + CONTENT_W - badgeW - 12;
    const badgeY = y + 10;
    doc.roundedRect(badgeX, badgeY, badgeW, badgeH, 9).fill(style.bg);
    doc
      .fillColor(style.color)
      .font("Helvetica-Bold")
      .fontSize(8)
      .text(style.label.toString().toUpperCase(), badgeX, badgeY + 5, {
        width: badgeW,
        align: "center",
      });

    doc
      .fillColor(COLORS.gray)
      .font("Helvetica")
      .fontSize(9)
      .text(remarks, textX, y + 32, { width: textW, lineGap: 2 });

    reset();
    doc.y = y + boxH + 10;
  }

  function recommendationItem(text, index) {
    const bubbleR = 10;
    const textX = CONTENT_X + 34;
    const textW = CONTENT_W - 34;

    doc.font("Helvetica").fontSize(10);
    const textH = doc.heightOfString(text, { width: textW, lineGap: 3 });
    const rowH = Math.max(textH, bubbleR * 2) + 14;

    ensureSpace(rowH);
    const y = doc.y;
    const cx = CONTENT_X + bubbleR;
    const cy = y + bubbleR;

    doc.circle(cx, cy, bubbleR).fill(COLORS.navy);
    doc
      .fillColor("#FFFFFF")
      .font("Helvetica-Bold")
      .fontSize(9)
      .text(String(index + 1), cx - bubbleR, cy - 5, { width: bubbleR * 2, align: "center" });

    doc
      .fillColor("black")
      .font("Helvetica")
      .fontSize(10)
      .text(text, textX, y, { width: textW, lineGap: 3 });

    reset();
    doc.y = y + rowH;
  }

  function reportInfoRow(label, value, index) {
    const rowH = 26;
    ensureSpace(rowH);
    const y = doc.y;
    if (index % 2 === 0) {
      doc.rect(CONTENT_X, y, CONTENT_W, rowH).fill(COLORS.lightGray);
    }
    doc
      .fillColor(COLORS.navy)
      .font("Helvetica-Bold")
      .fontSize(9.5)
      .text(label, CONTENT_X + 10, y + 7, { width: 160 });
    doc
      .fillColor("black")
      .font("Helvetica")
      .fontSize(9.5)
      .text(String(value ?? "N/A"), CONTENT_X + 175, y + 7, { width: CONTENT_W - 190 });
    reset();
    doc.y = y + rowH;
  }

  // ------------------------------------------------------------
  // PAGE FRAME (border, header, footer) — drawn once per buffered
  // page AFTER all content exists, so page totals are correct and
  // it never touches doc.y while content is being written.
  // ------------------------------------------------------------

  function drawPageFrame(pageNum, totalPages) {
    const margin = 25;

    doc.save();
    doc
      .lineWidth(1)
      .strokeColor(COLORS.border)
      .rect(margin, margin, pageWidth - margin * 2, pageHeight - margin * 2)
      .stroke();
    doc.restore();

    const orgName = report.report.organization_name || "Organization";

    doc
      .fillColor(COLORS.gray)
      .font("Helvetica")
      .fontSize(8.5)
      .text(orgName, 45, 34, { width: pageWidth / 2 - 45 });

    doc
      .fillColor(COLORS.navy)
      .font("Helvetica-Bold")
      .fontSize(9.5)
      .text("SAOM-AI", pageWidth - 165, 34, { width: 120, align: "right" });

    doc
      .moveTo(45, 52)
      .lineTo(pageWidth - 45, 52)
      .lineWidth(0.5)
      .strokeColor(COLORS.border)
      .stroke();

    // The footer sits inside the reserved bottom margin band (y > pageHeight
    // - margins.bottom). PDFKit's .text() auto-paginates whenever the given
    // y falls outside the writable margin area - even with an explicit y -
    // which was silently appending a stray extra page for every single
    // footer draw. Zeroing the bottom margin for this one call disables
    // that check; we restore it immediately after.
    const savedBottomMargin = doc.page.margins.bottom;
    doc.page.margins.bottom = 0;

    doc
      .fillColor(COLORS.gray)
      .font("Helvetica")
      .fontSize(7.5)
      .text("SAOM-AI Security Audit Report", 45, pageHeight - 40, {
        width: pageWidth / 2 - 45,
        lineBreak: false,
      });

    doc
      .fillColor(COLORS.gray)
      .font("Helvetica")
      .fontSize(7.5)
      .text(`Page ${pageNum} of ${totalPages}`, pageWidth - 165, pageHeight - 40, {
        width: 120,
        align: "right",
        lineBreak: false,
      });

    doc.page.margins.bottom = savedBottomMargin;
    reset();
  }

  // ==============================================================
  // COVER PAGE
  // ==============================================================

  const bandY = 70;
  const bandH = 190;
  doc.rect(26, bandY, pageWidth - 52, bandH).fill(COLORS.navy);

  doc
    .fillColor("#FFFFFF")
    .font("Helvetica-Bold")
    .fontSize(30)
    .text("SAOM-AI", 0, bandY + 34, { align: "center" });

  doc
    .fillColor("#D7E0F0")
    .font("Helvetica")
    .fontSize(14)
    .text("SECURITY AUDIT REPORT", 0, bandY + 74, { align: "center" });

  doc
    .moveTo(pageWidth / 2 - 60, bandY + 104)
    .lineTo(pageWidth / 2 + 60, bandY + 104)
    .lineWidth(1)
    .strokeColor("#4A6FA5")
    .stroke();

  doc
    .fillColor("#FFFFFF")
    .font("Helvetica")
    .fontSize(12)
    .text(report.report.audit_name || "Security Assessment", 60, bandY + 122, {
      width: pageWidth - 120,
      align: "center",
    });

  reset();
  doc.y = bandY + bandH + 30;

  doc
    .fillColor(COLORS.gray)
    .font("Helvetica")
    .fontSize(9.5)
    .text(`Audit Reference: ${report.report.reference || "N/A"}`, 0, doc.y, { align: "center" })
    .text(`Audit Date: ${report.report.audit_date || "N/A"}`, 0, doc.y + 4, { align: "center" })
    .text(`Trigger: ${report.report.trigger_type || "N/A"}`, 0, doc.y + 4, { align: "center" });

  reset();
  doc.y += 30;

  const scoreCardW = 260;
  const scoreCardH = 130;
  const scoreCardX = (pageWidth - scoreCardW) / 2;
  const scoreCardY = doc.y;
  const overallScore = report.executive_summary.overall_score ?? 0;
  const overallColor = scoreColor(overallScore);

  doc
    .roundedRect(scoreCardX, scoreCardY, scoreCardW, scoreCardH, 6)
    .lineWidth(1.5)
    .stroke(overallColor);

  doc
    .fillColor(COLORS.gray)
    .font("Helvetica")
    .fontSize(10.5)
    .text("OVERALL SECURITY SCORE", scoreCardX, scoreCardY + 18, {
      width: scoreCardW,
      align: "center",
    });

  doc
    .fillColor(overallColor)
    .font("Helvetica-Bold")
    .fontSize(34)
    .text(`${overallScore}/100`, scoreCardX, scoreCardY + 40, {
      width: scoreCardW,
      align: "center",
    });

  doc
    .fillColor("black")
    .font("Helvetica-Bold")
    .fontSize(12)
    .text(`Grade: ${report.executive_summary.security_grade || "N/A"}`, scoreCardX, scoreCardY + 82, {
      width: scoreCardW,
      align: "center",
    });

  doc
    .fillColor(COLORS.gray)
    .font("Helvetica")
    .fontSize(9.5)
    .text(report.executive_summary.security_posture || "", scoreCardX, scoreCardY + 100, {
      width: scoreCardW,
      align: "center",
    });

  reset();

  doc.addPage();

  // ==============================================================
  // EXECUTIVE SUMMARY
  // ==============================================================

  sectionTitle("Executive Summary");

  metricCards([
    { label: "Overall Score", value: `${report.executive_summary.overall_score ?? 0}/100`, color: overallColor },
    { label: "Grade", value: report.executive_summary.security_grade ?? "N/A", color: overallColor },
    { label: "Posture", value: report.executive_summary.security_posture ?? "N/A", color: COLORS.navy },
  ]);

  metricCards([
    { label: "Total Assets", value: report.executive_summary.total_assets ?? 0, color: COLORS.navy },
    {
      label: "Assets at Risk",
      value: report.executive_summary.assets_at_risk ?? 0,
      color: (report.executive_summary.assets_at_risk ?? 0) > 0 ? COLORS.red : COLORS.green,
    },
    {
      label: "Open Alerts",
      value: report.executive_summary.open_alerts ?? 0,
      color: (report.executive_summary.open_alerts ?? 0) > 0 ? COLORS.amber : COLORS.green,
    },
    { label: "Resolved Alerts", value: report.executive_summary.resolved_alerts ?? 0, color: COLORS.green },
  ]);

  subsectionTitle("AI Security Analysis");
  aiSummaryBox(report.executive_summary.ai_summary || "No AI summary available.");

  subsectionTitle("Audit Findings");
  metricCards([
    { label: "Critical", value: report.executive_summary.critical_findings ?? 0, color: COLORS.red },
    { label: "Warnings", value: report.executive_summary.warnings ?? 0, color: COLORS.amber },
    { label: "Passed Checks", value: report.executive_summary.passed_checks ?? 0, color: COLORS.green },
  ]);

  // ==============================================================
  // SECURITY MODULES + DEPARTMENT SCORES
  // ==============================================================

  doc.addPage();
  sectionTitle("Security Assessment");

  subsectionTitle("Security Modules");
  moduleCardsGrid(report.security_modules || []);

  const deptEntries = Object.entries(report.department_scores || {});
  if (deptEntries.length) {
    subsectionTitle("Department Security");
    deptEntries.forEach(([department, score]) => departmentRow(department, score));
  }

  // ==============================================================
  // FINDINGS
  // ==============================================================

  doc.addPage();
  sectionTitle("Detailed Findings");

  const findings = report.findings || [];
  if (!findings.length) {
    emptyNote("No findings were recorded for this audit.");
  } else {
    findings.forEach((finding, index) => findingCard(finding, index));
  }

  // ==============================================================
  // RECOMMENDATIONS
  // ==============================================================

  doc.addPage();
  sectionTitle("Remediation Recommendations");

  const recommendations = report.recommendations || [];
  if (!recommendations.length) {
    emptyNote("No recommendations were generated for this audit.");
  } else {
    recommendations.forEach((rec, index) => recommendationItem(rec, index));
  }

  // ==============================================================
  // REPORT INFORMATION
  // ==============================================================

  doc.addPage();
  sectionTitle("Report Information");

  const reportInfo = [
    ["Audit Reference", report.report.reference],
    ["Audit Name", report.report.audit_name],
    ["Audit Date", report.report.audit_date],
    ["Completed At", report.report.completed_at],
    ["Trigger Type", report.report.trigger_type],
    ["Generated By", report.report.generated_by],
    ["Report Version", report.report.version],
  ];

  reportInfo.forEach(([label, value], index) => reportInfoRow(label, value, index));

  // ==============================================================
  // FINALIZE: draw border/header/footer on every buffered page,
  // now that the true total page count is known.
  // ==============================================================

  const range = doc.bufferedPageRange();
  const totalPages = range.count;
  for (let i = 0; i < totalPages; i++) {
    doc.switchToPage(range.start + i);
    drawPageFrame(i + 1, totalPages);
  }

  doc.end();
}

module.exports = {
  buildAuditReport,
  generateAuditPDF,
};