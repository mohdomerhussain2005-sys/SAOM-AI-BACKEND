/*****************************************************************
 * SAOM-AI
 * Compliance Audit Module
 *
 * Performs deterministic compliance-style checks from existing
 * project data: ownership, department classification, scan evidence,
 * alert lifecycle, critical incident handling, and risk governance.
 *****************************************************************/

const Alert = require("../../models/Alert");
const Asset = require("../../models/Asset");
const RiskScore = require("../../models/RiskScore");

const COMPLIANCE_SCAN_DAYS = 7;
const RISK_SNAPSHOT_DAYS = 7;

async function runComplianceAudit(context = {}) {
  try {
    const [assets, alerts, riskSnapshot] = await loadComplianceContext(context);
    const metrics = buildComplianceMetrics(assets, alerts, riskSnapshot);

    return {
      key: "compliance",
      module: "Compliance",
      score: calculateComplianceScore(metrics),
      metrics,
      checks: buildComplianceChecks(metrics),
      recommendations: buildComplianceRecommendations(metrics),
      department_scores: buildDepartmentScores(assets, alerts),
    };
  } catch (error) {
    error.message = `Compliance audit failed: ${error.message}`;
    throw error;
  }
}

async function loadComplianceContext(context) {
  const assets = Array.isArray(context.assets)
    ? context.assets
    : await Asset.find().lean();
  const alerts = Array.isArray(context.alerts)
    ? context.alerts
    : await Alert.find().lean();
  const riskSnapshot =
    context.riskSnapshot !== undefined
      ? context.riskSnapshot
      : await RiskScore.findOne().sort({ updated_at: -1 }).lean();

  return [assets, alerts, riskSnapshot];
}

function buildComplianceMetrics(assets, alerts, riskSnapshot) {
  const totalAssets = assets.length;
  const totalAlerts = alerts.length;
  const ownedAssets = assets.filter((asset) => hasValue(asset.owner));
  const classifiedAssets = assets.filter((asset) => hasValue(asset.department));
  const recentlyScannedAssets = assets.filter((asset) =>
    isWithinDays(asset.last_scan, COMPLIANCE_SCAN_DAYS)
  );
  const resolvedAlerts = alerts.filter((alert) => alert.status === "Resolved");
  const unresolvedCriticalAlerts = alerts.filter(
    (alert) => alert.status !== "Resolved" && alert.severity === "Critical"
  );
  const alertsWithContext = alerts.filter(
    (alert) => hasValue(alert.asset_id) || hasValue(alert.hostname)
  );
  const riskSnapshotCurrent = riskSnapshot
    ? isWithinDays(riskSnapshot.updated_at, RISK_SNAPSHOT_DAYS)
    : false;

  return {
    total_assets: totalAssets,
    total_alerts: totalAlerts,
    owned_assets: ownedAssets.length,
    classified_assets: classifiedAssets.length,
    recently_scanned_assets: recentlyScannedAssets.length,
    resolved_alerts: resolvedAlerts.length,
    unresolved_critical_alerts: unresolvedCriticalAlerts.length,
    alerts_with_context: alertsWithContext.length,
    has_risk_snapshot: Boolean(riskSnapshot),
    risk_snapshot_current: riskSnapshotCurrent,
    ownership_rate: percentage(ownedAssets.length, totalAssets),
    classification_rate: percentage(classifiedAssets.length, totalAssets),
    scan_evidence_rate: percentage(recentlyScannedAssets.length, totalAssets),
    alert_resolution_rate:
      totalAlerts === 0 ? 100 : percentage(resolvedAlerts.length, totalAlerts),
    alert_context_rate:
      totalAlerts === 0 ? 100 : percentage(alertsWithContext.length, totalAlerts),
  };
}

function calculateComplianceScore(metrics) {
  const riskGovernanceScore = metrics.risk_snapshot_current
    ? 100
    : metrics.has_risk_snapshot
      ? 70
      : 40;
  const criticalIncidentScore =
    metrics.unresolved_critical_alerts === 0
      ? 100
      : Math.max(0, 100 - metrics.unresolved_critical_alerts * 30);

  return roundScore(
    metrics.ownership_rate * 0.18 +
      metrics.classification_rate * 0.15 +
      metrics.scan_evidence_rate * 0.17 +
      metrics.alert_resolution_rate * 0.2 +
      metrics.alert_context_rate * 0.1 +
      riskGovernanceScore * 0.1 +
      criticalIncidentScore * 0.1
  );
}

function buildComplianceChecks(metrics) {
  return [
    {
      category: "Compliance",
      check_name: "Asset ownership coverage",
      status: coverageStatus(metrics.ownership_rate, 95, 80),
      remarks: `${metrics.ownership_rate}% of assets have an assigned owner.`,
    },
    {
      category: "Compliance",
      check_name: "Department classification coverage",
      status: coverageStatus(metrics.classification_rate, 95, 80),
      remarks: `${metrics.classification_rate}% of assets have a department assigned.`,
    },
    {
      category: "Compliance",
      check_name: "Recent scan evidence",
      status: coverageStatus(metrics.scan_evidence_rate, 90, 70),
      remarks: `${metrics.scan_evidence_rate}% of assets have scan evidence from the last ${COMPLIANCE_SCAN_DAYS} days.`,
    },
    {
      category: "Compliance",
      check_name: "Alert lifecycle closure",
      status: coverageStatus(metrics.alert_resolution_rate, 70, 40),
      remarks: formatAlertLifecycleRemark(metrics),
    },
    {
      category: "Compliance",
      check_name: "Critical incident handling",
      status: metrics.unresolved_critical_alerts === 0 ? "PASS" : "FAIL",
      remarks:
        metrics.unresolved_critical_alerts === 0
          ? "No unresolved Critical alerts are present."
          : `${metrics.unresolved_critical_alerts} Critical alerts remain unresolved.`,
    },
    {
      category: "Compliance",
      check_name: "Risk governance evidence",
      status: riskGovernanceStatus(metrics),
      remarks: metrics.has_risk_snapshot
        ? `Risk snapshot currency target is ${RISK_SNAPSHOT_DAYS} days.`
        : "No RiskScore snapshot is available for governance evidence.",
    },
  ];
}

function buildComplianceRecommendations(metrics) {
  const recommendations = [];

  if (metrics.ownership_rate < 95) {
    recommendations.push(
      "Assign owners to all assets so accountability is clear during investigations."
    );
  }

  if (metrics.classification_rate < 95) {
    recommendations.push(
      "Assign departments to all assets to support department-level compliance reporting."
    );
  }

  if (metrics.scan_evidence_rate < 90) {
    recommendations.push(
      `Maintain scan evidence for at least 90% of assets within every ${COMPLIANCE_SCAN_DAYS}-day window.`
    );
  }

  if (metrics.alert_resolution_rate < 70 && metrics.total_alerts > 0) {
    recommendations.push(
      "Document and close alert investigations so resolution evidence is available for audits."
    );
  }

  if (metrics.unresolved_critical_alerts > 0) {
    recommendations.push(
      "Resolve Critical alerts before closing the audit cycle."
    );
  }

  if (!metrics.risk_snapshot_current) {
    recommendations.push(
      `Refresh the RiskScore snapshot at least every ${RISK_SNAPSHOT_DAYS} days.`
    );
  }

  return recommendations;
}

function buildDepartmentScores(assets, alerts) {
  const departments = collectDepartments(assets, alerts);
  const departmentScores = {};

  for (const department of departments) {
    const departmentAssets = assets.filter(
      (asset) => normalizeDepartment(asset.department) === department
    );
    const departmentAlerts = alerts.filter(
      (alert) => normalizeDepartment(alert.department) === department
    );
    const metrics = buildDepartmentComplianceMetrics(
      departmentAssets,
      departmentAlerts
    );

    departmentScores[department] = calculateDepartmentComplianceScore(metrics);
  }

  return departmentScores;
}

function buildDepartmentComplianceMetrics(assets, alerts) {
  const totalAssets = assets.length;
  const totalAlerts = alerts.length;
  const ownedAssets = assets.filter((asset) => hasValue(asset.owner));
  const recentlyScannedAssets = assets.filter((asset) =>
    isWithinDays(asset.last_scan, COMPLIANCE_SCAN_DAYS)
  );
  const resolvedAlerts = alerts.filter((alert) => alert.status === "Resolved");

  return {
    ownership_rate: percentage(ownedAssets.length, totalAssets),
    scan_evidence_rate: percentage(recentlyScannedAssets.length, totalAssets),
    alert_resolution_rate:
      totalAlerts === 0 ? 100 : percentage(resolvedAlerts.length, totalAlerts),
  };
}

function calculateDepartmentComplianceScore(metrics) {
  return roundScore(
    metrics.ownership_rate * 0.35 +
      metrics.scan_evidence_rate * 0.35 +
      metrics.alert_resolution_rate * 0.3
  );
}

function collectDepartments(assets, alerts) {
  const departments = new Set();

  for (const asset of assets) {
    departments.add(normalizeDepartment(asset.department));
  }

  for (const alert of alerts) {
    departments.add(normalizeDepartment(alert.department));
  }

  return Array.from(departments).sort();
}

function riskGovernanceStatus(metrics) {
  if (metrics.risk_snapshot_current) {
    return "PASS";
  }

  if (metrics.has_risk_snapshot) {
    return "WARNING";
  }

  return "FAIL";
}

function coverageStatus(rate, passAt, warnAt) {
  if (rate >= passAt) {
    return "PASS";
  }

  if (rate >= warnAt) {
    return "WARNING";
  }

  return "FAIL";
}

function formatAlertLifecycleRemark(metrics) {
  return `${metrics.resolved_alerts} of ${
    metrics.total_alerts
  } alerts are resolved (${percentageWithOneDecimal(
    metrics.resolved_alerts,
    metrics.total_alerts
  )}%).`;
}

function isWithinDays(value, maxAgeDays) {
  const date = new Date(value);

  if (Number.isNaN(date.getTime())) {
    return false;
  }

  const maxAgeMs = maxAgeDays * 24 * 60 * 60 * 1000;
  return Date.now() - date.getTime() <= maxAgeMs;
}

function normalizeDepartment(department) {
  return hasValue(department) ? String(department).trim() : "Unassigned";
}

function hasValue(value) {
  return value !== null && value !== undefined && String(value).trim() !== "";
}

function percentage(part, total) {
  if (total === 0) {
    return 0;
  }

  return roundScore((part / total) * 100);
}

function percentageWithOneDecimal(part, total) {
  if (total === 0) {
    return "100.0";
  }

  return ((part / total) * 100).toFixed(1);
}

function roundScore(value) {
  return Math.max(0, Math.min(100, Math.round(value)));
}

module.exports = {
  runComplianceAudit,
};
