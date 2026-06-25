/*****************************************************************
 * SAOM-AI
 * Alert Audit Module
 *
 * Evaluates alert health using the existing Alert model fields:
 * status, severity, risk score, detection time, and asset context.
 *****************************************************************/

const Alert = require("../../models/Alert");

const STALE_ALERT_HOURS = 24;

const SEVERITY_SAFETY_SCORES = Object.freeze({
  Low: 100,
  Medium: 75,
  High: 45,
  Critical: 10,
});

async function runAlertAudit(context = {}) {
  try {
    const alerts = Array.isArray(context.alerts)
      ? context.alerts
      : await Alert.find().lean();

    const departments = collectDepartments(context.assets, alerts);
    const metrics = buildAlertMetrics(alerts);
    const checks = buildAlertChecks(metrics);
    const recommendations = buildAlertRecommendations(metrics);

    return {
      key: "alert_security",
      module: "Alert Security",
      score: calculateAlertScore(metrics),
      metrics,
      checks,
      recommendations,
      department_scores: buildDepartmentScores(alerts, departments),
    };
  } catch (error) {
    error.message = `Alert audit failed: ${error.message}`;
    throw error;
  }
}

function buildAlertMetrics(alerts) {
  const totalAlerts = alerts.length;
  const openAlerts = alerts.filter((alert) => alert.status === "Open");
  const investigatingAlerts = alerts.filter(
    (alert) => alert.status === "Investigating"
  );
  const resolvedAlerts = alerts.filter((alert) => alert.status === "Resolved");
  const activeAlerts = alerts.filter((alert) => alert.status !== "Resolved");
  const unresolvedCriticalAlerts = activeAlerts.filter(
    (alert) => alert.severity === "Critical"
  );
  const staleActiveAlerts = activeAlerts.filter((alert) =>
    isStaleAlert(alert.detected_at, STALE_ALERT_HOURS)
  );
  const alertsWithAssetContext = alerts.filter(hasAssetContext);

  return {
    total_alerts: totalAlerts,
    open_alerts: openAlerts.length,
    investigating_alerts: investigatingAlerts.length,
    resolved_alerts: resolvedAlerts.length,
    active_alerts: activeAlerts.length,
    unresolved_alerts: activeAlerts.length,
    unresolved_critical_alerts: unresolvedCriticalAlerts.length,
    stale_active_alerts: staleActiveAlerts.length,
    alerts_with_asset_context: alertsWithAssetContext.length,
    resolution_rate:
      totalAlerts === 0 ? 100 : percentage(resolvedAlerts.length, totalAlerts),
    active_rate: percentage(activeAlerts.length, totalAlerts),
    asset_context_rate:
      totalAlerts === 0
        ? 100
        : percentage(alertsWithAssetContext.length, totalAlerts),
    average_alert_safety_score: average(
      alerts.map((alert) => alertSafetyScore(alert)),
      100
    ),
  };
}

function calculateAlertScore(metrics) {
  if (metrics.total_alerts === 0) {
    return 100;
  }

  const activeBacklogScore = 100 - metrics.active_rate * 0.6;
  const criticalControlScore = Math.max(
    0,
    100 - metrics.unresolved_critical_alerts * 25
  );

  return roundScore(
    metrics.resolution_rate * 0.3 +
      activeBacklogScore * 0.25 +
      criticalControlScore * 0.25 +
      metrics.average_alert_safety_score * 0.2
  );
}

function buildAlertChecks(metrics) {
  return [
    {
      category: "Alert Security",
      check_name: "Critical alert resolution",
      status: metrics.unresolved_critical_alerts === 0 ? "PASS" : "FAIL",
      remarks:
        metrics.unresolved_critical_alerts === 0
          ? "No Critical alerts are currently unresolved."
          : `${metrics.unresolved_critical_alerts} Critical alerts remain unresolved.`,
    },
    {
      category: "Alert Security",
      check_name: "Open alert backlog",
      status: backlogStatus(metrics),
      remarks: `${metrics.open_alerts} Open and ${metrics.investigating_alerts} Investigating alerts are active.`,
    },
    {
      category: "Alert Security",
      check_name: "Alert resolution rate",
      status: coverageStatus(metrics.resolution_rate, 70, 40),
      remarks: formatResolutionRateRemark(metrics),
    },
    {
      category: "Alert Security",
      check_name: "Alert-to-asset context",
      status: coverageStatus(metrics.asset_context_rate, 90, 70),
      remarks: `${metrics.asset_context_rate}% of alerts include an asset reference or hostname.`,
    },
    {
      category: "Alert Security",
      check_name: "Stale unresolved alerts",
      status: staleAlertStatus(metrics),
      remarks:
        metrics.stale_active_alerts === 0
          ? `No active alerts are older than ${STALE_ALERT_HOURS} hours.`
          : `${metrics.stale_active_alerts} active alerts are older than ${STALE_ALERT_HOURS} hours.`,
    },
  ];
}

function buildAlertRecommendations(metrics) {
  const recommendations = [];

  if (metrics.unresolved_critical_alerts > 0) {
    recommendations.push(
      `Resolve or formally contain ${metrics.unresolved_critical_alerts} unresolved Critical alerts.`
    );
  }

  if (metrics.active_alerts > 0) {
    recommendations.push(
      `Triage ${metrics.active_alerts} active alerts and move validated cases into Resolved status.`
    );
  }

  if (metrics.resolution_rate < 70 && metrics.total_alerts > 0) {
    recommendations.push(
      "Improve alert handling workflow so at least 70% of alerts reach Resolved status."
    );
  }

  if (metrics.asset_context_rate < 90 && metrics.total_alerts > 0) {
    recommendations.push(
      "Attach alerts to affected assets so investigations can identify owners and departments quickly."
    );
  }

  if (metrics.stale_active_alerts > 0) {
    recommendations.push(
      `Review stale active alerts older than ${STALE_ALERT_HOURS} hours and document containment decisions.`
    );
  }

  return recommendations;
}

function buildDepartmentScores(alerts, departments) {
  const departmentScores = {};

  for (const department of departments) {
    const departmentAlerts = alerts.filter(
      (alert) => normalizeDepartment(alert.department) === department
    );

    departmentScores[department] = calculateAlertScore(
      buildAlertMetrics(departmentAlerts)
    );
  }

  return departmentScores;
}

function collectDepartments(assets = [], alerts = []) {
  const departments = new Set();

  for (const asset of Array.isArray(assets) ? assets : []) {
    departments.add(normalizeDepartment(asset.department));
  }

  for (const alert of alerts) {
    departments.add(normalizeDepartment(alert.department));
  }

  return Array.from(departments).sort();
}

function alertSafetyScore(alert) {
  if (typeof alert.risk_score === "number") {
    return 100 - Math.max(0, Math.min(100, alert.risk_score));
  }

  return SEVERITY_SAFETY_SCORES[alert.severity] ?? 50;
}

function hasAssetContext(alert) {
  return hasValue(alert.asset_id) || hasValue(alert.hostname);
}

function isStaleAlert(value, maxAgeHours) {
  const date = new Date(value);

  if (Number.isNaN(date.getTime())) {
    return false;
  }

  const maxAgeMs = maxAgeHours * 60 * 60 * 1000;
  return Date.now() - date.getTime() > maxAgeMs;
}

function backlogStatus(metrics) {
  if (metrics.active_alerts === 0) {
    return "PASS";
  }

  if (metrics.active_rate <= 25 || metrics.active_alerts <= 3) {
    return "WARNING";
  }

  return "FAIL";
}

function staleAlertStatus(metrics) {
  if (metrics.stale_active_alerts === 0) {
    return "PASS";
  }

  if (metrics.unresolved_critical_alerts > 0) {
    return "FAIL";
  }

  return "WARNING";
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

function formatResolutionRateRemark(metrics) {
  return `${metrics.resolved_alerts} of ${
    metrics.total_alerts
  } alerts are resolved (${percentageWithOneDecimal(
    metrics.resolved_alerts,
    metrics.total_alerts
  )}%).`;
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

function average(values, fallback = 0) {
  if (!values.length) {
    return fallback;
  }

  const total = values.reduce((sum, value) => sum + value, 0);
  return roundScore(total / values.length);
}

function roundScore(value) {
  return Math.max(0, Math.min(100, Math.round(value)));
}

module.exports = {
  runAlertAudit,
};
