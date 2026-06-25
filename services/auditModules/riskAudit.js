/*****************************************************************
 * SAOM-AI
 * Risk Audit Module
 *
 * Evaluates the current organization risk snapshot using the
 * RiskScore model and validates it against active alerts/assets.
 *****************************************************************/

const Alert = require("../../models/Alert");
const Asset = require("../../models/Asset");
const RiskScore = require("../../models/RiskScore");

const RISK_LEVEL_SCORES = Object.freeze({
  Low: 100,
  Medium: 70,
  High: 40,
  Critical: 10,
});

async function runRiskAudit(context = {}) {
  try {
    const [riskSnapshot, alerts, assets] = await loadRiskContext(context);
    const metrics = buildRiskMetrics(riskSnapshot, alerts, assets);

    return {
      key: "risk_assessment",
      module: "Risk Assessment",
      score: calculateRiskScore(metrics),
      metrics,
      checks: buildRiskChecks(metrics),
      recommendations: buildRiskRecommendations(metrics),
      department_scores: {},
    };
  } catch (error) {
    error.message = `Risk audit failed: ${error.message}`;
    throw error;
  }
}

async function loadRiskContext(context) {
  const riskSnapshot =
    context.riskSnapshot !== undefined
      ? context.riskSnapshot
      : await RiskScore.findOne().sort({ updated_at: -1 }).lean();
  const alerts = Array.isArray(context.alerts)
    ? context.alerts
    : await Alert.find().lean();
  const assets = Array.isArray(context.assets)
    ? context.assets
    : await Asset.find().lean();

  return [riskSnapshot, alerts, assets];
}

function buildRiskMetrics(riskSnapshot, alerts, assets) {
  const activeAlerts = alerts.filter((alert) => alert.status !== "Resolved");
  const atRiskAssets = assets.filter(isAssetAtRisk);
  const riskScoreValue = Number(riskSnapshot?.score);
  const normalizedRiskScore = Number.isFinite(riskScoreValue)
    ? clampScore(riskScoreValue)
    : null;
  const recordedActiveAlerts = Number(riskSnapshot?.active_alerts);

  return {
    has_risk_snapshot: Boolean(riskSnapshot),
    current_risk_score: normalizedRiskScore,
    current_risk_level: riskSnapshot?.level || "Unknown",
    recorded_active_alerts: Number.isFinite(recordedActiveAlerts)
      ? Math.max(0, recordedActiveAlerts)
      : null,
    actual_active_alerts: activeAlerts.length,
    total_alerts: alerts.length,
    total_assets: assets.length,
    assets_at_risk: atRiskAssets.length,
    risk_snapshot_updated_at: riskSnapshot?.updated_at || null,
    active_alert_alignment_gap: Number.isFinite(recordedActiveAlerts)
      ? Math.abs(recordedActiveAlerts - activeAlerts.length)
      : null,
    active_alert_rate: percentage(activeAlerts.length, alerts.length),
    asset_risk_rate: percentage(atRiskAssets.length, assets.length),
  };
}

function calculateRiskScore(metrics) {
  if (!metrics.has_risk_snapshot) {
    if (metrics.actual_active_alerts === 0 && metrics.assets_at_risk === 0) {
      return 70;
    }

    return 45;
  }

  const inverseRiskScore = 100 - (metrics.current_risk_score ?? 50);
  const levelScore = RISK_LEVEL_SCORES[metrics.current_risk_level] ?? 50;
  const activeAlertScore = Math.max(0, 100 - metrics.active_alert_rate * 0.5);
  const assetExposureScore = Math.max(0, 100 - metrics.asset_risk_rate * 0.6);

  return roundScore(
    inverseRiskScore * 0.45 +
      levelScore * 0.25 +
      activeAlertScore * 0.2 +
      assetExposureScore * 0.1
  );
}

function buildRiskChecks(metrics) {
  return [
    {
      category: "Risk Assessment",
      check_name: "Risk snapshot available",
      status: metrics.has_risk_snapshot ? "PASS" : "WARNING",
      remarks: metrics.has_risk_snapshot
        ? `Current risk snapshot is ${metrics.current_risk_level} with score ${metrics.current_risk_score}.`
        : "No RiskScore snapshot exists yet; audit is using live alert and asset data only.",
    },
    {
      category: "Risk Assessment",
      check_name: "Organization risk score threshold",
      status: riskScoreStatus(metrics.current_risk_score),
      remarks:
        metrics.current_risk_score === null
          ? "No numeric organization risk score is available."
          : `Current organization risk score is ${metrics.current_risk_score}.`,
    },
    {
      category: "Risk Assessment",
      check_name: "Risk level threshold",
      status: riskLevelStatus(metrics.current_risk_level),
      remarks: `Current risk level is ${metrics.current_risk_level}.`,
    },
    {
      category: "Risk Assessment",
      check_name: "Active alert count alignment",
      status: activeAlertAlignmentStatus(metrics),
      remarks:
        metrics.recorded_active_alerts === null
          ? `Risk snapshot has no active alert count; ${metrics.actual_active_alerts} active alerts exist.`
          : `Risk snapshot records ${metrics.recorded_active_alerts} active alerts; live alert data shows ${metrics.actual_active_alerts}.`,
    },
    {
      category: "Risk Assessment",
      check_name: "At-risk asset exposure",
      status: exposureStatus(metrics.asset_risk_rate, 10, 25),
      remarks: `${metrics.assets_at_risk} of ${metrics.total_assets} assets are High, Critical, or Compromised.`,
    },
  ];
}

function buildRiskRecommendations(metrics) {
  const recommendations = [];

  if (!metrics.has_risk_snapshot) {
    recommendations.push(
      "Create a RiskScore snapshot so audit history can track risk movement over time."
    );
  }

  if ((metrics.current_risk_score ?? 0) >= 60) {
    recommendations.push(
      "Reduce the organization risk score below 60 by resolving active high-severity alerts."
    );
  }

  if (["High", "Critical"].includes(metrics.current_risk_level)) {
    recommendations.push(
      `Treat the current ${metrics.current_risk_level} risk level as an executive security priority.`
    );
  }

  if (
    metrics.recorded_active_alerts !== null &&
    metrics.active_alert_alignment_gap > 1
  ) {
    recommendations.push(
      "Recalculate the RiskScore active alert count so it matches live alert status data."
    );
  }

  if (metrics.assets_at_risk > 0) {
    recommendations.push(
      "Reduce asset-level risk by remediating High, Critical, and Compromised assets."
    );
  }

  return recommendations;
}

function isAssetAtRisk(asset) {
  return (
    asset.status === "Compromised" ||
    asset.risk_level === "High" ||
    asset.risk_level === "Critical"
  );
}

function riskScoreStatus(score) {
  if (score === null) {
    return "WARNING";
  }

  if (score < 60) {
    return "PASS";
  }

  if (score < 80) {
    return "WARNING";
  }

  return "FAIL";
}

function riskLevelStatus(level) {
  if (level === "Low") {
    return "PASS";
  }

  if (level === "Medium" || level === "Unknown") {
    return "WARNING";
  }

  return "FAIL";
}

function activeAlertAlignmentStatus(metrics) {
  if (metrics.recorded_active_alerts === null) {
    return "WARNING";
  }

  if (metrics.active_alert_alignment_gap <= 1) {
    return "PASS";
  }

  if (metrics.active_alert_alignment_gap <= 5) {
    return "WARNING";
  }

  return "FAIL";
}

function exposureStatus(rate, warnAbove, failAbove) {
  if (rate <= warnAbove) {
    return "PASS";
  }

  if (rate <= failAbove) {
    return "WARNING";
  }

  return "FAIL";
}

function percentage(part, total) {
  if (total === 0) {
    return 0;
  }

  return roundScore((part / total) * 100);
}

function clampScore(value) {
  return Math.max(0, Math.min(100, value));
}

function roundScore(value) {
  return Math.max(0, Math.min(100, Math.round(value)));
}

module.exports = {
  runRiskAudit,
};
