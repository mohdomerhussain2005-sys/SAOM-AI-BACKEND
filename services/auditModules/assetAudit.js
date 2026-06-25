/*****************************************************************
 * SAOM-AI
 * Asset Audit Module
 *
 * Evaluates the security quality of the asset inventory using the
 * existing Asset model fields: risk level, operational status,
 * ownership metadata, department assignment, and scan freshness.
 *****************************************************************/

const Asset = require("../../models/Asset");

const RISK_LEVEL_SCORES = Object.freeze({
  Low: 100,
  Medium: 75,
  High: 45,
  Critical: 10,
});

const ASSET_STATUS_SCORES = Object.freeze({
  Online: 100,
  Offline: 65,
  Compromised: 0,
});

const RECENT_SCAN_DAYS = 7;

async function runAssetAudit(context = {}) {
  try {
    const assets = Array.isArray(context.assets)
      ? context.assets
      : await Asset.find().lean();

    const metrics = buildAssetMetrics(assets);
    const checks = buildAssetChecks(metrics);
    const recommendations = buildAssetRecommendations(metrics);
    const departmentScores = buildDepartmentScores(assets);

    return {
      key: "asset_security",
      module: "Asset Security",
      score: calculateAssetScore(metrics),
      metrics,
      checks,
      recommendations,
      department_scores: departmentScores,
    };
  } catch (error) {
    error.message = `Asset audit failed: ${error.message}`;
    throw error;
  }
}

function buildAssetMetrics(assets) {
  const totalAssets = assets.length;
  const atRiskAssets = assets.filter(isAssetAtRisk);
  const compromisedAssets = assets.filter(
    (asset) => asset.status === "Compromised"
  );
  const metadataCompleteAssets = assets.filter(hasRequiredAssetMetadata);
  const recentlyScannedAssets = assets.filter((asset) =>
    isRecentlyScanned(asset.last_scan, RECENT_SCAN_DAYS)
  );

  return {
    total_assets: totalAssets,
    assets_at_risk: atRiskAssets.length,
    compromised_assets: compromisedAssets.length,
    metadata_complete_assets: metadataCompleteAssets.length,
    recently_scanned_assets: recentlyScannedAssets.length,
    risk_level_score: average(
      assets.map((asset) => RISK_LEVEL_SCORES[asset.risk_level] ?? 50),
      totalAssets === 0 ? 0 : 100
    ),
    status_score: average(
      assets.map((asset) => ASSET_STATUS_SCORES[asset.status] ?? 50),
      totalAssets === 0 ? 0 : 100
    ),
    metadata_completion_rate: percentage(
      metadataCompleteAssets.length,
      totalAssets
    ),
    scan_freshness_rate: percentage(recentlyScannedAssets.length, totalAssets),
    at_risk_rate: percentage(atRiskAssets.length, totalAssets),
  };
}

function calculateAssetScore(metrics) {
  if (metrics.total_assets === 0) {
    return 0;
  }

  return roundScore(
    metrics.risk_level_score * 0.45 +
      metrics.status_score * 0.25 +
      metrics.metadata_completion_rate * 0.2 +
      metrics.scan_freshness_rate * 0.1
  );
}

function buildAssetChecks(metrics) {
  return [
    {
      category: "Asset Security",
      check_name: "Asset inventory exists",
      status: metrics.total_assets > 0 ? "PASS" : "FAIL",
      remarks:
        metrics.total_assets > 0
          ? `${metrics.total_assets} assets are registered in the inventory.`
          : "No assets are registered, so security posture cannot be measured reliably.",
    },
    {
      category: "Asset Security",
      check_name: "High-risk asset exposure",
      status: ratioStatus(metrics.at_risk_rate, 10, 25),
      remarks:
        metrics.assets_at_risk === 0
          ? "No assets are currently marked High, Critical, or Compromised."
          : `${metrics.assets_at_risk} assets are High, Critical, or Compromised.`,
    },
    {
      category: "Asset Security",
      check_name: "Compromised asset containment",
      status: metrics.compromised_assets === 0 ? "PASS" : "FAIL",
      remarks:
        metrics.compromised_assets === 0
          ? "No assets are marked as Compromised."
          : `${metrics.compromised_assets} compromised assets require immediate containment.`,
    },
    {
      category: "Asset Security",
      check_name: "Required asset metadata",
      status: coverageStatus(metrics.metadata_completion_rate, 95, 80),
      remarks: `${metrics.metadata_completion_rate}% of assets include hostname, IP address, operating system, department, and owner.`,
    },
    {
      category: "Asset Security",
      check_name: "Recent asset scan coverage",
      status: coverageStatus(metrics.scan_freshness_rate, 90, 70),
      remarks: `${metrics.scan_freshness_rate}% of assets were scanned within the last ${RECENT_SCAN_DAYS} days.`,
    },
  ];
}

function buildAssetRecommendations(metrics) {
  const recommendations = [];

  if (metrics.total_assets === 0) {
    recommendations.push(
      "Create and maintain a complete asset inventory before running future security audits."
    );
  }

  if (metrics.assets_at_risk > 0) {
    recommendations.push(
      `Prioritize remediation for ${metrics.assets_at_risk} High, Critical, or Compromised assets.`
    );
  }

  if (metrics.compromised_assets > 0) {
    recommendations.push(
      "Isolate compromised assets and verify cleanup before returning them to Online status."
    );
  }

  if (metrics.metadata_completion_rate < 95) {
    recommendations.push(
      "Complete missing asset owner, department, operating system, hostname, and IP address fields."
    );
  }

  if (metrics.scan_freshness_rate < 90) {
    recommendations.push(
      `Increase scan coverage so at least 90% of assets are scanned every ${RECENT_SCAN_DAYS} days.`
    );
  }

  return recommendations;
}

function buildDepartmentScores(assets) {
  const groupedAssets = groupByDepartment(assets);
  const departmentScores = {};

  for (const [department, departmentAssets] of Object.entries(groupedAssets)) {
    departmentScores[department] = calculateAssetScore(
      buildAssetMetrics(departmentAssets)
    );
  }

  return departmentScores;
}

function isAssetAtRisk(asset) {
  return (
    asset.status === "Compromised" ||
    asset.risk_level === "High" ||
    asset.risk_level === "Critical"
  );
}

function hasRequiredAssetMetadata(asset) {
  return [
    asset.hostname,
    asset.ip_address,
    asset.operating_system,
    asset.department,
    asset.owner,
  ].every(hasValue);
}

function isRecentlyScanned(value, maxAgeDays) {
  const date = new Date(value);

  if (Number.isNaN(date.getTime())) {
    return false;
  }

  const maxAgeMs = maxAgeDays * 24 * 60 * 60 * 1000;
  return Date.now() - date.getTime() <= maxAgeMs;
}

function groupByDepartment(assets) {
  return assets.reduce((groups, asset) => {
    const department = normalizeDepartment(asset.department);

    if (!groups[department]) {
      groups[department] = [];
    }

    groups[department].push(asset);
    return groups;
  }, {});
}

function normalizeDepartment(department) {
  return hasValue(department) ? String(department).trim() : "Unassigned";
}

function hasValue(value) {
  return value !== null && value !== undefined && String(value).trim() !== "";
}

function average(values, fallback = 0) {
  if (!values.length) {
    return fallback;
  }

  const total = values.reduce((sum, value) => sum + value, 0);
  return roundScore(total / values.length);
}

function percentage(part, total) {
  if (total === 0) {
    return 0;
  }

  return roundScore((part / total) * 100);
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

function ratioStatus(rate, warnAbove, failAbove) {
  if (rate <= warnAbove) {
    return "PASS";
  }

  if (rate <= failAbove) {
    return "WARNING";
  }

  return "FAIL";
}

function roundScore(value) {
  return Math.max(0, Math.min(100, Math.round(value)));
}

module.exports = {
  runAssetAudit,
};
