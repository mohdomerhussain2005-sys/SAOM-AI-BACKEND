/*****************************************************************
 * SAOM-AI
 * Endpoint Audit Module
 *
 * Reviews endpoint posture from the Asset model because each asset
 * represents a managed device with status, OS, and scan metadata.
 *****************************************************************/

const Asset = require("../../models/Asset");

const ENDPOINT_SCAN_DAYS = 7;

async function runEndpointAudit(context = {}) {
  try {
    const assets = Array.isArray(context.assets)
      ? context.assets
      : await Asset.find().lean();

    const metrics = buildEndpointMetrics(assets);

    return {
      key: "endpoint_security",
      module: "Endpoint Security",
      score: calculateEndpointScore(metrics),
      metrics,
      checks: buildEndpointChecks(metrics),
      recommendations: buildEndpointRecommendations(metrics),
      department_scores: buildDepartmentScores(assets),
    };
  } catch (error) {
    error.message = `Endpoint audit failed: ${error.message}`;
    throw error;
  }
}

function buildEndpointMetrics(assets) {
  const totalEndpoints = assets.length;
  const onlineEndpoints = assets.filter((asset) => asset.status === "Online");
  const offlineEndpoints = assets.filter((asset) => asset.status === "Offline");
  const compromisedEndpoints = assets.filter(
    (asset) => asset.status === "Compromised"
  );
  const knownOperatingSystems = assets.filter((asset) =>
    hasValue(asset.operating_system)
  );
  const recentlyScannedEndpoints = assets.filter((asset) =>
    isRecentlyScanned(asset.last_scan, ENDPOINT_SCAN_DAYS)
  );

  return {
    total_endpoints: totalEndpoints,
    online_endpoints: onlineEndpoints.length,
    offline_endpoints: offlineEndpoints.length,
    compromised_endpoints: compromisedEndpoints.length,
    known_operating_systems: knownOperatingSystems.length,
    recently_scanned_endpoints: recentlyScannedEndpoints.length,
    online_rate: percentage(onlineEndpoints.length, totalEndpoints),
    offline_rate: percentage(offlineEndpoints.length, totalEndpoints),
    os_coverage_rate: percentage(knownOperatingSystems.length, totalEndpoints),
    scan_freshness_rate: percentage(
      recentlyScannedEndpoints.length,
      totalEndpoints
    ),
  };
}

function calculateEndpointScore(metrics) {
  if (metrics.total_endpoints === 0) {
    return 0;
  }

  const containmentScore =
    metrics.compromised_endpoints === 0
      ? 100
      : Math.max(0, 100 - metrics.compromised_endpoints * 30);

  return roundScore(
    metrics.online_rate * 0.25 +
      containmentScore * 0.3 +
      metrics.scan_freshness_rate * 0.3 +
      metrics.os_coverage_rate * 0.15
  );
}

function buildEndpointChecks(metrics) {
  return [
    {
      category: "Endpoint Security",
      check_name: "Endpoint visibility",
      status: metrics.total_endpoints > 0 ? "PASS" : "FAIL",
      remarks:
        metrics.total_endpoints > 0
          ? `${metrics.total_endpoints} endpoints are visible through the asset inventory.`
          : "No endpoints are visible in the asset inventory.",
    },
    {
      category: "Endpoint Security",
      check_name: "Endpoint availability",
      status: coverageStatus(metrics.online_rate, 85, 60),
      remarks: `${metrics.online_rate}% of endpoints are currently Online.`,
    },
    {
      category: "Endpoint Security",
      check_name: "Compromised endpoint isolation",
      status: metrics.compromised_endpoints === 0 ? "PASS" : "FAIL",
      remarks:
        metrics.compromised_endpoints === 0
          ? "No endpoints are marked as Compromised."
          : `${metrics.compromised_endpoints} endpoints are marked as Compromised.`,
    },
    {
      category: "Endpoint Security",
      check_name: "Endpoint scan freshness",
      status: coverageStatus(metrics.scan_freshness_rate, 90, 70),
      remarks: `${metrics.scan_freshness_rate}% of endpoints were scanned within the last ${ENDPOINT_SCAN_DAYS} days.`,
    },
    {
      category: "Endpoint Security",
      check_name: "Operating system coverage",
      status: coverageStatus(metrics.os_coverage_rate, 95, 80),
      remarks: `${metrics.os_coverage_rate}% of endpoints have an operating system recorded.`,
    },
  ];
}

function buildEndpointRecommendations(metrics) {
  const recommendations = [];

  if (metrics.total_endpoints === 0) {
    recommendations.push(
      "Register endpoints as assets so endpoint posture can be audited."
    );
  }

  if (metrics.online_rate < 85 && metrics.total_endpoints > 0) {
    recommendations.push(
      "Investigate Offline endpoints and confirm whether they are retired, isolated, or unreachable."
    );
  }

  if (metrics.compromised_endpoints > 0) {
    recommendations.push(
      "Keep compromised endpoints isolated until remediation and validation scans are complete."
    );
  }

  if (metrics.scan_freshness_rate < 90 && metrics.total_endpoints > 0) {
    recommendations.push(
      `Refresh endpoint scans so at least 90% of endpoints have scan evidence from the last ${ENDPOINT_SCAN_DAYS} days.`
    );
  }

  if (metrics.os_coverage_rate < 95 && metrics.total_endpoints > 0) {
    recommendations.push(
      "Fill missing operating system values to support endpoint patch and exposure analysis."
    );
  }

  return recommendations;
}

function buildDepartmentScores(assets) {
  const groupedAssets = groupByDepartment(assets);
  const departmentScores = {};

  for (const [department, departmentAssets] of Object.entries(groupedAssets)) {
    departmentScores[department] = calculateEndpointScore(
      buildEndpointMetrics(departmentAssets)
    );
  }

  return departmentScores;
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

function isRecentlyScanned(value, maxAgeDays) {
  const date = new Date(value);

  if (Number.isNaN(date.getTime())) {
    return false;
  }

  const maxAgeMs = maxAgeDays * 24 * 60 * 60 * 1000;
  return Date.now() - date.getTime() <= maxAgeMs;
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

function roundScore(value) {
  return Math.max(0, Math.min(100, Math.round(value)));
}

module.exports = {
  runEndpointAudit,
};
