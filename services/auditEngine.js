/*****************************************************************
 * SAOM-AI
 * Security Audit Engine v1.0
 *
 * Orchestrates modular audit checks, applies weighted scoring,
 * generates deterministic executive summaries, and persists a new
 * Audit document for every completed run.
 *****************************************************************/

const Alert = require("../models/Alert");
const Asset = require("../models/Asset");
const Audit = require("../models/Audit");
const RiskScore = require("../models/RiskScore");

const { runAssetAudit } = require("./auditModules/assetAudit");
const { runAlertAudit } = require("./auditModules/alertAudit");
const { runEndpointAudit } = require("./auditModules/endpointAudit");
const { runRiskAudit } = require("./auditModules/riskAudit");
const { runComplianceAudit } = require("./auditModules/complianceAudit");
const { generateAiAuditSummary } = require("./auditModules/aiAuditSummary");

const AUDIT_VERSION = "1.0";
const AUDIT_TIME_ZONE =
  process.env.AUDIT_TIME_ZONE || process.env.TZ || "Asia/Kolkata";

const TRIGGER_TYPES = Object.freeze({
  MANUAL: "MANUAL",
  SCHEDULED: "SCHEDULED",
  AUTO_AFTER_INCIDENT: "AUTO_AFTER_INCIDENT",
});

const AUDIT_MODULES = Object.freeze([
  {
    key: "asset_security",
    weight: 20,
    run: runAssetAudit,
  },
  {
    key: "alert_security",
    weight: 25,
    run: runAlertAudit,
  },
  {
    key: "endpoint_security",
    weight: 20,
    run: runEndpointAudit,
  },
  {
    key: "risk_assessment",
    weight: 20,
    run: runRiskAudit,
  },
  {
    key: "compliance",
    weight: 15,
    run: runComplianceAudit,
  },
]);

async function runSecurityAudit(options = {}) {
  const triggerType = normalizeTriggerType(options.triggerType);
  const generatedBy = normalizeGeneratedBy(options.generatedBy);
  const auditDate = options.auditDate instanceof Date ? options.auditDate : new Date();

  try {
    const context = await loadAuditContext();
    const moduleResults = await runAuditModules(context);
    const checks = moduleResults.flatMap((result) => result.checks);
    const recommendations = collectRecommendations(moduleResults);
    const moduleScores = buildModuleScores(moduleResults);
    const overallScore = calculateOverallScore(moduleScores);
    const summaryMetrics = buildSummaryMetrics(moduleResults, checks);

    const auditDraft = {
      audit_name: formatAuditName(auditDate),
      audit_id: buildAuditId(auditDate),
      trigger_type: triggerType,
      audit_status: "COMPLETED",
      overall_score: overallScore,
      security_grade: calculateSecurityGrade(overallScore),
      security_posture: calculateSecurityPosture(overallScore),
      total_assets: summaryMetrics.total_assets,
      assets_at_risk: summaryMetrics.assets_at_risk,
      open_alerts: summaryMetrics.open_alerts,
      resolved_alerts: summaryMetrics.resolved_alerts,
      critical_findings: summaryMetrics.critical_findings,
      warnings: summaryMetrics.warnings,
      passed_checks: summaryMetrics.passed_checks,
      department_scores: combineDepartmentScores(moduleResults),
      module_scores: moduleScores,
      checks,
      recommendations,
      generated_by: generatedBy,
      report_version: AUDIT_VERSION,
      created_at: auditDate,
      completed_at: new Date(),
    };

    auditDraft.ai_summary = await generateAiAuditSummary(auditDraft);

    return await createAuditDocument(auditDraft);
  } catch (error) {
    error.message = `Security audit failed: ${error.message}`;
    throw error;
  }
}

async function loadAuditContext() {
  const [assets, alerts, riskSnapshot] = await Promise.all([
    Asset.find().lean(),
    Alert.find().lean(),
    RiskScore.findOne().sort({ updated_at: -1 }).lean(),
  ]);

  return {
    assets,
    alerts,
    riskSnapshot,
  };
}

async function runAuditModules(context) {
  const results = [];

  for (const auditModule of AUDIT_MODULES) {
    const result = await auditModule.run(context);
    results.push(validateModuleResult(result, auditModule));
  }

  return results;
}

function validateModuleResult(result, auditModule) {
  if (!result || typeof result !== "object") {
    throw new Error(`${auditModule.key} returned an invalid audit result.`);
  }

  if (result.key !== auditModule.key) {
    throw new Error(
      `${auditModule.key} returned mismatched result key ${result.key}.`
    );
  }

  return {
    ...result,
    score: clampScore(result.score),
    checks: Array.isArray(result.checks) ? result.checks : [],
    recommendations: Array.isArray(result.recommendations)
      ? result.recommendations
      : [],
    department_scores:
      result.department_scores && typeof result.department_scores === "object"
        ? result.department_scores
        : {},
  };
}

function buildModuleScores(moduleResults) {
  return moduleResults.map((result) => {
    const weight = getModuleWeight(result.key);

    return {
      key: result.key,
      module: result.module,
      score: result.score,
      weight,
      weighted_score: roundScore((result.score * weight) / 100),
    };
  });
}

function calculateOverallScore(moduleScores) {
  const totalWeight = moduleScores.reduce((sum, score) => sum + score.weight, 0);

  if (totalWeight === 0) {
    return 0;
  }

  const weightedTotal = moduleScores.reduce(
    (sum, score) => sum + score.score * score.weight,
    0
  );

  return roundScore(weightedTotal / totalWeight);
}

function buildSummaryMetrics(moduleResults, checks) {
  const assetMetrics = getModuleMetrics(moduleResults, "asset_security");
  const alertMetrics = getModuleMetrics(moduleResults, "alert_security");

  return {
    total_assets: assetMetrics.total_assets || 0,
    assets_at_risk: assetMetrics.assets_at_risk || 0,
    open_alerts: alertMetrics.open_alerts || 0,
    resolved_alerts: alertMetrics.resolved_alerts || 0,
    critical_findings: checks.filter((check) => check.status === "FAIL").length,
    warnings: checks.filter((check) => check.status === "WARNING").length,
    passed_checks: checks.filter((check) => check.status === "PASS").length,
  };
}

function getModuleMetrics(moduleResults, key) {
  const result = moduleResults.find((moduleResult) => moduleResult.key === key);
  return result?.metrics || {};
}

function combineDepartmentScores(moduleResults) {
  const departments = {};

  for (const result of moduleResults) {
    const weight = getModuleWeight(result.key);

    for (const [department, score] of Object.entries(result.department_scores)) {
      const safeDepartment = normalizeDepartment(department);

      if (!departments[safeDepartment]) {
        departments[safeDepartment] = {
          weightedScore: 0,
          weight: 0,
        };
      }

      departments[safeDepartment].weightedScore += clampScore(score) * weight;
      departments[safeDepartment].weight += weight;
    }
  }

  return Object.keys(departments)
    .sort()
    .reduce((scores, department) => {
      const departmentScore = departments[department];
      scores[department] = roundScore(
        departmentScore.weight === 0
          ? 0
          : departmentScore.weightedScore / departmentScore.weight
      );
      return scores;
    }, {});
}

function collectRecommendations(moduleResults) {
  const seen = new Set();
  const recommendations = [];

  for (const result of moduleResults) {
    for (const recommendation of result.recommendations) {
      const normalizedRecommendation = String(recommendation || "").trim();

      if (!normalizedRecommendation || seen.has(normalizedRecommendation)) {
        continue;
      }

      seen.add(normalizedRecommendation);
      recommendations.push(normalizedRecommendation);
    }
  }

  return recommendations;
}

async function createAuditDocument(auditDraft) {
  const baseAuditId = auditDraft.audit_id;
  const maxAttempts = 5;

  for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
    const audit_id =
      attempt === 0
        ? baseAuditId
        : `${baseAuditId}-${String(attempt).padStart(2, "0")}`;

    try {
      return await Audit.create({
        ...auditDraft,
        audit_id,
      });
    } catch (error) {
      const isDuplicateAuditId = error && error.code === 11000;

      if (!isDuplicateAuditId || attempt === maxAttempts - 1) {
        throw error;
      }
    }
  }

  throw new Error("Unable to create a unique audit id.");
}

function normalizeTriggerType(triggerType = TRIGGER_TYPES.MANUAL) {
  const normalizedType = String(triggerType || TRIGGER_TYPES.MANUAL)
    .trim()
    .toUpperCase();

  if (!Object.values(TRIGGER_TYPES).includes(normalizedType)) {
    const error = new Error(
      `Invalid audit trigger type. Supported values: ${Object.values(
        TRIGGER_TYPES
      ).join(", ")}.`
    );
    error.statusCode = 400;
    throw error;
  }

  return normalizedType;
}

function normalizeGeneratedBy(generatedBy) {
  const value = String(generatedBy || "").trim();
  return value || "SAOM-AI";
}

function calculateSecurityGrade(score) {
  if (score >= 90) {
    return "A";
  }

  if (score >= 80) {
    return "B";
  }

  if (score >= 70) {
    return "C";
  }

  if (score >= 60) {
    return "D";
  }

  return "F";
}

function calculateSecurityPosture(score) {
  if (score >= 90) {
    return "Excellent";
  }

  if (score >= 80) {
    return "Good";
  }

  if (score >= 70) {
    return "Fair";
  }

  if (score >= 60) {
    return "Poor";
  }

  return "Critical";
}

function formatAuditName(date) {
  const datePart = new Intl.DateTimeFormat("en-GB", {
    timeZone: AUDIT_TIME_ZONE,
    day: "2-digit",
    month: "short",
    year: "numeric",
  })
    .format(date)
    .replace(/,/g, "");
  const timePart = new Intl.DateTimeFormat("en-US", {
    timeZone: AUDIT_TIME_ZONE,
    hour: "2-digit",
    minute: "2-digit",
    hour12: true,
  }).format(date);

  return `Security Audit - ${datePart} - ${timePart}`;
}

function buildAuditId(date) {
  const parts = getDateTimeParts(date);
  return `AUD-${parts.year}${parts.month}${parts.day}-${parts.hour}${parts.minute}${parts.second}`;
}

function getDateTimeParts(date) {
  const parts = new Intl.DateTimeFormat("en-CA", {
    timeZone: AUDIT_TIME_ZONE,
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hourCycle: "h23",
  }).formatToParts(date);

  return parts.reduce((values, part) => {
    if (part.type !== "literal") {
      values[part.type] = part.value;
    }

    return values;
  }, {});
}

function getModuleWeight(key) {
  const auditModule = AUDIT_MODULES.find((moduleConfig) => moduleConfig.key === key);
  return auditModule?.weight || 0;
}

function normalizeDepartment(department) {
  const value = String(department || "").trim();
  return value || "Unassigned";
}

function clampScore(value) {
  const numericValue = Number(value);

  if (!Number.isFinite(numericValue)) {
    return 0;
  }

  return Math.max(0, Math.min(100, Math.round(numericValue)));
}

function roundScore(value) {
  return Math.max(0, Math.min(100, Math.round(value)));
}

module.exports = {
  AUDIT_MODULES,
  TRIGGER_TYPES,
  runSecurityAudit,
};
