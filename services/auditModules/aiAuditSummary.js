/*****************************************************************
 * SAOM-AI
 * Deterministic Audit Summary Module
 *
 * Generates an executive audit summary without using an LLM. The
 * wording is deterministic and based only on calculated audit data.
 *****************************************************************/

async function generateAiAuditSummary(auditDraft) {
  const weakestModule = findModuleByScore(auditDraft.module_scores, "lowest");
  const strongestModule = findModuleByScore(auditDraft.module_scores, "highest");
  const topRecommendations = auditDraft.recommendations.slice(0, 3);

  const summaryParts = [
    `SAOM-AI completed a ${auditDraft.trigger_type} Security Audit v${auditDraft.report_version}.`,
    `The organization scored ${auditDraft.overall_score}/100, resulting in Grade ${auditDraft.security_grade} and a ${auditDraft.security_posture} security posture.`,
    `The audit reviewed ${auditDraft.total_assets} assets, identified ${auditDraft.assets_at_risk} assets at risk, ${auditDraft.open_alerts} open alerts, and ${auditDraft.resolved_alerts} resolved alerts.`,
    `The strongest area is ${strongestModule.module} at ${strongestModule.score}/100, while the highest-priority improvement area is ${weakestModule.module} at ${weakestModule.score}/100.`,
    `Audit checks produced ${auditDraft.critical_findings} critical findings, ${auditDraft.warnings} warnings, and ${auditDraft.passed_checks} passed checks.`,
  ];

  if (topRecommendations.length > 0) {
    summaryParts.push(
      `Priority recommendations: ${topRecommendations.join(" ")}`
    );
  } else {
    summaryParts.push(
      "No immediate recommendations were generated from the available audit data."
    );
  }

  return summaryParts.join(" ");
}

function findModuleByScore(moduleScores, direction) {
  if (!Array.isArray(moduleScores) || moduleScores.length === 0) {
    return {
      module: "Security Audit",
      score: 0,
    };
  }

  return moduleScores.reduce((selected, current) => {
    if (direction === "highest") {
      return current.score > selected.score ? current : selected;
    }

    return current.score < selected.score ? current : selected;
  }, moduleScores[0]);
}

module.exports = {
  generateAiAuditSummary,
};
