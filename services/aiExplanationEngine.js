/*****************************************************************
 * SAOM-AI
 * AI Explanation Engine
 *
 * Generates structured explanations for detected threats.
 *****************************************************************/

const SUPPORTED_THREATS = Object.freeze({
  BRUTE_FORCE: {
    label: "brute-force attack",
    defaultPriority: "High",
    estimatedRecovery: "30-60 Minutes",
    confidence: "97%",

    executiveSummary: ({ severity, riskScore, hostname, department, owner, sourceIP }) =>
      `${severity} brute-force activity was detected against ${hostname} in the ${department} department. The asset is owned by ${owner}, and repeated login attempts from ${sourceIP} have raised the risk score to ${riskScore}.`,

    technicalAnalysis: ({ severity, riskScore, hostname, sourceIP }) =>
      `Authentication telemetry for ${hostname} shows repeated access attempts from ${sourceIP}. With severity marked as ${severity} and a risk score of ${riskScore}, the activity should be treated as an active credential attack until successful and failed login events are reviewed.`,

    businessImpact: ({ hostname, department, owner }) =>
      `If the brute-force attempt succeeds, ${owner}'s access on ${hostname} could be abused to reach ${department} systems, expose sensitive data, or disrupt normal business operations.`,

    recommendedActions: ({ hostname, department, sourceIP }) => [
      `Block or rate-limit authentication traffic from ${sourceIP}.`,
      `Review failed and successful login events for ${hostname}.`,
      `Enforce MFA and reset passwords for accounts targeted on ${hostname}.`,
      `Check whether other ${department} assets show similar login activity from ${sourceIP}.`,
    ],

    analystNote: ({ hostname, department, sourceIP }) =>
      `Monitor ${hostname} and neighboring ${department} assets for continued authentication attempts from ${sourceIP}.`,

    aiVerdict: ({ severity, riskScore, hostname }) =>
      `${severity} probability brute-force attack detected on ${hostname}. The risk score of ${riskScore} supports immediate containment and account review.`,
  },

  PORT_SCAN: {
    label: "port scan",
    defaultPriority: "Medium",
    estimatedRecovery: "15-30 Minutes",
    confidence: "95%",

    executiveSummary: ({ severity, riskScore, hostname, department, owner, sourceIP }) =>
      `${severity} network reconnaissance was detected against ${hostname} in the ${department} department. The asset is owned by ${owner}, and scanning activity from ${sourceIP} has produced a risk score of ${riskScore}.`,

    technicalAnalysis: ({ severity, riskScore, hostname, sourceIP }) =>
      `${sourceIP} attempted connections across multiple ports on ${hostname}, which is consistent with service discovery before exploitation. The event is currently rated ${severity} with a risk score of ${riskScore}.`,

    businessImpact: ({ hostname, department, owner }) =>
      `Although no compromise is confirmed, exposed services on ${hostname} could give an attacker a path into ${department} systems managed by ${owner}.`,

    recommendedActions: ({ hostname, department, sourceIP }) => [
      `Review firewall and security group rules for ${hostname}.`,
      `Block or monitor additional connection attempts from ${sourceIP}.`,
      `Close unnecessary ports and services exposed by ${hostname}.`,
      `Increase network monitoring for ${department} assets that receive traffic from ${sourceIP}.`,
    ],

    analystNote: ({ hostname, sourceIP }) =>
      `Reconnaissance from ${sourceIP} against ${hostname} may precede exploitation, so follow-up monitoring should continue after containment.`,

    aiVerdict: ({ severity, riskScore, hostname }) =>
      `${severity} port-scan behavior confirmed on ${hostname}. The risk score of ${riskScore} warrants preventive hardening before a targeted attack follows.`,
  },

  MALWARE: {
    label: "malware activity",
    defaultPriority: "High",
    estimatedRecovery: "1-2 Hours",
    confidence: "96%",

    executiveSummary: ({ severity, riskScore, hostname, department, owner, sourceIP }) =>
      `${severity} malware activity was detected on ${hostname} in the ${department} department. The asset belongs to ${owner}, the observed source is ${sourceIP}, and the current risk score is ${riskScore}.`,

    technicalAnalysis: ({ severity, riskScore, hostname, sourceIP }) =>
      `${hostname} is showing suspicious process, file, or network behavior associated with malware execution. The activity is rated ${severity}, carries a risk score of ${riskScore}, and should be correlated with traffic involving ${sourceIP}.`,

    businessImpact: ({ hostname, department, owner }) =>
      `Malware on ${hostname} could affect ${owner}'s work, expose ${department} data, degrade endpoint performance, or spread to adjacent systems if it is not contained quickly.`,

    recommendedActions: ({ hostname, department, sourceIP }) => [
      `Isolate ${hostname} from the network while preserving evidence.`,
      `Run endpoint detection and malware scanning on ${hostname}.`,
      `Review file, process, and network activity linked to ${sourceIP}.`,
      `Check other ${department} assets for matching indicators of compromise.`,
    ],

    analystNote: ({ hostname, department }) =>
      `After containment, compare indicators from ${hostname} against other ${department} endpoints to confirm whether the infection is isolated.`,

    aiVerdict: ({ severity, riskScore, hostname }) =>
      `${severity} malware infection is likely on ${hostname}. The risk score of ${riskScore} supports immediate isolation and forensic review.`,
  },

  RANSOMWARE: {
    label: "ransomware activity",
    defaultPriority: "Critical",
    estimatedRecovery: "2-4 Hours",
    confidence: "99%",

    executiveSummary: ({ severity, riskScore, hostname, department, owner, sourceIP }) =>
      `${severity} ransomware activity was detected on ${hostname} in the ${department} department. The affected asset belongs to ${owner}, the source indicator is ${sourceIP}, and the current risk score is ${riskScore}. Immediate containment is required to prevent business disruption.`,

    technicalAnalysis: ({ severity, riskScore, hostname, sourceIP }) =>
      `${hostname} is exhibiting behavior consistent with encryption, destructive file changes, or ransomware execution. The event is rated ${severity} with a risk score of ${riskScore}, and any communication involving ${sourceIP} should be treated as hostile until proven otherwise.`,

    businessImpact: ({ hostname, department, owner }) =>
      `Ransomware on ${hostname} could interrupt ${department} operations, block ${owner}'s access to critical files, and create financial, legal, and reputational exposure if recovery is delayed.`,

    recommendedActions: ({ hostname, department, sourceIP }) => [
      `Disconnect ${hostname} from the network immediately.`,
      `Preserve forensic evidence before rebuilding or restoring ${hostname}.`,
      `Block related traffic from ${sourceIP} across perimeter and endpoint controls.`,
      `Begin recovery from verified backups and assess other ${department} assets for encryption activity.`,
    ],

    analystNote: ({ hostname, department, owner }) =>
      `${hostname} should remain isolated until ${owner}, IT, and the ${department} incident response contact confirm backup integrity and lateral movement checks.`,

    aiVerdict: ({ severity, riskScore, hostname }) =>
      `${severity} ransomware activity detected on ${hostname}. The risk score of ${riskScore} requires immediate executive-level incident response.`,
  },
});

const UNKNOWN_THREAT = Object.freeze({
  label: "unknown threat",
  defaultPriority: "Medium",
  estimatedRecovery: "Unknown",
  confidence: "75%",

  executiveSummary: ({ severity, riskScore, hostname, department, owner, sourceIP }) =>
    `${severity} suspicious activity was detected on ${hostname} in the ${department} department. The asset belongs to ${owner}, the observed source is ${sourceIP}, and the current risk score is ${riskScore}.`,

  technicalAnalysis: ({ attackTypeLabel, severity, riskScore, hostname, sourceIP }) =>
    `The attack type "${attackTypeLabel}" does not match a supported SAOM-AI threat profile. Logs from ${hostname}, source activity from ${sourceIP}, severity ${severity}, and risk score ${riskScore} should be reviewed manually.`,

  businessImpact: ({ hostname, department, owner }) =>
    `Until the event is classified, ${department} should treat ${hostname} as potentially exposed and confirm whether ${owner}'s workflows or sensitive systems are affected.`,

  recommendedActions: ({ hostname, department, sourceIP }) => [
    `Review security logs for ${hostname}.`,
    `Validate whether ${sourceIP} is expected to communicate with ${hostname}.`,
    `Monitor ${department} assets for related events.`,
    `Escalate to an analyst if the behavior continues or the risk score increases.`,
  ],

  analystNote: ({ attackTypeLabel, hostname }) =>
    `Manual investigation is required because "${attackTypeLabel}" is not mapped to a dedicated explanation template for ${hostname}.`,

  aiVerdict: ({ severity, riskScore, hostname }) =>
    `${severity} unclassified security event detected on ${hostname}. The risk score of ${riskScore} requires analyst validation before final classification.`,
});

function normalizeIncident(incident = {}) {
  const attackType = normalizeAttackType(incident.attack_type);

  return {
    attackType,
    attackTypeLabel: formatDisplayValue(incident.attack_type, "Unknown Threat"),
    severity: formatDisplayValue(incident.severity, "Unknown Severity"),
    riskScore: formatRiskScore(incident.risk_score),
    hostname: formatDisplayValue(incident.hostname, "Unknown Asset"),
    department: formatDisplayValue(incident.department, "Unknown Department"),
    owner: formatDisplayValue(incident.owner, "Unknown Owner"),
    sourceIP: formatDisplayValue(incident.source_ip, "Unknown IP"),
  };
}

function normalizeAttackType(attackType) {
  return formatDisplayValue(attackType, "UNKNOWN")
    .toUpperCase()
    .replace(/[\s-]+/g, "_");
}

function formatDisplayValue(value, fallback) {
  if (value === null || value === undefined) {
    return fallback;
  }

  const text = String(value).trim();
  return text.length > 0 ? text : fallback;
}

function formatRiskScore(riskScore) {
  if (riskScore === null || riskScore === undefined || riskScore === "") {
    return "Unknown";
  }

  return String(riskScore).trim();
}

function priorityFromSeverity(severity, fallback) {
  const normalizedSeverity = severity.toLowerCase();
  const knownPriorities = {
    critical: "Critical",
    high: "High",
    medium: "Medium",
    low: "Low",
  };

  return knownPriorities[normalizedSeverity] || fallback;
}

function getThreatProfile(attackType) {
  return SUPPORTED_THREATS[attackType] || UNKNOWN_THREAT;
}

function buildExplanation(incident) {
  const normalizedIncident = normalizeIncident(incident);
  const profile = getThreatProfile(normalizedIncident.attackType);

  return {
    executive_summary: profile.executiveSummary(normalizedIncident),
    technical_analysis: profile.technicalAnalysis(normalizedIncident),
    business_impact: profile.businessImpact(normalizedIncident),
    recommended_actions: profile.recommendedActions(normalizedIncident),
    priority: priorityFromSeverity(
      normalizedIncident.severity,
      profile.defaultPriority
    ),
    estimated_recovery: profile.estimatedRecovery,
    confidence: profile.confidence,
    analyst_note: profile.analystNote(normalizedIncident),
    ai_verdict: profile.aiVerdict(normalizedIncident),
  };
}

/**
 * Returns AI explanation.
 *
 * Keep this function signature stable so the deterministic explanation
 * provider can be replaced by an LLM-backed implementation later.
 */
async function explainThreat(incident) {
  return buildExplanation(incident);
}

module.exports = {
  explainThreat,
};