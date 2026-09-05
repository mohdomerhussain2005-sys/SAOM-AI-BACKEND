/**
 * SAOM-AI
 * Context-Aware Security Recommendation Engine
 *
 * Generates incident-level and attack-chain-aware
 * security recommendations.
 *
 * IMPORTANT:
 * This service recommends actions only.
 * It does NOT execute security actions.
 */

function formatValue(value, fallback = "unknown") {
  if (value === null || value === undefined) {
    return fallback;
  }

  const text = String(value).trim();

  return text.length > 0 ? text : fallback;
}


function normalizeAttackType(attackType) {
  return formatValue(attackType, "UNKNOWN")
    .toUpperCase()
    .replace(/[\s-]+/g, "_");
}


/**
 * Normalize a chain into a predictable structure.
 *
 * Supported input:
 *
 * {
 *   attack_path: [...]
 * }
 *
 * or:
 *
 * [...]
 */
function normalizeAttackChain(attackChain) {

  if (!attackChain) {
    return [];
  }

  if (Array.isArray(attackChain)) {
    return attackChain;
  }

  if (Array.isArray(attackChain.attack_path)) {
    return attackChain.attack_path;
  }

  return [];
}


/**
 * Determine the highest priority represented by
 * the current alert and attack chain.
 */
function calculateChainPriority({
  severity,
  riskScore,
  attackStage,
  attackChain
}) {

  const severityValue =
    formatValue(
      severity,
      "Unknown"
    ).toLowerCase();

  const risk =
    Number(riskScore);

  const stage =
    formatValue(
      attackStage,
      "UNKNOWN"
    ).toUpperCase();


  const chain =
    normalizeAttackChain(
      attackChain
    );


  /*
   * Critical conditions
   */

  if (
    severityValue === "critical" ||
    (Number.isFinite(risk) && risk >= 90)
  ) {
    return "CRITICAL";
  }


  /*
   * Multi-stage attack chain reaching
   * lateral movement or impact.
   */

  const hasLateralMovement =
    chain.some(
      step =>
        String(
          step?.attack_stage || ""
        ).toUpperCase() ===
        "LATERAL_MOVEMENT"
    );


  const hasImpact =
    chain.some(
      step =>
        String(
          step?.attack_stage || ""
        ).toUpperCase() ===
        "IMPACT"
    );


  if (
    hasImpact ||
    (
      hasLateralMovement &&
      chain.length >= 2
    )
  ) {
    return "CRITICAL";
  }


  /*
   * High-risk current alert.
   */

  if (
    severityValue === "high" ||
    (Number.isFinite(risk) && risk >= 70)
  ) {
    return "HIGH";
  }


  /*
   * Discovery / lateral stages deserve
   * higher attention when part of a chain.
   */

  if (
    (
      stage === "LATERAL_MOVEMENT" ||
      stage === "INITIAL_ACCESS"
    ) &&
    chain.length >= 2
  ) {
    return "HIGH";
  }


  if (
    severityValue === "medium" ||
    (
      Number.isFinite(risk) &&
      risk >= 40
    )
  ) {
    return "MEDIUM";
  }


  return "LOW";
}


/**
 * Create a readable attack-chain summary.
 */
function buildAttackChainSummary(
  attackChain
) {

  const chain =
    normalizeAttackChain(
      attackChain
    );


  if (!chain.length) {
    return null;
  }


  const steps =
    chain
      .map(
        step => {

          const attack =
            formatValue(
              step?.attack_type,
              "UNKNOWN"
            );

          const stage =
            formatValue(
              step?.attack_stage,
              "UNKNOWN"
            );

          const source =
            formatValue(
              step?.source?.hostname ||
              step?.source?.ip,
              "unknown source"
            );

          const destination =
            formatValue(
              step?.destination?.hostname ||
              step?.destination?.ip,
              "unknown destination"
            );

          return (
            `${attack} (${stage}): ` +
            `${source} → ${destination}`
          );
        }
      );


  return {

    total_steps:
      chain.length,

    steps

  };
}


/**
 * Main recommendation function.
 *
 * Existing callers that pass only attack context
 * continue to work.
 */
function getRecommendation(
  context = {}
) {

  const {

    attackType,

    severity,

    riskScore,

    sourceIP,

    sourceHostname,

    destinationIP,

    destinationHostname,

    targetHostname,

    attackStage,

    mlClassification,

    anomaly,

    anomalyScore,

    attackChain

  } = context;


  const type =
    normalizeAttackType(
      attackType
    );


  const recommendations = [];


  const source =
    formatValue(
      sourceIP,
      "unknown source"
    );


  const sourceHost =
    formatValue(
      sourceHostname,
      "unknown source host"
    );


  const destination =
    formatValue(
      destinationIP,
      "unknown destination"
    );


  const destinationHost =
    formatValue(
      destinationHostname ||
      targetHostname,
      "unknown target"
    );


  const stage =
    formatValue(
      attackStage,
      "UNKNOWN"
    ).toUpperCase();


  const severityValue =
    formatValue(
      severity,
      "Unknown"
    );


  const risk =
    Number(riskScore);


  const mlType =
    formatValue(
      mlClassification,
      "unknown"
    );


  const isAnomalous =
    anomaly === true ||
    anomaly === "true";


  const anomalyValue =
    Number(anomalyScore);


  const chain =
    normalizeAttackChain(
      attackChain
    );


  // ------------------------------------------------------------
  // ATTACK-SPECIFIC RECOMMENDATIONS
  // ------------------------------------------------------------

  switch (type) {

    case "BRUTE_FORCE":

      recommendations.push(

        `Block or rate-limit source ${source}.`,

        `Review authentication attempts against ${destinationHost}.`,

        "Enforce MFA for affected accounts.",

        `Check other assets for activity originating from ${source}.`

      );

      break;


    case "PORT_SCAN":

      recommendations.push(

        `Investigate scanning activity originating from ${source}.`,

        `Review exposed ports on ${destinationHost}.`,

        "Close or restrict unnecessary open ports.",

        `Check whether ${source} has targeted other monitored assets.`

      );

      break;


    case "SUSPICIOUS_LOGIN":

      recommendations.push(

        `Review recent authentication activity on ${destinationHost}.`,

        "Verify whether the login source and account activity are legitimate.",

        "Reset credentials if unauthorized access is suspected.",

        "Enable or enforce MFA for the affected account."

      );

      break;


    case "MALWARE":

      recommendations.push(

        `Isolate ${destinationHost} from the network if compromise is suspected.`,

        `Investigate suspicious processes and files on ${destinationHost}.`,

        "Run endpoint security scans.",

        `Check other assets for related activity from ${source}.`

      );

      break;


    case "RANSOMWARE":

      recommendations.push(

        `Immediately isolate ${destinationHost} from affected network segments.`,

        "Activate the incident response procedure.",

        "Preserve relevant forensic evidence before remediation where appropriate.",

        "Check connected systems for encryption or mass file-modification activity.",

        "Verify the integrity and availability of backups."

      );

      break;


    case "DDOS":

      recommendations.push(

        `Investigate traffic originating from ${source}.`,

        "Enable traffic filtering and DDoS mitigation controls.",

        `Review ${destinationHost} for service degradation or availability impact.`,

        "Monitor inbound traffic volume and attack patterns."

      );

      break;


    case "PRIVILEGE_ESCALATION":

      recommendations.push(

        `Review privilege changes associated with ${destinationHost}.`,

        "Audit affected account permissions.",

        "Remove unauthorized privileges where confirmed.",

        "Investigate related account activity and authentication events."

      );

      break;


    case "INSIDER_THREAT":

      recommendations.push(

        `Review user activity associated with ${destinationHost}.`,

        "Restrict unnecessary access while the incident is investigated.",

        "Review sensitive resource access and unusual behavior.",

        "Preserve relevant audit logs for investigation."

      );

      break;


    case "PHISHING":

      recommendations.push(

        "Block or quarantine the identified sender or malicious domain.",

        "Remove malicious messages from affected mailboxes where possible.",

        "Review users who interacted with the suspicious content.",

        "Reset credentials if account compromise is suspected."

      );

      break;


    case "DATA_EXFILTRATION":

      recommendations.push(

        `Investigate outbound communication from ${destinationHost}.`,

        `Restrict suspicious outbound transfers involving ${source}.`,

        "Review accessed files and sensitive resources.",

        "Investigate potentially compromised accounts and endpoints.",

        "Preserve relevant network and access logs."

      );

      break;


    default:

      recommendations.push(

        `Review security logs for ${destinationHost}.`,

        `Validate whether ${source} is expected to communicate with ${destinationHost}.`,

        "Monitor related assets for additional suspicious activity.",

        "Escalate to a security analyst if the behavior continues."

      );

      break;

  }


  // ------------------------------------------------------------
  // ATTACK-STAGE CONTEXT
  // ------------------------------------------------------------

  if (
    stage === "INITIAL_ACCESS"
  ) {

    recommendations.push(

      "Review other initial-access indicators affecting the same asset."

    );

  }


  if (
    stage === "LATERAL_MOVEMENT"
  ) {

    recommendations.push(

      "Review source-to-destination relationships for possible lateral movement."

    );

  }


  if (
    stage === "EXFILTRATION"
  ) {

    recommendations.push(

      "Review outbound data-transfer activity and identify potentially accessed sensitive data."

    );

  }


  if (
    stage === "IMPACT"
  ) {

    recommendations.push(

      "Prioritize containment and assess the operational impact on affected assets."

    );

  }


  // ------------------------------------------------------------
  // ML CONTEXT
  // ------------------------------------------------------------

  if (
    isAnomalous
  ) {

    recommendations.push(

      `Investigate the anomalous behavior identified by the ML system${
        Number.isFinite(anomalyValue)
          ? ` (anomaly score: ${anomalyValue})`
          : ""
      }.`

    );

  }


  if (
    mlType !== "unknown" &&
    mlType.toUpperCase() !== type
  ) {

    recommendations.push(

      `Compare the ML classification "${mlType}" with the rule-based classification "${type}" before final triage.`

    );

  }


  // ------------------------------------------------------------
  // ATTACK-CHAIN INTELLIGENCE
  // ------------------------------------------------------------

  if (
    chain.length >= 2
  ) {

    const chainSummary =
      buildAttackChainSummary(
        chain
      );


    const priority =
      calculateChainPriority({

        severity,

        riskScore,

        attackStage,

        attackChain: chain

      });


    /*
     * Explicitly tell the analyst that these
     * alerts represent a connected attack chain.
     */

    recommendations.push(

      `Attack-chain priority: ${priority}.`,

      `SAOM-AI identified a ${chainSummary.total_steps}-step attack chain.`

    );


    /*
     * When lateral movement exists,
     * prioritize containment of the internal
     * assets involved in the chain.
     */

    const lateralStep =
      chain.find(
        step =>
          String(
            step?.attack_stage || ""
          ).toUpperCase() ===
          "LATERAL_MOVEMENT"
      );


    if (
      lateralStep
    ) {

      const lateralTarget =
        formatValue(

          lateralStep
            ?.destination
            ?.hostname ||

          lateralStep
            ?.destination
            ?.ip,

          "the affected internal asset"

        );


      recommendations.push(

        `Prioritize investigation and containment of ${lateralTarget} because the attack chain has reached lateral movement.`

      );

    }


    /*
     * If the chain starts from an external source,
     * prioritize investigating that origin.
     */

    const firstStep =
      chain[0];


    if (
      firstStep &&
      firstStep.source &&
      !firstStep.source.asset_id
    ) {

      const origin =
        formatValue(

          firstStep
            ?.source
            ?.ip ||

          firstStep
            ?.source
            ?.hostname,

          "the external source"

        );


      recommendations.push(

        `Investigate the external attack origin ${origin} and assess whether it should be blocked or rate-limited.`

      );

    }

  }


  // ------------------------------------------------------------
  // HIGH-RISK ESCALATION
  // ------------------------------------------------------------

  if (

    severityValue
      .toLowerCase() ===
      "critical" ||

    (
      Number.isFinite(risk) &&
      risk >= 90
    )

  ) {

    recommendations.push(

      "Treat this incident as a high-priority security event and begin immediate analyst investigation."

    );

  }


  // ------------------------------------------------------------
  // HIGH SEVERITY
  // ------------------------------------------------------------

  if (

    severityValue
      .toLowerCase() ===
      "high" ||

    (
      Number.isFinite(risk) &&
      risk >= 70 &&
      risk < 90
    )

  ) {

    recommendations.push(

      "Prioritize investigation and verify whether related assets are affected."

    );

  }


  // ------------------------------------------------------------
  // REMOVE DUPLICATES
  // ------------------------------------------------------------

  return [
    ...new Set(
      recommendations
    )
  ];

}


module.exports = {
  getRecommendation,
  calculateChainPriority,
  buildAttackChainSummary
};

