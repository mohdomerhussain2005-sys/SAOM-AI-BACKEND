/*****************************************************************
 * SAOM-AI
 * SOAR PLAYBOOK ENGINE
 *
 * Converts detected Alert objects into safe, structured SOAR
 * actions.
 *
 * IMPORTANT:
 * - SOAR only creates recommendations/actions.
 * - It does NOT directly execute infrastructure changes.
 * - Execution remains behind the approval + executor layer.
 *****************************************************************/

const ACTIONS = Object.freeze({

  BLOCK_IP:
    "BLOCK_IP",

  UNBLOCK_IP:
    "UNBLOCK_IP",

  BLOCK_PORT:
    "BLOCK_PORT",

  ALLOW_IP:
    "ALLOW_IP",

  ISOLATE_ASSET:
    "ISOLATE_ASSET",

  UNISOLATE_ASSET:
    "UNISOLATE_ASSET",

  RUN_ENDPOINT_SCAN:
    "RUN_ENDPOINT_SCAN",

  RESET_CREDENTIALS:
    "RESET_CREDENTIALS",

  ENFORCE_MFA:
    "ENFORCE_MFA",

  INVESTIGATE_ASSET:
    "INVESTIGATE_ASSET",

  INVESTIGATE_SOURCE:
    "INVESTIGATE_SOURCE",

  COLLECT_FORENSICS:
    "COLLECT_FORENSICS",

  NOTIFY_ANALYST:
    "NOTIFY_ANALYST",

  NO_ACTION:
    "NO_ACTION",

});


// ================================================================
// NORMALIZE TEXT
// ================================================================

function normalize(value) {

  return String(
    value || ""
  )
    .trim()
    .toUpperCase()
    .replace(/[-\s]+/g, "_");

}


// ================================================================
// NORMALIZE ATTACK TYPE
//
// Handles:
//   BRUTE FORCE
//   BRUTE_FORCE
//   brute-force
//   brute_force
// ================================================================

function normalizeAttackType(
  value
) {

  const normalized =
    normalize(value);


  const aliases = {

    BRUTE_FORCE:
      "BRUTE_FORCE",

    BRUTEFORCE:
      "BRUTE_FORCE",

    PORT_SCAN:
      "PORT_SCAN",

    PORT_SCANNING:
      "PORT_SCAN",

    PORTSCAN:
      "PORT_SCAN",

    MALWARE:
      "MALWARE",

    MALWARE_ACTIVITY:
      "MALWARE",

    MALICIOUS_SOFTWARE:
      "MALWARE",

    PHISHING:
      "PHISHING",

    CREDENTIAL_STUFFING:
      "BRUTE_FORCE",

    LATERAL_MOVEMENT:
      "LATERAL_MOVEMENT",

    DISCOVERY:
      "DISCOVERY",

  };


  return (
    aliases[normalized] ||
    normalized
  );

}


// ================================================================
// NORMALIZE ATTACK STAGE
// ================================================================

function normalizeAttackStage(
  value
) {

  const normalized =
    normalize(value);


  const aliases = {

    INITIAL_ACCESS:
      "INITIAL_ACCESS",

    INITIALACCESS:
      "INITIAL_ACCESS",

    DISCOVERY:
      "DISCOVERY",

    LATERAL_MOVEMENT:
      "LATERAL_MOVEMENT",

    LATERAL:
      "LATERAL_MOVEMENT",

    EXECUTION:
      "EXECUTION",

    PERSISTENCE:
      "PERSISTENCE",

    PRIVILEGE_ESCALATION:
      "PRIVILEGE_ESCALATION",

    CREDENTIAL_ACCESS:
      "CREDENTIAL_ACCESS",

    COMMAND_AND_CONTROL:
      "COMMAND_AND_CONTROL",

    EXFILTRATION:
      "EXFILTRATION",

    IMPACT:
      "IMPACT",

  };


  return (
    aliases[normalized] ||
    normalized ||
    "UNKNOWN"
  );

}


// ================================================================
// PRIORITY
// ================================================================

function priorityFromAlert(
  alert
) {

  const risk =
    Number(
      alert?.risk_score
    ) || 0;


  const severity =
    normalize(
      alert?.severity
    );


  if (
    severity === "CRITICAL" ||
    risk >= 90
  ) {

    return "CRITICAL";

  }


  if (
    severity === "HIGH" ||
    risk >= 70
  ) {

    return "HIGH";

  }


  if (
    severity === "MEDIUM" ||
    risk >= 40
  ) {

    return "MEDIUM";

  }


  return "LOW";

}


// ================================================================
// GET TARGET ASSET
// ================================================================

function getTargetAsset(
  alert
) {

  return (
    alert?.hostname ||
    alert?.destination_hostname ||
    alert?.destination_asset_id ||
    alert?.asset_id ||
    null
  );

}


// ================================================================
// GET SOURCE ASSET
// ================================================================

function getSourceAsset(
  alert
) {

  return (
    alert?.source_hostname ||
    alert?.source_asset_id ||
    null
  );

}


// ================================================================
// ADD ACTION
// ================================================================

function addAction(
  actions,
  {
    action_type,
    target,
    target_type,
    reason,
    priority
  }
) {

  if (
    !action_type
  ) {

    return;

  }


  const duplicate =
    actions.some(
      action =>

        action.action_type ===
          action_type &&

        String(
          action.target || ""
        ) ===
          String(
            target || ""
          )
    );


  if (
    duplicate
  ) {

    return;

  }


  actions.push({

    action_type,

    target:
      target || null,

    target_type:
      target_type || "NONE",

    reason:
      reason || "",

    priority:
      priority || "MEDIUM",

    requires_approval:
      true,

  });

}


// ================================================================
// BUILD PLAYBOOK
// ================================================================

function buildPlaybook(
  alert
) {

  if (!alert) {

    throw new Error(
      "Alert is required to build a SOAR playbook."
    );

  }


  const actions =
    [];


  // --------------------------------------------------------------
  // NORMALIZED VALUES
  // --------------------------------------------------------------

  const attackType =
    normalizeAttackType(
      alert.attack_type
    );


  const attackStage =
    normalizeAttackStage(
      alert.attack_stage
    );


  const priority =
    priorityFromAlert(
      alert
    );


  const sourceIP =
    alert.source_ip ||
    null;


  const targetAsset =
    getTargetAsset(
      alert
    );


  const sourceAsset =
    getSourceAsset(
      alert
    );


  // ==============================================================
  // BRUTE FORCE
  // ==============================================================

  if (
    attackType ===
    "BRUTE_FORCE"
  ) {

    if (
      sourceIP
    ) {

      addAction(
        actions,
        {

          action_type:
            ACTIONS.BLOCK_IP,

          target:
            sourceIP,

          target_type:
            "IP",

          reason:
            `Block the source IP ${sourceIP} associated with the brute-force activity.`,

          priority:
            priority === "LOW"
              ? "MEDIUM"
              : priority

        }
      );

    }


    if (
      targetAsset
    ) {

      addAction(
        actions,
        {

          action_type:
            ACTIONS.RESET_CREDENTIALS,

          target:
            targetAsset,

          target_type:
            "ASSET",

          reason:
            `Review and reset credentials associated with the affected asset ${targetAsset}.`,

          priority:
            priority === "LOW"
              ? "MEDIUM"
              : priority

        }
      );

    }


    addAction(
      actions,
      {

        action_type:
          ACTIONS.NOTIFY_ANALYST,

        target:
          alert._id,

        target_type:
          "ALERT",

        reason:
          "Notify the analyst about the detected brute-force activity.",

        priority:
          priority === "LOW"
            ? "MEDIUM"
            : priority

      }
    );

  }


  // ==============================================================
  // PORT SCAN
  // ==============================================================

  if (
    attackType ===
    "PORT_SCAN"
  ) {

    if (
      sourceAsset ||
      targetAsset
    ) {

      addAction(
        actions,
        {

          action_type:
            ACTIONS.INVESTIGATE_ASSET,

          target:
            sourceAsset ||
            targetAsset,

          target_type:
            "ASSET",

          reason:
            "Investigate the asset associated with the reconnaissance activity.",

          priority

        }
      );

    }


    if (
      sourceIP
    ) {

      addAction(
        actions,
        {

          action_type:
            ACTIONS.INVESTIGATE_SOURCE,

          target:
            sourceIP,

          target_type:
            "SOURCE",

          reason:
            "Investigate the source associated with the port-scanning activity.",

          priority

        }
      );

    }

  }


  // ==============================================================
  // MALWARE
  // ==============================================================

  if (
    attackType ===
    "MALWARE"
  ) {

    if (
      targetAsset
    ) {

      addAction(
        actions,
        {

          action_type:
            ACTIONS.ISOLATE_ASSET,

          target:
            targetAsset,

          target_type:
            "ASSET",

          reason:
            `Contain ${targetAsset} to limit potential malware spread or lateral movement.`,

          priority:
            priority === "LOW"
              ? "MEDIUM"
              : priority

        }
      );


      addAction(
        actions,
        {

          action_type:
            ACTIONS.RUN_ENDPOINT_SCAN,

          target:
            targetAsset,

          target_type:
            "ASSET",

          reason:
            `Run an endpoint security scan against ${targetAsset}.`,

          priority

        }
      );


      addAction(
        actions,
        {

          action_type:
            ACTIONS.COLLECT_FORENSICS,

          target:
            targetAsset,

          target_type:
            "ASSET",

          reason:
            `Collect forensic evidence from ${targetAsset} before remediation.`,

          priority

        }
      );

    }

  }


  // ==============================================================
  // LATERAL MOVEMENT
  // ==============================================================

  if (
    attackStage ===
    "LATERAL_MOVEMENT"
  ) {

    const lateralTarget =
      targetAsset ||
      sourceAsset;


    if (
      lateralTarget
    ) {

      addAction(
        actions,
        {

          action_type:
            ACTIONS.ISOLATE_ASSET,

          target:
            lateralTarget,

          target_type:
            "ASSET",

          reason:
            `Contain ${lateralTarget} because it is involved in lateral movement.`,

          priority:
            "CRITICAL"

        }
      );

    }

  }


  // ==============================================================
  // DISCOVERY
  // ==============================================================

  if (
    attackStage ===
    "DISCOVERY"
  ) {

    const discoveryTarget =
      sourceAsset ||
      targetAsset;


    if (
      discoveryTarget
    ) {

      addAction(
        actions,
        {

          action_type:
            ACTIONS.INVESTIGATE_ASSET,

          target:
            discoveryTarget,

          target_type:
            "ASSET",

          reason:
            `Investigate ${discoveryTarget}, which is associated with discovery activity.`,

          priority

        }
      );

    }

  }


  // ==============================================================
  // PHISHING
  // ==============================================================

  if (
    attackType ===
    "PHISHING"
  ) {

    if (
      targetAsset
    ) {

      addAction(
        actions,
        {

          action_type:
            ACTIONS.INVESTIGATE_ASSET,

          target:
            targetAsset,

          target_type:
            "ASSET",

          reason:
            `Investigate ${targetAsset} for potential phishing-related compromise.`,

          priority

        }
      );

    }


    addAction(
      actions,
      {

        action_type:
          ACTIONS.NOTIFY_ANALYST,

        target:
          alert._id,

        target_type:
          "ALERT",

        reason:
          "Notify the analyst about the potential phishing activity.",

        priority

      }
    );

  }


  // ==============================================================
  // GENERIC HIGH/CRITICAL FALLBACK
  // ==============================================================

  if (
    actions.length === 0 &&
    (
      priority === "HIGH" ||
      priority === "CRITICAL"
    )
  ) {

    addAction(
      actions,
      {

        action_type:
          ACTIONS.NOTIFY_ANALYST,

        target:
          alert._id,

        target_type:
          "ALERT",

        reason:
          "High-risk alert requires analyst review before containment.",

        priority

      }
    );

  }


  // ==============================================================
  // SAFE FALLBACK
  // ==============================================================

  if (
    actions.length === 0
  ) {

    addAction(
      actions,
      {

        action_type:
          ACTIONS.INVESTIGATE_ASSET,

        target:
          targetAsset ||
          alert._id,

        target_type:
          targetAsset
            ? "ASSET"
            : "ALERT",

        reason:
          "Investigate the alert before taking a containment action.",

        priority

      }
    );

  }


  // ==============================================================
  // RETURN PLAYBOOK
  // ==============================================================

  return {

    playbook_version:
      "1.1",

    alert_id:
      alert._id,

    attack_type:
      attackType,

    attack_stage:
      attackStage,

    priority,

    actions

  };

}


// ================================================================
// EXPORTS
// ================================================================

module.exports = {

  ACTIONS,

  normalizeAttackType,

  normalizeAttackStage,

  priorityFromAlert,

  buildPlaybook,

};
