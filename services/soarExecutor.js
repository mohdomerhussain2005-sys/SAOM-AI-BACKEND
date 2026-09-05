/*****************************************************************
 * SAOM-AI
 * SOAR ACTION EXECUTOR
 *
 * PHASE 1
 * ---------------------------------------------------------------
 * Simulation-only execution.
 *
 * NO real:
 * - Firewall changes
 * - EDR changes
 * - VM isolation
 * - Credential changes
 *
 * Execution flow:
 *
 * PENDING_APPROVAL
 *        ↓
 * APPROVED
 *        ↓
 * EXECUTING
 *        ↓
 * SUCCESS / FAILED
 *
 * Later this executor can be connected to:
 * - Firewall adapters
 * - EDR adapters
 * - IAM adapters
 *****************************************************************/

const mongoose =
  require("mongoose");

const SoarAction =
  require("../models/SoarAction");


// ================================================================
// SUPPORTED ACTIONS
// ================================================================

const SUPPORTED_ACTIONS =
  Object.freeze({

    BLOCK_IP:
      "BLOCK_IP",

    ISOLATE_ASSET:
      "ISOLATE_ASSET",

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
      "NOTIFY_ANALYST"

  });


// ================================================================
// EXECUTE SOAR ACTION
// ================================================================

async function executeSoarAction(
  actionId
) {

  if (
    !actionId ||
    typeof actionId !== "string" ||
    !actionId.trim()
  ) {

    const error =
      new Error(
        "SOAR action ID is required."
      );

    error.statusCode =
      400;

    throw error;

  }


  const cleanActionId =
    actionId.trim();


  // ==============================================================
  // SAFE ACTION LOOKUP
  //
  // IMPORTANT:
  // Only query _id when the supplied value is actually
  // a valid MongoDB ObjectId.
  // ==============================================================
  
  const query =
    [];


  query.push({

    action_id:
      cleanActionId

  });


  if (
    mongoose.Types.ObjectId.isValid(
      cleanActionId
    )
  ) {

    query.push({

      _id:
        cleanActionId

    });

  }


  const action =
    await SoarAction.findOne({

      $or:
        query

    });


  // ==============================================================
  // ACTION NOT FOUND
  // ==============================================================

  if (!action) {

    const error =
      new Error(
        `SOAR action not found: ${cleanActionId}`
      );

    error.statusCode =
      404;

    throw error;

  }


  console.log(
    `[SOAR] Action located: ${action.action_id}`
  );


  // ==============================================================
  // APPROVAL CHECK
  // ==============================================================

  if (
    action.requires_approval === true &&
    action.status !==
      "APPROVED"
  ) {

    const error =
      new Error(
        `Action cannot be executed while status is ${action.status}.`
      );

    error.statusCode =
      400;

    throw error;

  }


  // ==============================================================
  // ALREADY SUCCESSFUL
  // ==============================================================

  if (
    action.status ===
      "SUCCESS"
  ) {

    return {

      success:
        true,

      already_completed:
        true,

      mode:
        "SIMULATION",

      action

    };

  }


  // ==============================================================
  // ALREADY EXECUTING
  // ==============================================================

  if (
    action.status ===
      "EXECUTING"
  ) {

    const error =
      new Error(
        "This SOAR action is already executing."
      );

    error.statusCode =
      409;

    throw error;

  }


  // ==============================================================
  // VALIDATE ACTION TYPE
  // ==============================================================

  if (
    !SUPPORTED_ACTIONS[
      action.action_type
    ]
  ) {

    await markFailed(

      action,

      `Unsupported SOAR action: ${action.action_type}`

    );


    const error =
      new Error(
        `Unsupported SOAR action: ${action.action_type}`
      );

    error.statusCode =
      400;

    throw error;

  }


  // ==============================================================
  // START EXECUTION
  // ==============================================================

  action.status =
    "EXECUTING";

  action.error =
    null;

  action.executed_at =
    new Date();


  await action.save();


  console.log(
    `[SOAR] Executing ${action.action_type} against ${action.target || "N/A"}`
  );


  try {

    // ============================================================
    // SIMULATION ONLY
    // ============================================================

    const result =
      await simulateAction(
        action
      );


    // ============================================================
    // MARK SUCCESS
    // ============================================================

    action.status =
      "SUCCESS";

    action.execution_result =
      result;

    action.error =
      null;

    action.completed_at =
      new Date();


    await action.save();


    console.log(
      `[SOAR] Action successfully completed: ${action.action_id}`
    );


    return {

      success:
        true,

      mode:
        "SIMULATION",

      action,

      result

    };


  } catch (error) {

    console.error(
      `[SOAR] Execution failed for ${action.action_id}:`,
      error
    );


    await markFailed(

      action,

      error.message ||
      String(error)

    );


    throw error;

  }

}


// ================================================================
// SIMULATION ENGINE
// ================================================================

async function simulateAction(
  action
) {

  const target =
    action.target ||
    "unspecified target";


  // Give the EXECUTING state a small observable window.
  await delay(150);


  switch (
    action.action_type
  ) {


    // ============================================================
    // BLOCK IP
    // ============================================================

    case "BLOCK_IP":

      return {

        adapter:
          "SIMULATED_FIREWALL",

        operation:
          "BLOCK_IP",

        target,

        message:
          `Simulated firewall block executed for ${target}.`,

        simulation:
          true,

        executed_at:
          new Date()

      };


    // ============================================================
    // ISOLATE ASSET
    // ============================================================

    case "ISOLATE_ASSET":

      return {

        adapter:
          "SIMULATED_EDR",

        operation:
          "ISOLATE_ASSET",

        target,

        message:
          `Simulated endpoint isolation executed for ${target}.`,

        simulation:
          true,

        executed_at:
          new Date()

      };


    // ============================================================
    // ENDPOINT SCAN
    // ============================================================

    case "RUN_ENDPOINT_SCAN":

      return {

        adapter:
          "SIMULATED_EDR",

        operation:
          "RUN_ENDPOINT_SCAN",

        target,

        message:
          `Simulated endpoint scan started for ${target}.`,

        simulation:
          true,

        executed_at:
          new Date()

      };


    // ============================================================
    // RESET CREDENTIALS
    // ============================================================

    case "RESET_CREDENTIALS":

      return {

        adapter:
          "SIMULATED_IDENTITY",

        operation:
          "RESET_CREDENTIALS",

        target,

        message:
          `Simulated credential reset requested for ${target}.`,

        simulation:
          true,

        executed_at:
          new Date()

      };


    // ============================================================
    // ENFORCE MFA
    // ============================================================

    case "ENFORCE_MFA":

      return {

        adapter:
          "SIMULATED_IDENTITY",

        operation:
          "ENFORCE_MFA",

        target,

        message:
          `Simulated MFA enforcement requested for ${target}.`,

        simulation:
          true,

        executed_at:
          new Date()

      };


    // ============================================================
    // INVESTIGATE ASSET
    // ============================================================

    case "INVESTIGATE_ASSET":

      return {

        adapter:
          "SAOM_INVESTIGATION",

        operation:
          "INVESTIGATE_ASSET",

        target,

        message:
          `Simulated investigation started for ${target}.`,

        simulation:
          true,

        executed_at:
          new Date()

      };


    // ============================================================
    // INVESTIGATE SOURCE
    // ============================================================

    case "INVESTIGATE_SOURCE":

      return {

        adapter:
          "SAOM_INVESTIGATION",

        operation:
          "INVESTIGATE_SOURCE",

        target,

        message:
          `Simulated source investigation started for ${target}.`,

        simulation:
          true,

        executed_at:
          new Date()

      };


    // ============================================================
    // COLLECT FORENSICS
    // ============================================================

    case "COLLECT_FORENSICS":

      return {

        adapter:
          "SIMULATED_FORENSICS",

        operation:
          "COLLECT_FORENSICS",

        target,

        message:
          `Simulated forensic collection requested for ${target}.`,

        simulation:
          true,

        executed_at:
          new Date()

      };


    // ============================================================
    // NOTIFY ANALYST
    // ============================================================

    case "NOTIFY_ANALYST":

      return {

        adapter:
          "SAOM_ANALYST_NOTIFICATION",

        operation:
          "NOTIFY_ANALYST",

        target,

        message:
          `Simulated analyst notification generated for ${target}.`,

        simulation:
          true,

        executed_at:
          new Date()

      };


    // ============================================================
    // UNKNOWN ACTION
    // ============================================================

    default:

      throw new Error(
        `No simulator exists for ${action.action_type}.`
      );

  }

}


// ================================================================
// MARK ACTION FAILED
// ================================================================

async function markFailed(
  action,
  message
) {

  action.status =
    "FAILED";

  action.error =
    message;

  action.completed_at =
    new Date();


  await action.save();


  console.error(
    `[SOAR] Action marked FAILED: ${action.action_id} - ${message}`
  );

}


// ================================================================
// DELAY
// ================================================================

function delay(
  milliseconds
) {

  return new Promise(
    resolve =>
      setTimeout(
        resolve,
        milliseconds
      )
  );

}


// ================================================================
// EXPORTS
// ================================================================

module.exports = {

  SUPPORTED_ACTIONS,

  executeSoarAction

};