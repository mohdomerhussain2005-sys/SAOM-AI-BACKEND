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

const {
  getSoarMode,
  assertSimulationMode
} =
  require("../config/soar");

const {
  isAdapterAction,
  executeWithAdapter
} =
  require("./adapters/AdapterResolver");


// ================================================================
// SUPPORTED ACTIONS
// ================================================================

const SUPPORTED_ACTIONS =
  Object.freeze({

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
  // ALREADY SUCCESSFUL
  // ==============================================================

  if (
    action.status ===
      "SUCCESS"
  ) {

    const error =
      new Error(
        "This SOAR action has already completed successfully and cannot be executed again."
      );

    error.statusCode =
      409;

    throw error;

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


  try {

    assertSimulationMode();

  } catch (modeError) {

    await markFailed(

      action,

      modeError.message ||
        String(modeError),

      buildFailureResult(
        action,
        modeError
      )

    );


    throw modeError;

  }


  // ==============================================================
  // START EXECUTION
  // ==============================================================

  action.status =
    "EXECUTING";

  action.error =
    null;

  action.execution_result =
    null;

  action.simulation =
    true;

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
      await executeAction(
        action
      );


    // ============================================================
    // MARK SUCCESS
    // ============================================================

    action.status =
      "SUCCESS";

    action.execution_result =
      result;

    action.simulation =
      result?.simulation !== false;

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
        getSoarMode(),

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
      String(error),

      buildFailureResult(
        action,
        error
      )

    );


    throw error;

  }

}


// ================================================================
// EXECUTION DISPATCHER
// ================================================================

async function executeAction(
  action
) {

  // Give the EXECUTING state a small observable window.
  await delay(150);


  if (
    isAdapterAction(
      action.action_type
    )
  ) {

    return executeWithAdapter(
      action
    );

  }


  return simulateLegacyAction(
    action
  );

}


// ================================================================
// LEGACY SIMULATION ENGINE
// ================================================================

async function simulateLegacyAction(
  action
) {

  const target =
    action.target ||
    "unspecified target";


  switch (
    action.action_type
  ) {

    case "RESET_CREDENTIALS":

      return buildLegacySimulationResult({
        adapter:
          "SIMULATED_IDENTITY",

        operation:
          "RESET_CREDENTIALS",

        target,

        message:
          `Simulated credential reset requested for ${target}.`,
      });


    case "ENFORCE_MFA":

      return buildLegacySimulationResult({
        adapter:
          "SIMULATED_IDENTITY",

        operation:
          "ENFORCE_MFA",

        target,

        message:
          `Simulated MFA enforcement requested for ${target}.`,
      });


    case "INVESTIGATE_ASSET":

      return buildLegacySimulationResult({
        adapter:
          "SAOM_INVESTIGATION",

        operation:
          "INVESTIGATE_ASSET",

        target,

        message:
          `Simulated investigation started for ${target}.`,
      });


    case "INVESTIGATE_SOURCE":

      return buildLegacySimulationResult({
        adapter:
          "SAOM_INVESTIGATION",

        operation:
          "INVESTIGATE_SOURCE",

        target,

        message:
          `Simulated source investigation started for ${target}.`,
      });


    case "NOTIFY_ANALYST":

      return buildLegacySimulationResult({
        adapter:
          "SAOM_ANALYST_NOTIFICATION",

        operation:
          "NOTIFY_ANALYST",

        target,

        message:
          `Simulated analyst notification generated for ${target}.`,
      });


    default:

      throw new Error(
        `No simulator exists for ${action.action_type}.`
      );

  }

}


function buildLegacySimulationResult({
  adapter,
  operation,
  target,
  message,
}) {

  return {
    success:
      true,

    mode:
      getSoarMode(),

    adapter,

    operation,

    target,

    message,

    simulation:
      true,

    executed_at:
      new Date()
  };

}


// ================================================================
// MARK ACTION FAILED
// ================================================================

async function markFailed(
  action,
  message,
  executionResult = null
) {

  action.status =
    "FAILED";

  action.simulation =
    true;

  action.execution_result =
    executionResult ||
    buildFailureResult(
      action,
      {
        message
      }
    );

  action.error =
    message;

  action.completed_at =
    new Date();


  await action.save();


  console.error(
    `[SOAR] Action marked FAILED: ${action.action_id} - ${message}`
  );

}


function buildFailureResult(
  action,
  error
) {

  return {
    success:
      false,

    mode:
      error?.mode ||
      getSoarMode(),

    adapter:
      error?.adapter ||
      null,

    operation:
      error?.operation ||
      action?.action_type ||
      null,

    target:
      action?.target ||
      null,

    message:
      "SOAR action execution failed.",

    error:
      sanitizeErrorMessage(
        error
      ),

    simulation:
      true,

    executed_at:
      action?.executed_at ||
      null,

    completed_at:
      new Date()
  };

}


function sanitizeErrorMessage(
  error
) {

  const message =
    error?.message ||
    String(error || "Unknown execution error.");


  return String(message)
    .replace(
      /mongodb(\+srv)?:\/\/[^@\s]+@/gi,
      "mongodb$1://<redacted>@"
    )
    .replace(
      /(api[_-]?key|token|password|secret)=([^&\s]+)/gi,
      "$1=<redacted>"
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
