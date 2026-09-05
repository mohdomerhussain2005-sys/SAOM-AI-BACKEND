/*****************************************************************
 * SAOM-AI
 * SOAR ROUTES
 *
 * Phase 1:
 *
 * Alert
 *   ↓
 * Playbook
 *   ↓
 * SOAR Actions
 *   ↓
 * Approval
 *   ↓
 * Simulation Execution
 *****************************************************************/

const express =
  require("express");

const mongoose =
  require("mongoose");

const router =
  express.Router();


const Alert =
  require("../models/Alert");

const SoarAction =
  require("../models/SoarAction");


const {
  buildPlaybook
} =
  require("../services/soarPlaybookEngine");


const {
  executeSoarAction
} =
  require("../services/soarExecutor");

const {
  getSoarMode,
  isSimulationMode
} =
  require("../config/soar");


// ================================================================
// HEALTH CHECK
// ================================================================

router.get(
  "/health",
  async (req, res) => {

    res.status(200).json({

      success:
        true,

      service:
        "SOAR",

      mode:
        getSoarMode(),

      simulation:
        isSimulationMode(),

      simulation_only:
        true,

      message:
        "SAOM-AI SOAR engine is operational."

    });

  }
);


// ================================================================
// CREATE SOAR ACTIONS FROM ALERT
//
// POST /api/soar/actions/from-alert/:alertId
// ================================================================

router.post(
  "/actions/from-alert/:alertId",
  async (req, res) => {

    try {

      const {
        alertId
      } = req.params;


      const alert =
        await findAlert(
          alertId
        );


      if (!alert) {

        return res.status(404).json({

          success:
            false,

          message:
            "Alert not found."

        });

      }


      // ==========================================================
      // BUILD PLAYBOOK
      // ==========================================================

      const playbook =
        buildPlaybook(
          alert
        );


      const createdActions =
        [];


      // ==========================================================
      // CREATE ACTION DOCUMENTS
      // ==========================================================

      for (
        const actionDefinition
        of playbook.actions
      ) {

        const existing =
          await SoarAction.findOne({

            alert_id:
              alert._id,

            action_type:
              actionDefinition.action_type,

            target:
              actionDefinition.target

          });


        // Prevent duplicate SOAR actions
        if (
          existing
        ) {

          createdActions.push(
            existing
          );

          continue;

        }


        const action =
          new SoarAction({

            alert_id:
              alert._id,

            action_type:
              actionDefinition.action_type,

            target:
              actionDefinition.target,

            target_type:
              actionDefinition.target_type,

            reason:
              actionDefinition.reason,

            priority:
              actionDefinition.priority,

            requires_approval:
              actionDefinition.requires_approval,

            status:
              "PENDING_APPROVAL",

            simulation:
              true

          });


        await action.save();


        createdActions.push(
          action
        );

      }


      return res.status(201).json({

        success:
          true,

        message:
          "SOAR playbook generated successfully.",

        mode:
          getSoarMode(),

        playbook,

        actions:
          createdActions,

        count:
          createdActions.length

      });


    } catch (error) {

      console.error(
        "[SOAR] Playbook generation error:",
        error
      );


      return res.status(
        error.statusCode || 500
      ).json({

        success:
          false,

        message:
          error.statusCode
            ? error.message
            : "Failed to generate SOAR playbook."

      });

    }

  }
);


// ================================================================
// GET ALL SOAR ACTIONS
//
// GET /api/soar/actions
// ================================================================

router.get(
  "/actions",
  async (req, res) => {

    try {

      const limit =
        normalizeLimit(
          req.query.limit
        );


      const filter =
        {};


      if (
        req.query.status
      ) {

        filter.status =
          String(
            req.query.status
          ).toUpperCase();

      }


      if (
        req.query.alert_id
      ) {

        if (
          mongoose.Types.ObjectId.isValid(
            req.query.alert_id
          )
        ) {

          filter.alert_id =
            req.query.alert_id;

        }

      }


      const actions =
        await SoarAction
          .find(filter)
          .sort({
            created_at:
              -1
          })
          .limit(limit);


      return res.status(200).json({

        success:
          true,

        count:
          actions.length,

        actions

      });


    } catch (error) {

      console.error(
        "[SOAR] Failed to fetch actions:",
        error
      );


      return res.status(500).json({

        success:
          false,

        message:
          "Failed to fetch SOAR actions."

      });

    }

  }
);


// ================================================================
// GET SINGLE SOAR ACTION
//
// GET /api/soar/actions/:actionId
// ================================================================

router.get(
  "/actions/:actionId",
  async (req, res) => {

    try {

      const action =
        await findAction(
          req.params.actionId
        );


      if (!action) {

        return res.status(404).json({

          success:
            false,

          message:
            "SOAR action not found."

        });

      }


      return res.status(200).json({

        success:
          true,

        action

      });


    } catch (error) {

      console.error(
        "[SOAR] Failed to fetch action:",
        error
      );


      return res.status(500).json({

        success:
          false,

        message:
          "Failed to fetch SOAR action."

      });

    }

  }
);


// ================================================================
// APPROVE ACTION
//
// POST /api/soar/actions/:actionId/approve
// ================================================================

router.post(
  "/actions/:actionId/approve",
  async (req, res) => {

    try {

      const action =
        await findAction(
          req.params.actionId
        );


      if (!action) {

        return res.status(404).json({

          success:
            false,

          message:
            "SOAR action not found."

        });

      }


      if (
        action.status !==
        "PENDING_APPROVAL"
      ) {

        return res.status(400).json({

          success:
            false,

          message:
            `Action cannot be approved while status is ${action.status}.`,

          status:
            action.status

        });

      }


      const approvedBy =
        req.body?.approved_by ||
        req.body?.approvedBy ||
        "ANALYST";


      const approvalNote =
        req.body?.approval_note ||
        req.body?.approvalNote ||
        "";


      action.status =
        "APPROVED";

      action.approved_by =
        approvedBy;

      action.approval_note =
        approvalNote;

      action.approved_at =
        new Date();


      await action.save();


      return res.status(200).json({

        success:
          true,

        message:
          "SOAR action approved.",

        action

      });


    } catch (error) {

      console.error(
        "[SOAR] Approval error:",
        error
      );


      return res.status(500).json({

        success:
          false,

        message:
          "Failed to approve SOAR action."

      });

    }

  }
);


// ================================================================
// REJECT ACTION
//
// POST /api/soar/actions/:actionId/reject
// ================================================================

router.post(
  "/actions/:actionId/reject",
  async (req, res) => {

    try {

      const action =
        await findAction(
          req.params.actionId
        );


      if (!action) {

        return res.status(404).json({

          success:
            false,

          message:
            "SOAR action not found."

        });

      }


      if (
        action.status !==
        "PENDING_APPROVAL"
      ) {

        return res.status(400).json({

          success:
            false,

          message:
            `Action cannot be rejected while status is ${action.status}.`

        });

      }


      const rejectedBy =
        req.body?.rejected_by ||
        req.body?.rejectedBy ||
        "ANALYST";


      action.status =
        "REJECTED";

      action.rejected_by =
        rejectedBy;

      action.approval_note =
        req.body?.reason ||
        req.body?.note ||
        "";


      action.completed_at =
        new Date();


      await action.save();


      return res.status(200).json({

        success:
          true,

        message:
          "SOAR action rejected.",

        action

      });


    } catch (error) {

      console.error(
        "[SOAR] Rejection error:",
        error
      );


      return res.status(500).json({

        success:
          false,

        message:
          "Failed to reject SOAR action."

      });

    }

  }
);


// ================================================================
// EXECUTE ACTION
//
// POST /api/soar/actions/:actionId/execute
// ================================================================

router.post(
  "/actions/:actionId/execute",
  async (req, res) => {

    try {

      const result =
        await executeSoarAction(
          req.params.actionId
        );


      return res.status(200).json({

        success:
          true,

        message:
          "SOAR action executed successfully.",

        mode:
          getSoarMode(),

        result

      });


    } catch (error) {

      console.error(
        "[SOAR] Execution error:",
        error
      );


      const statusCode =
        error.statusCode || 500;


      return res.status(
        statusCode
      ).json({

        success:
          false,

        message:
          "SOAR action execution failed.",

        error:
          sanitizePublicError(
            error,
            statusCode
          ),

        code:
          error.code,

        mode:
          getSoarMode()

      });

    }

  }
);


// ================================================================
// FIND ALERT
// ================================================================

async function findAlert(
  alertId
) {

  const query =
    [];


  if (
    mongoose.Types.ObjectId.isValid(
      alertId
    )
  ) {

    query.push({
      _id:
        alertId
    });

  }


  query.push({
    alert_id:
      alertId
  });


  return Alert.findOne({
    $or:
      query
  });

}


// ================================================================
// FIND ACTION
// ================================================================

async function findAction(
  actionId
) {

  const query =
    [];


  if (
    mongoose.Types.ObjectId.isValid(
      actionId
    )
  ) {

    query.push({
      _id:
        actionId
    });

  }


  query.push({
    action_id:
      actionId
  });


  return SoarAction.findOne({
    $or:
      query
  });

}


// ================================================================
// LIMIT
// ================================================================

function normalizeLimit(
  value
) {

  const parsed =
    Number.parseInt(
      value,
      10
    );


  if (
    !Number.isFinite(
      parsed
    )
  ) {

    return 25;

  }


  return Math.min(
    Math.max(
      parsed,
      1
    ),
    100
  );

}


// ================================================================
// PUBLIC ERROR MESSAGE
// ================================================================

function sanitizePublicError(
  error,
  statusCode
) {

  if (
    process.env.NODE_ENV ===
      "production" &&
    statusCode >= 500
  ) {

    return "Internal SOAR execution error.";

  }


  const message =
    error?.message ||
    String(error || "Unknown SOAR execution error.");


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
// EXPORT
// ================================================================

module.exports =
  router;
