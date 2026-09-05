const mongoose = require("mongoose");


// ================================================================
// SOAR ACTION SCHEMA
// ================================================================

const SoarActionSchema = new mongoose.Schema(
  {

    // ------------------------------------------------------------
    // ACTION ID
    // ------------------------------------------------------------

    action_id: {
      type: String,
      unique: true,
      index: true,
    },


    // ------------------------------------------------------------
    // RELATED ALERT
    // ------------------------------------------------------------

    alert_id: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Alert",
      required: true,
      index: true,
    },


    // ------------------------------------------------------------
    // ACTION INFORMATION
    // ------------------------------------------------------------

    action_type: {
      type: String,
      enum: [

        "BLOCK_IP",

        "UNBLOCK_IP",

        "BLOCK_PORT",

        "ALLOW_IP",

        "ISOLATE_ASSET",

        "UNISOLATE_ASSET",

        "RUN_ENDPOINT_SCAN",

        "RESET_CREDENTIALS",

        "ENFORCE_MFA",

        "INVESTIGATE_ASSET",

        "INVESTIGATE_SOURCE",

        "COLLECT_FORENSICS",

        "NOTIFY_ANALYST",

        "NO_ACTION"

      ],
      required: true,
    },


    // ------------------------------------------------------------
    // TARGET
    // ------------------------------------------------------------

    target: {
      type: String,
      default: null,
    },


    target_type: {
      type: String,
      enum: [
        "IP",
        "ASSET",
        "USER",
        "ALERT",
        "SOURCE",
        "NONE"
      ],
      default: "NONE",
    },


    // ------------------------------------------------------------
    // WHY SOAR CREATED THIS ACTION
    // ------------------------------------------------------------

    reason: {
      type: String,
      default: "",
    },


    // ------------------------------------------------------------
    // PRIORITY
    // ------------------------------------------------------------

    priority: {
      type: String,
      enum: [
        "LOW",
        "MEDIUM",
        "HIGH",
        "CRITICAL"
      ],
      default: "MEDIUM",
    },


    // ------------------------------------------------------------
    // APPROVAL
    // ------------------------------------------------------------

    requires_approval: {
      type: Boolean,
      default: true,
    },


    approved_by: {
      type: String,
      default: null,
    },


    rejected_by: {
      type: String,
      default: null,
    },


    approval_note: {
      type: String,
      default: "",
    },


    // ------------------------------------------------------------
    // STATUS
    // ------------------------------------------------------------

    status: {
      type: String,
      enum: [

        "PENDING_APPROVAL",

        "APPROVED",

        "REJECTED",

        "EXECUTING",

        "SUCCESS",

        "FAILED"

      ],
      default: "PENDING_APPROVAL",
      index: true,
    },


    // ------------------------------------------------------------
    // EXECUTION
    // ------------------------------------------------------------

    simulation: {
      type: Boolean,
      default: true,
    },


    execution_result: {
      type: mongoose.Schema.Types.Mixed,
      default: null,
    },


    error: {
      type: String,
      default: null,
    },


    // ------------------------------------------------------------
    // TIMESTAMPS
    // ------------------------------------------------------------

    created_at: {
      type: Date,
      default: Date.now,
    },


    approved_at: {
      type: Date,
      default: null,
    },


    executed_at: {
      type: Date,
      default: null,
    },


    completed_at: {
      type: Date,
      default: null,
    },

  },

  {
    timestamps: false,

    versionKey: false,
  }
);


// ================================================================
// ACTION ID GENERATOR
// ================================================================

SoarActionSchema.pre(
  "save",
  function (next) {

    if (!this.action_id) {

      this.action_id =
        `SOAR-${Date.now()}-${Math.random()
          .toString(36)
          .slice(2, 8)
          .toUpperCase()}`;

    }

    next();

  }
);


// ================================================================
// EXPORT
// ================================================================

module.exports =
  mongoose.model(
    "SoarAction",
    SoarActionSchema
  );
