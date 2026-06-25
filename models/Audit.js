const mongoose = require("mongoose");

const AuditSchema = new mongoose.Schema(
  {
    /*
     * Audit Information
     */
    audit_name: {
      type: String,
      required: true,
      trim: true,
    },

    audit_id: {
      type: String,
      required: true,
      unique: true,
      trim: true,
    },

    trigger_type: {
      type: String,
      enum: ["MANUAL", "SCHEDULED", "AUTO_AFTER_INCIDENT"],
      required: true,
      default: "MANUAL",
    },

    audit_status: {
      type: String,
      enum: ["COMPLETED"],
      default: "COMPLETED",
    },

    /*
     * Overall Result
     */
    overall_score: {
      type: Number,
      required: true,
      min: 0,
      max: 100,
    },

    security_grade: {
      type: String,
      enum: ["A", "B", "C", "D", "F"],
      required: true,
    },

    security_posture: {
      type: String,
      enum: ["Excellent", "Good", "Fair", "Poor", "Critical"],
      required: true,
    },

    /*
     * Organization Statistics
     */
    total_assets: {
      type: Number,
      default: 0,
    },

    assets_at_risk: {
      type: Number,
      default: 0,
    },

    open_alerts: {
      type: Number,
      default: 0,
    },

    resolved_alerts: {
      type: Number,
      default: 0,
    },

    critical_findings: {
      type: Number,
      default: 0,
    },

    warnings: {
      type: Number,
      default: 0,
    },

    passed_checks: {
      type: Number,
      default: 0,
    },

    /*
     * Department Scores
     *
     * Stored as a flexible object so new departments can be added
     * without changing the schema.
     */
    department_scores: {
      type: mongoose.Schema.Types.Mixed,
      default: {},
    },

    /*
     * Module Score Breakdown
     */
    module_scores: [
      {
        key: String,
        module: String,
        score: {
          type: Number,
          min: 0,
          max: 100,
        },
        weight: Number,
        weighted_score: Number,
      },
    ],

    /*
     * Individual Security Checks
     */
    checks: [
      {
        category: String,
        check_name: String,
        status: {
          type: String,
          enum: ["PASS", "WARNING", "FAIL"],
        },
        remarks: String,
      },
    ],

    /*
     * Deterministic Executive Summary
     */
    ai_summary: String,

    /*
     * Recommendations
     */
    recommendations: [String],

    /*
     * Report Information
     */
    generated_by: {
      type: String,
      default: "SAOM-AI",
    },

    report_version: {
      type: String,
      default: "1.0",
    },

    created_at: {
      type: Date,
      default: Date.now,
    },

    completed_at: {
      type: Date,
      default: Date.now,
    },
  },
  {
    versionKey: false,
  }
);

AuditSchema.index({ created_at: -1 });
AuditSchema.index({ trigger_type: 1, created_at: -1 });

module.exports = mongoose.model("Audit", AuditSchema);
