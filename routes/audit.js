/*****************************************************************
 * SAOM-AI
 * Security Audit Routes
 *
 * Exposes the Security Audit Engine without changing existing API
 * contracts. Each run creates a new Audit history document.
 *****************************************************************/

const express = require("express");
const mongoose = require("mongoose");
const router = express.Router();

const Audit = require("../models/Audit");
const { runSecurityAudit, TRIGGER_TYPES } = require("../services/auditEngine");

/**
 * RUN SECURITY AUDIT
 * POST /api/audit/run
 */
router.post("/run", async (req, res) => {
  try {
    const body = req.body || {};

const audit = await runSecurityAudit({
  triggerType: body.trigger_type || body.triggerType || "MANUAL",
  generatedBy: body.generated_by || body.generatedBy || "SAOM-AI",
});
    res.status(201).json({
      success: true,
      message: "Security audit completed successfully",
      audit,
    });
  } catch (error) {
    console.error(error);

    res.status(error.statusCode || 500).json({
      success: false,
      message: error.statusCode
        ? error.message
        : "Failed to run security audit",
    });
  }
});

/**
 * GET SUPPORTED AUDIT TRIGGER TYPES
 * GET /api/audit/triggers
 */
router.get("/triggers", async (req, res) => {
  res.status(200).json({
    success: true,
    triggers: Object.values(TRIGGER_TYPES),
  });
});

/**
 * GET AUDIT HISTORY
 * GET /api/audit/history
 */
router.get("/history", async (req, res) => {
  try {
    const limit = normalizeLimit(req.query.limit);
    const audits = await Audit.find().sort({ created_at: -1 }).limit(limit);

    res.status(200).json({
      success: true,
      count: audits.length,
      audits,
    });
  } catch (error) {
    console.error(error);

    res.status(500).json({
      success: false,
      message: "Failed to fetch audit history",
    });
  }
});

/**
 * GET SINGLE AUDIT
 * GET /api/audit/:auditId
 */
router.get("/:auditId", async (req, res) => {
  try {
    const audit = await findAudit(req.params.auditId);

    if (!audit) {
      return res.status(404).json({
        success: false,
        message: "Audit not found",
      });
    }

    res.status(200).json({
      success: true,
      audit,
    });
  } catch (error) {
    console.error(error);

    res.status(500).json({
      success: false,
      message: "Failed to fetch audit",
    });
  }
});

async function findAudit(auditId) {
  const query = [{ audit_id: auditId }];

  if (mongoose.Types.ObjectId.isValid(auditId)) {
    query.push({ _id: auditId });
  }

  return await Audit.findOne({ $or: query });
}

function normalizeLimit(limit) {
  const parsedLimit = Number.parseInt(limit, 10);

  if (!Number.isFinite(parsedLimit)) {
    return 25;
  }

  return Math.min(Math.max(parsedLimit, 1), 100);
}

module.exports = router;
