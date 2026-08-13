const express = require("express");
const mongoose = require("mongoose");
const router = express.Router();

const Audit = require("../models/Audit");
const {
  buildAuditReport,
  generateAuditPDF,
} = require("../services/reportGenerator");

router.get("/:auditId", async (req, res) => {
  try {
    const query = [{ audit_id: req.params.auditId }];

    if (mongoose.Types.ObjectId.isValid(req.params.auditId)) {
      query.push({ _id: req.params.auditId });
    }

    const audit = await Audit.findOne({
      $or: query,
    }).lean();

    if (!audit) {
      return res.status(404).json({
        success: false,
        message: "Audit not found",
      });
    }

    const report = buildAuditReport(audit);

    res.status(200).json({
      success: true,
      report,
    });
  } catch (error) {
    console.error("Report generation error:", error);

    res.status(500).json({
      success: false,
      message: "Failed to generate audit report",
    });
  }
});
router.get("/:auditId/pdf", async (req, res) => {
  try {
    const query = [{ audit_id: req.params.auditId }];

    if (mongoose.Types.ObjectId.isValid(req.params.auditId)) {
      query.push({ _id: req.params.auditId });
    }

    const audit = await Audit.findOne({
      $or: query,
    }).lean();

    if (!audit) {
      return res.status(404).json({
        success: false,
        message: "Audit not found",
      });
    }

    const report = buildAuditReport(audit);

    generateAuditPDF(report, res);
  } catch (error) {
    console.error("PDF report generation error:", error);

    if (!res.headersSent) {
      res.status(500).json({
        success: false,
        message: "Failed to generate PDF audit report",
      });
    }
  }
});

module.exports = router;