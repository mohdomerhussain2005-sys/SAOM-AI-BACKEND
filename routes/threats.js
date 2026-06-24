const express = require("express");
const router = express.Router();
const { getRecommendation } = require("../services/recommendationEngine");
const Alert = require("../models/Alert");
const RiskScore = require("../models/RiskScore");
const { analyzeThreat } = require("../services/threatEngine");

router.post("/simulate", async (req, res) => {
  try {
    const { attack_type, source_ip } = req.body;

    const threat = analyzeThreat(attack_type);
const recommendation = getRecommendation(attack_type);
    const alert = new Alert({
      title: `${attack_type} Detected`,
      description: recommendation,
      attack_type,
      severity: threat.severity,
      risk_score: threat.risk_score,
      source_ip,
    });

    await alert.save();

    let risk = await RiskScore.findOne();

    console.log("Risk found:", risk);

    if (!risk) {
      risk = await RiskScore.create({
        score: threat.risk_score,
        level: threat.severity,
        active_alerts: 1,
        logs_processed: 1,
      });
    } else {
      risk.score = Math.round(
        (risk.score + threat.risk_score) / 2
      );

      risk.active_alerts += 1;
      risk.logs_processed += 1;
      risk.level = threat.severity;
      risk.updated_at = new Date();

      await risk.save();
    }

    res.status(201).json({
  success: true,
  message: "Threat detected",
  alert,
  risk,
  recommendation,
});

  } catch (error) {
    console.error(error);

    res.status(500).json({
      success: false,
      message: "Threat simulation failed",
    });
  }
});

module.exports = router;