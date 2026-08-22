const express = require("express");
const router = express.Router();
const { getRecommendation } = require("../services/recommendationEngine");
const Alert = require("../models/Alert");
const Asset = require("../models/Asset");
const { analyzeThreat } = require("../services/threatEngine");
const { syncRiskScoreWithAlerts } = require("../services/riskScoreSync");

router.post("/simulate", async (req, res) => {
  try {
    const { attack_type, source_ip } = req.body;
const asset = await Asset.findOne({ ip_address: source_ip });
    const threat = analyzeThreat(attack_type);
const recommendation = getRecommendation(attack_type);
  const alert = new Alert({
    title: `${attack_type} Detected`,
    description: recommendation,
    attack_type,
    severity: threat.severity,
    risk_score: threat.risk_score,
    source_ip,

    asset_id: asset?._id,
    hostname: asset?.hostname,
    department: asset?.department,
    owner: asset?.owner
});

    await alert.save();

    const risk = await syncRiskScoreWithAlerts();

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
