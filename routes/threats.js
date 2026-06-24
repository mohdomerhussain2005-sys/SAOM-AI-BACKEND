const express = require("express");
const router = express.Router();

const Alert = require("../models/Alert");
const { analyzeThreat } = require("../services/threatEngine");

router.post("/simulate", async (req, res) => {
  try {
    const { attack_type, source_ip } = req.body;

    const threat = analyzeThreat(attack_type);

    const alert = new Alert({
      title: `${attack_type} Detected`,
      description: threat.recommendation,
      attack_type,
      severity: threat.severity,
      risk_score: threat.risk_score,
      source_ip,
    });

    await alert.save();

    res.status(201).json({
      success: true,
      message: "Threat detected",
      alert,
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