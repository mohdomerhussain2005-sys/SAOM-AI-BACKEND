const express = require("express");
const router = express.Router();

const Alert = require("../models/Alert");
const { explainThreat } = require("../services/aiExplanationEngine");
const { scanEnvironment } = require("../services/environmentScanner");
const { analyzeThreat } = require("../services/threatEngine");
const { getRecommendation } = require("../services/recommendationEngine");
const { syncRiskScoreWithAlerts } = require("../services/riskScoreSync");

router.post("/environment", async (req, res) => {
  try {

    const results = await scanEnvironment(true);

    const generatedAlerts = [];

    for (const finding of results.findings) {

      const threat = analyzeThreat(finding.attack_type);

      const recommendation = getRecommendation(
        finding.attack_type
      );
      const aiAnalysis = await explainThreat({
    attack_type: finding.attack_type,
    severity: threat.severity,
    risk_score: threat.risk_score,

    hostname: finding.hostname,
    department: finding.department,
    owner: finding.owner,

    source_ip: finding.source_ip
});
const alert = new Alert({
    title: `${finding.attack_type} Detected`,
    description: recommendation,

    attack_type: finding.attack_type,
    severity: threat.severity,
    risk_score: threat.risk_score,

    asset_id: finding.asset_id,
    hostname: finding.hostname,
    department: finding.department,
    owner: finding.owner,

    source_ip: finding.source_ip,

    ai_analysis: aiAnalysis
});


    await alert.save();

      generatedAlerts.push(alert);
    }

    if (generatedAlerts.length > 0) {
      await syncRiskScoreWithAlerts();
    }

    res.status(200).json({
      success: true,
      scan: results,
      alerts_created: generatedAlerts.length,
      alerts: generatedAlerts,
    });

  } catch (error) {
    console.error(error);

    res.status(500).json({
      success: false,
      message: "Environment scan failed",
    });
  }
});

module.exports = router;
