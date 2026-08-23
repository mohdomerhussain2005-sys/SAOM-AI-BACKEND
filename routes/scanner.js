const express = require("express");

const router = express.Router();

const Log = require("../models/Log");
const Alert = require("../models/Alert");

const { explainThreat } = require("../services/aiExplanationEngine");
const { scanEnvironment } = require("../services/environmentScanner");
const { analyzeThreat } = require("../services/threatEngine");
const { getRecommendation } = require("../services/recommendationEngine");
const { syncRiskScoreWithAlerts } = require("../services/riskScoreSync");
const { generateTelemetry } = require("../services/telemetryGenerator");

const { extractFeatures } = require("../services/featureExtractor");
const { detectWithML } = require("../services/mlDetectionService");


router.post("/environment", async (req, res) => {
  try {

    // --------------------------------------------------
    // 1. Scan the environment
    // --------------------------------------------------

    const results = await scanEnvironment(true);

    const generatedAlerts = [];


    // --------------------------------------------------
    // 2. Process every finding
    // --------------------------------------------------

    for (const finding of results.findings) {

      // ------------------------------------------------
      // 2A. Generate telemetry
      // ------------------------------------------------

      const telemetryEvents = generateTelemetry(finding);


      // ------------------------------------------------
      // 2B. Save telemetry to MongoDB
      // ------------------------------------------------

      for (const event of telemetryEvents) {

        const log = new Log({
          event_type: event.event_type,
          source_ip: event.source_ip,
          destination_ip: event.destination_ip,
          port: event.port,
          protocol: event.protocol,
          raw_log: event.raw_log,
        });

        await log.save();
      }


      // ------------------------------------------------
      // 2C. Extract behavioral features
      // ------------------------------------------------

      const features = await extractFeatures(
        finding.source_ip,
        5
      );

      let mlResult = null;


      // ------------------------------------------------
      // 2D. Run ML detection
      // ------------------------------------------------

      if (features) {
        mlResult = await detectWithML(features);
      }


      // ------------------------------------------------
      // 3. Existing threat engine
      // ------------------------------------------------

      const threat = analyzeThreat(
        finding.attack_type
      );


      // ------------------------------------------------
      // 4. Existing recommendation engine
      // ------------------------------------------------

      const recommendation = getRecommendation(
        finding.attack_type
      );


      // ------------------------------------------------
      // 5. Existing AI explanation
      // ------------------------------------------------

      const aiAnalysis = await explainThreat({

        attack_type: finding.attack_type,

        severity: threat.severity,

        risk_score: threat.risk_score,

        hostname: finding.hostname,

        department: finding.department,

        owner: finding.owner,

        source_ip: finding.source_ip
      });


      // ------------------------------------------------
      // 6. Create alert
      // ------------------------------------------------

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


        // ------------------------------------------------
        // ML detection results
        // ------------------------------------------------

        ml_analysis: mlResult
          ? {
              classification:
                mlResult.classification,

              classification_confidence:
                mlResult.classification_confidence,

              anomaly:
                mlResult.anomaly,

              anomaly_score:
                mlResult.anomaly_score,
            }
          : null,


        // ------------------------------------------------
        // Existing AI analysis
        // ------------------------------------------------

        ai_analysis: aiAnalysis
      });


      // ------------------------------------------------
      // 7. Save alert
      // ------------------------------------------------

      await alert.save();

      generatedAlerts.push(alert);
    }


    // --------------------------------------------------
    // 8. Synchronize risk score
    // --------------------------------------------------

    if (generatedAlerts.length > 0) {
      await syncRiskScoreWithAlerts();
    }


    // --------------------------------------------------
    // 9. Send response
    // --------------------------------------------------

    res.status(200).json({

      success: true,

      scan: results,

      alerts_created:
        generatedAlerts.length,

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