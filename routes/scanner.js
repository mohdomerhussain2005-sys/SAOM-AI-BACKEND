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
const { lookupIP } = require("../services/geoIntelligence");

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
      // 2A. Geo Intelligence
      // ------------------------------------------------

      const geoInfo = await lookupIP(
        finding.source_ip
      );


      // ------------------------------------------------
      // 2B. Generate telemetry
      // ------------------------------------------------

      const telemetryEvents = generateTelemetry(
        finding
      );


      // ------------------------------------------------
      // 2C. Save telemetry to MongoDB
      // ------------------------------------------------

      for (const event of telemetryEvents) {

        const log = new Log({
          event_type: event.event_type,

          source_ip:
            event.source_ip,

          destination_ip:
            event.destination_ip,

          port:
            event.port,

          protocol:
            event.protocol,

          raw_log:
            event.raw_log,
        });

        await log.save();
      }


      // ------------------------------------------------
      // 2D. Extract behavioral features
      // ------------------------------------------------

      const features = await extractFeatures(
        finding.source_ip,
        5
      );

      let mlResult = null;


      // ------------------------------------------------
      // 2E. Run ML detection
      // ------------------------------------------------

      if (features) {
        mlResult = await detectWithML(
          features
        );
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

      const recommendation =
        getRecommendation(
          finding.attack_type
        );


      // ------------------------------------------------
      // 5. Existing AI explanation
      // ------------------------------------------------

      const aiAnalysis =
        await explainThreat({

          attack_type:
            finding.attack_type,

          severity:
            threat.severity,

          risk_score:
            threat.risk_score,

          hostname:
            finding.hostname,

          department:
            finding.department,

          owner:
            finding.owner,

          source_ip:
            finding.source_ip,

          destination_ip:
            finding.destination_ip || null,

          attack_stage:
            finding.attack_stage ||
            "UNKNOWN",

          // Geo intelligence
          country:
            geoInfo.country || "Unknown",

          city:
            geoInfo.city || "Unknown",

          latitude:
            geoInfo.latitude ?? null,

          longitude:
            geoInfo.longitude ?? null,

          asn:
            geoInfo.asn || null,

          organization:
            geoInfo.organization || null,
        });


      // ------------------------------------------------
      // 6. Create enriched alert
      // ------------------------------------------------

      const alert = new Alert({

        title:
          `${finding.attack_type} Detected`,

        description:
          recommendation,

        attack_type:
          finding.attack_type,

        severity:
          threat.severity,

        risk_score:
          threat.risk_score,


        // ------------------------------------------------
        // TARGET ASSET
        // ------------------------------------------------

        asset_id:
          finding.asset_id,

        hostname:
          finding.hostname,

        department:
          finding.department,

        owner:
          finding.owner,


        // ------------------------------------------------
        // SOURCE
        // ------------------------------------------------

        source_ip:
          finding.source_ip,

        source_asset_id:
          finding.source_asset_id || null,

        source_hostname:
          finding.source_hostname || null,


        // ------------------------------------------------
        // DESTINATION
        // ------------------------------------------------

        destination_ip:
          finding.destination_ip || null,

        destination_asset_id:
          finding.destination_asset_id || null,

        destination_hostname:
          finding.destination_hostname || null,


        // ------------------------------------------------
        // ATTACK CHAIN
        // ------------------------------------------------

        attack_stage:
          finding.attack_stage ||
          "UNKNOWN",

        event_id:
          finding.event_id ||
          null,


        // ------------------------------------------------
        // GEO INFORMATION
        // ------------------------------------------------

        country:
          geoInfo.country ||
          "Unknown",

        city:
          geoInfo.city ||
          "Unknown",

        lat:
          geoInfo.latitude ?? 0,

        lng:
          geoInfo.longitude ?? 0,


        // ------------------------------------------------
        // ML DETECTION
        // ------------------------------------------------

        ml_analysis:
          mlResult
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
        // AI ANALYSIS
        // ------------------------------------------------

        ai_analysis:
          aiAnalysis,

      });


      // ------------------------------------------------
      // 7. Save alert
      // ------------------------------------------------

      await alert.save();

      generatedAlerts.push(
        alert
      );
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

      scan:
        results,

      alerts_created:
        generatedAlerts.length,

      alerts:
        generatedAlerts,

    });


  } catch (error) {

    console.error(
      "Environment scan error:",
      error
    );

    res.status(500).json({

      success: false,

      message:
        "Environment scan failed",

      error:
        error.message,

    });

  }
});


module.exports = router;