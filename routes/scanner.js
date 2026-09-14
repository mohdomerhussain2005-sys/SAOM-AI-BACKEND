const express = require("express");

const router = express.Router();
// Stores the most recent scan while the backend process is running.
let latestScanResult = null;

// ================================================================
// MODELS
// ================================================================

const Log = require("../models/Log");
const Alert = require("../models/Alert");


// ================================================================
// SERVICES
// ================================================================

const {
  explainThreat
} = require("../services/aiExplanationEngine");

const {
  scanEnvironment
} = require("../services/environmentScanner");

const {
  analyzeThreat
} = require("../services/threatEngine");

const {
  getRecommendation
} = require("../services/recommendationEngine");

const {
  backtrackAttack
} = require("../services/attackBacktrackEngine");

const {
  syncRiskScoreWithAlerts
} = require("../services/riskScoreSync");

const {
  generateTelemetry
} = require("../services/telemetryGenerator");

const {
  lookupIP
} = require("../services/geoIntelligence");

const {
  extractFeatures
} = require("../services/featureExtractor");

const {
  detectWithML
} = require("../services/mlDetectionService");


// ================================================================
// ATTACK STAGE ORDER
// ================================================================

const ATTACK_STAGE_ORDER = {

  INITIAL_ACCESS: 1,

  EXECUTION: 2,

  PERSISTENCE: 3,

  PRIVILEGE_ESCALATION: 4,

  DEFENSE_EVASION: 5,

  CREDENTIAL_ACCESS: 6,

  DISCOVERY: 7,

  LATERAL_MOVEMENT: 8,

  COLLECTION: 9,

  COMMAND_AND_CONTROL: 10,

  EXFILTRATION: 11,

  IMPACT: 12,

  UNKNOWN: 99

};


// ================================================================
// NORMALIZE ATTACK STAGE
// ================================================================

function normalizeAttackStage(stage) {

  if (!stage) {
    return "UNKNOWN";
  }

  return String(stage)
    .trim()
    .toUpperCase()
    .replace(/[\s-]+/g, "_");

}


// ================================================================
// SAFE STRING
// ================================================================

function safeString(value) {

  if (
    value === null ||
    value === undefined
  ) {
    return "";
  }

  return String(value)
    .trim()
    .toLowerCase();

}


// ================================================================
// GET NESTED VALUE
// ================================================================
//
// Handles both:
// source_ip / destination_ip
//
// and:
//
// source.ip / destination.ip
//
// This makes the scanner compatible with both finding
// and backtracking output formats.
// ================================================================

function getSourceIP(item) {

  return (
    item?.source_ip ||
    item?.source?.ip ||
    null
  );

}


function getSourceHostname(item) {

  return (
    item?.source_hostname ||
    item?.source?.hostname ||
    null
  );

}


function getSourceAssetId(item) {

  return (
    item?.source_asset_id ||
    item?.source?.asset_id ||
    null
  );

}


function getDestinationIP(item) {

  return (
    item?.destination_ip ||
    item?.destination?.ip ||
    null
  );

}


function getDestinationHostname(item) {

  return (
    item?.destination_hostname ||
    item?.destination?.hostname ||
    item?.target_hostname ||
    null
  );

}


function getDestinationAssetId(item) {

  return (
    item?.destination_asset_id ||
    item?.destination?.asset_id ||
    item?.target_asset_id ||
    item?.asset_id ||
    null
  );

}


// ================================================================
// CREATE UNIQUE CHAIN SIGNATURE
// ================================================================
//
// Event IDs are different every time the environment is scanned.
// Therefore event_id alone cannot be used for deduplication.
//
// We compare the actual attack relationship:
//
// attack type
// + attack stage
// + source
// + destination
//
// ================================================================

function createChainSignature(item) {

  const attackType =
    safeString(
      item?.attack_type
    );


  const attackStage =
    normalizeAttackStage(
      item?.attack_stage
    );


  const source =
    safeString(
      getSourceAssetId(item) ||
      getSourceIP(item) ||
      getSourceHostname(item)
    );


  const destination =
    safeString(
      getDestinationAssetId(item) ||
      getDestinationIP(item) ||
      getDestinationHostname(item)
    );


  return [
    attackType,
    attackStage,
    source,
    destination
  ].join("|");

}


// ================================================================
// CONVERT CURRENT FINDING INTO CHAIN STEP
// ================================================================

function findingToChainStep(finding) {

  return {

    event_id:
      finding.event_id ||
      null,

    attack_type:
      finding.attack_type ||
      "UNKNOWN",

    attack_stage:
      normalizeAttackStage(
        finding.attack_stage
      ),


    source: {

      ip:
        finding.source_ip ||
        null,

      hostname:
        finding.source_hostname ||
        null,

      asset_id:
        finding.source_asset_id ||
        null

    },


    destination: {

      ip:
        finding.destination_ip ||
        null,

      hostname:
        finding.destination_hostname ||
        finding.hostname ||
        null,

      asset_id:
        finding.destination_asset_id ||
        finding.asset_id ||
        null

    },


    target_asset_id:
      finding.asset_id ||
      null,

    target_hostname:
      finding.hostname ||
      null

  };

}


// ================================================================
// BUILD COMPLETE CURRENT-SCAN CHAIN
// ================================================================
//
// IMPORTANT:
//
// This happens BEFORE any recommendation is generated.
//
// Therefore every finding gets the same complete chain.
// ================================================================

function buildCurrentScanChain(
  findings = []
) {

  if (
    !Array.isArray(findings)
  ) {
    return [];
  }


  const chain = [];


  findings.forEach(
    (finding, index) => {

      chain.push({

        ...findingToChainStep(
          finding
        ),

        _scan_index:
          index

      });

    }
  );


  // ==============================================================
  // REMOVE DUPLICATES INSIDE CURRENT SCAN
  // ==============================================================

  const seen =
    new Set();


  const uniqueChain =
    chain.filter(
      step => {

        const signature =
          createChainSignature(
            step
          );


        if (
          seen.has(signature)
        ) {

          return false;

        }


        seen.add(
          signature
        );


        return true;

      }
    );


  // ==============================================================
  // SORT BY ATTACK STAGE
  // ==============================================================

  uniqueChain.sort(
    (a, b) => {

      const stageA =
        ATTACK_STAGE_ORDER[
          normalizeAttackStage(
            a.attack_stage
          )
        ] ??
        ATTACK_STAGE_ORDER.UNKNOWN;


      const stageB =
        ATTACK_STAGE_ORDER[
          normalizeAttackStage(
            b.attack_stage
          )
        ] ??
        ATTACK_STAGE_ORDER.UNKNOWN;


      if (
        stageA !== stageB
      ) {

        return stageA - stageB;

      }


      return (
        (a._scan_index ?? 0) -
        (b._scan_index ?? 0)
      );

    }
  );


  return uniqueChain;

}


// ================================================================
// ENRICH WITH EXISTING DATABASE CHAIN
// ================================================================
//
// Existing MongoDB chain information is useful.
//
// BUT:
//
// If an existing database event represents one of the current
// scan's findings, it must NOT be added again.
//
// We therefore deduplicate using the semantic chain signature.
// ================================================================

async function enrichAttackChain(
  findings,
  currentChain
) {

  const chain = [
    ...currentChain
  ];


  // ==============================================================
  // SIGNATURES ALREADY PRESENT IN CURRENT SCAN
  // ==============================================================

  const currentSignatures =
    new Set(
      currentChain.map(
        step =>
          createChainSignature(
            step
          )
      )
    );


  // ==============================================================
  // EVENT IDS ALREADY PRESENT
  // ==============================================================

  const currentEventIds =
    new Set(

      findings
        .map(
          finding =>
            finding.event_id
        )
        .filter(Boolean)

    );


  // ==============================================================
  // BACKTRACK EXISTING DATA
  // ==============================================================

  for (
    const finding of findings
  ) {

    if (
      !finding.asset_id
    ) {

      continue;

    }


    try {

      const result =
        await backtrackAttack(
          finding.asset_id
        );


      if (
        !result ||
        !result.success ||
        !Array.isArray(
          result.attack_path
        )
      ) {

        continue;

      }


      for (
        const step of result.attack_path
      ) {

        // --------------------------------------------------------
        // Existing event ID already belongs to current scan
        // --------------------------------------------------------

        if (
          step.event_id &&
          currentEventIds.has(
            step.event_id
          )
        ) {

          continue;

        }


        // --------------------------------------------------------
        // Semantic duplicate
        // --------------------------------------------------------

        const signature =
          createChainSignature(
            step
          );


        if (
          currentSignatures.has(
            signature
          )
        ) {

          continue;

        }


        // --------------------------------------------------------
        // Add genuinely additional chain step
        // --------------------------------------------------------

        currentSignatures.add(
          signature
        );


        chain.push(
          step
        );

      }


    } catch (chainError) {

      console.warn(

        `[Scanner] Backtracking enrichment failed for ${finding.asset_id}:`,

        chainError.message

      );

    }

  }


  // ==============================================================
  // FINAL DEDUPLICATION
  // ==============================================================

  const finalSeen =
    new Set();


  const uniqueChain =
    chain.filter(
      step => {

        const signature =
          createChainSignature(
            step
          );


        if (
          finalSeen.has(
            signature
          )
        ) {

          return false;

        }


        finalSeen.add(
          signature
        );


        return true;

      }
    );


  // ==============================================================
  // FINAL SORT
  // ==============================================================

  uniqueChain.sort(
    (a, b) => {

      const stageA =
        ATTACK_STAGE_ORDER[
          normalizeAttackStage(
            a.attack_stage
          )
        ] ??
        ATTACK_STAGE_ORDER.UNKNOWN;


      const stageB =
        ATTACK_STAGE_ORDER[
          normalizeAttackStage(
            b.attack_stage
          )
        ] ??
        ATTACK_STAGE_ORDER.UNKNOWN;


      return stageA - stageB;

    }
  );


  return uniqueChain;

}


// ================================================================
// REMOVE INTERNAL FIELDS BEFORE RESPONSE
// ================================================================

function cleanChainForResponse(
  chain
) {

  return chain.map(
    step => {

      const {
        _scan_index,
        ...cleanStep
      } = step;


      return cleanStep;

    }
  );

}


// ================================================================
// POST /environment
// ================================================================

router.post(
  "/environment",
  async (req, res) => {

    const startedAt =
      Date.now();


    try {

      // ==========================================================
      // 1. SCAN ENVIRONMENT
      // ==========================================================

      console.log(
        "[Scanner] Starting environment scan..."
      );


      const simulateThreats =
  req.body?.simulateThreats ?? true;

const results =
  await scanEnvironment(
    simulateThreats
  );


      const findings =
        Array.isArray(
          results?.findings
        )
          ? results.findings
          : [];


      const generatedAlerts = [];


      // ==========================================================
      // 2. BUILD COMPLETE CURRENT-SCAN CHAIN
      // ==========================================================
      //
      // THIS IS THE MAIN FIX.
      //
      // We build the chain BEFORE processing any individual
      // finding.
      //
      // ==========================================================

      console.log(
        `[Scanner] Findings discovered: ${findings.length}`
      );


      let completeAttackChain =
        buildCurrentScanChain(
          findings
        );


      console.log(
        `[Scanner] Current-scan attack chain: ${completeAttackChain.length} unique steps`
      );


      // ==========================================================
      // 3. ENRICH WITH STORED ATTACK-CHAIN DATA
      // ==========================================================

      if (
        completeAttackChain.length > 0
      ) {

        completeAttackChain =
          await enrichAttackChain(
            findings,
            completeAttackChain
          );

      }


      console.log(
        `[Scanner] Final attack chain: ${completeAttackChain.length} unique steps`
      );


      // ==========================================================
      // 4. DISPLAY CHAIN
      // ==========================================================

      if (
        completeAttackChain.length > 0
      ) {

        console.log(
          "[Scanner] Final attack chain:"
        );


        completeAttackChain.forEach(
          (
            step,
            index
          ) => {

            const source =
              getSourceHostname(
                step
              ) ||
              getSourceIP(
                step
              ) ||
              getSourceAssetId(
                step
              ) ||
              "unknown";


            const destination =
              getDestinationHostname(
                step
              ) ||
              getDestinationIP(
                step
              ) ||
              getDestinationAssetId(
                step
              ) ||
              "unknown";


            console.log(

              `  ${index + 1}. ` +
              `${step.attack_type} ` +
              `(${normalizeAttackStage(step.attack_stage)}) ` +
              `${source} -> ${destination}`

            );

          }
        );

      }


      // ==========================================================
      // 5. PROCESS EVERY FINDING
      // ==========================================================

      for (
        const finding of findings
      ) {

        console.log(
          `[Scanner] Processing ${finding.attack_type || "finding"}`
        );


        // ========================================================
        // 5A. GEO INTELLIGENCE
        // ========================================================

        let geoInfo = {};


        try {

          geoInfo =
            await lookupIP(
              finding.source_ip
            );


        } catch (geoError) {

          console.warn(
            "[Scanner] Geo intelligence failed:",
            geoError.message
          );


          geoInfo = {};

        }


        // ========================================================
        // 5B. GENERATE TELEMETRY
        // ========================================================

        let telemetryEvents = [];


        try {

          telemetryEvents =
            generateTelemetry(
              finding
            );


        } catch (telemetryError) {

          console.warn(
            "[Scanner] Telemetry generation failed:",
            telemetryError.message
          );


          telemetryEvents = [];

        }


        // ========================================================
        // 5C. SAVE TELEMETRY
        // ========================================================

        for (
          const event of telemetryEvents
        ) {

          try {

            const log =
              new Log({

                event_type:
                  event.event_type,

                source_ip:
                  event.source_ip,

                destination_ip:
                  event.destination_ip,

                port:
                  event.port,

                protocol:
                  event.protocol,

                raw_log:
                  event.raw_log

              });


            await log.save();


          } catch (logError) {

            console.warn(
              "[Scanner] Failed to save telemetry:",
              logError.message
            );

          }

        }


        // ========================================================
        // 5D. FEATURE EXTRACTION
        // ========================================================

        let features = null;


        try {

          features =
            await extractFeatures(
              finding.source_ip,
              5
            );


        } catch (featureError) {

          console.warn(
            "[Scanner] Feature extraction failed:",
            featureError.message
          );

        }


        // ========================================================
        // 5E. ML DETECTION
        // ========================================================

        let mlResult = null;


        if (features) {

          try {

            mlResult =
              await detectWithML(
                features
              );


          } catch (mlError) {

            console.warn(
              "[Scanner] ML detection failed:",
              mlError.message
            );

          }

        }


        // ========================================================
        // 6. THREAT ENGINE
        // ========================================================

        const threat =
          analyzeThreat(
            finding.attack_type
          );


        // ========================================================
        // 7. CHAIN-AWARE RECOMMENDATION
        // ========================================================
        //
        // Every finding receives the SAME completeAttackChain.
        //
        // ========================================================

        const recommendation =
          getRecommendation({

            attackType:
              finding.attack_type,

            severity:
              threat.severity,

            riskScore:
              threat.risk_score,


            // ----------------------------------------------------
            // SOURCE
            // ----------------------------------------------------

            sourceIP:
              finding.source_ip,

            sourceHostname:
              finding.source_hostname ||
              null,


            // ----------------------------------------------------
            // DESTINATION
            // ----------------------------------------------------

            destinationIP:
              finding.destination_ip ||
              null,

            destinationHostname:
              finding.destination_hostname ||
              null,


            // ----------------------------------------------------
            // TARGET
            // ----------------------------------------------------

            targetHostname:
              finding.hostname ||
              null,


            // ----------------------------------------------------
            // ATTACK STAGE
            // ----------------------------------------------------

            attackStage:
              finding.attack_stage ||
              "UNKNOWN",


            // ----------------------------------------------------
            // ML
            // ----------------------------------------------------

            mlClassification:
              mlResult?.classification ||
              null,

            anomaly:
              mlResult?.anomaly ||
              false,

            anomalyScore:
              mlResult?.anomaly_score ??
              null,


            // ----------------------------------------------------
            // COMPLETE ATTACK CHAIN
            // ----------------------------------------------------

            attackChain:
              completeAttackChain

          });


        // ========================================================
        // 8. AI THREAT EXPLANATION
        // ========================================================

        let aiAnalysis = null;


        try {

          aiAnalysis =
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
                finding.destination_ip ||
                null,

              attack_stage:
                finding.attack_stage ||
                "UNKNOWN",


              // --------------------------------------------------
              // GEO
              // --------------------------------------------------

              country:
                geoInfo.country ||
                "Unknown",

              city:
                geoInfo.city ||
                "Unknown",

              latitude:
                geoInfo.latitude ??
                null,

              longitude:
                geoInfo.longitude ??
                null,

              asn:
                geoInfo.asn ||
                null,

              organization:
                geoInfo.organization ||
                null

            });


        } catch (aiError) {

          console.warn(
            "[Scanner] AI explanation failed:",
            aiError.message
          );


          aiAnalysis = null;

        }


        // ========================================================
        // 9. MERGE RECOMMENDATIONS + CHAIN INTO AI ANALYSIS
        // ========================================================

        if (
          aiAnalysis &&
          typeof aiAnalysis === "object"
        ) {

          aiAnalysis.recommended_actions =
            Array.isArray(
              recommendation
            )
              ? recommendation
              : [];


          /*
           * Store the complete chain with every alert.
           */

          aiAnalysis.attack_chain =
            cleanChainForResponse(
              completeAttackChain
            );


          aiAnalysis.attack_chain_steps =
            completeAttackChain.length;


          aiAnalysis.attack_chain_detected =
            completeAttackChain.length >= 2;

        }


        // ========================================================
        // 10. CREATE ALERT
        // ========================================================

        const alert =
          new Alert({

            // ----------------------------------------------------
            // BASIC
            // ----------------------------------------------------

            title:
              `${finding.attack_type} Detected`,


            /*
             * IMPORTANT:
             *
             * Alert.description is a STRING.
             *
             * Recommendation engine returns an ARRAY.
             *
             * Convert it to a string.
             */

            description:
              Array.isArray(
                recommendation
              )
                ? recommendation.join(" ")
                : String(
                    recommendation ||
                    ""
                  ),


            // ----------------------------------------------------
            // ATTACK
            // ----------------------------------------------------

            attack_type:
              finding.attack_type,

            severity:
              threat.severity,

            risk_score:
              threat.risk_score,


            // ----------------------------------------------------
            // TARGET
            // ----------------------------------------------------

            asset_id:
              finding.asset_id,

            hostname:
              finding.hostname,

            department:
              finding.department,

            owner:
              finding.owner,


            // ----------------------------------------------------
            // SOURCE
            // ----------------------------------------------------

            source_ip:
              finding.source_ip,

            source_asset_id:
              finding.source_asset_id ||
              null,

            source_hostname:
              finding.source_hostname ||
              null,


            // ----------------------------------------------------
            // DESTINATION
            // ----------------------------------------------------

            destination_ip:
              finding.destination_ip ||
              null,

            destination_asset_id:
              finding.destination_asset_id ||
              null,

            destination_hostname:
              finding.destination_hostname ||
              null,


            // ----------------------------------------------------
            // ATTACK CHAIN
            // ----------------------------------------------------

            attack_stage:
              finding.attack_stage ||
              "UNKNOWN",

            event_id:
              finding.event_id ||
              null,


            // ----------------------------------------------------
            // GEO
            // ----------------------------------------------------

            country:
              geoInfo.country ||
              "Unknown",

            city:
              geoInfo.city ||
              "Unknown",

            lat:
              geoInfo.latitude ??
              0,

            lng:
              geoInfo.longitude ??
              0,


            // ----------------------------------------------------
            // ML
            // ----------------------------------------------------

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
                      mlResult.anomaly_score

                  }

                : null,


            // ----------------------------------------------------
            // AI
            // ----------------------------------------------------

            ai_analysis:
              aiAnalysis

          });


        // ========================================================
        // 11. SAVE ALERT
        // ========================================================

        await alert.save();


        generatedAlerts.push(
          alert
        );


        console.log(
          `[Scanner] Alert created: ${alert._id}`
        );

      }


      // ==========================================================
      // 12. SYNCHRONIZE RISK SCORE
      // ==========================================================

      if (
        generatedAlerts.length > 0
      ) {

        try {

          await syncRiskScoreWithAlerts();


        } catch (riskError) {

          console.warn(
            "[Scanner] Risk-score synchronization failed:",
            riskError.message
          );

        }

      }


      // ==========================================================
      // 13. RESPONSE
      // ==========================================================

      const responseTime =
        Date.now() -
        startedAt;

latestScanResult = {
  ...results,
  alerts_created: generatedAlerts.length,
  attack_chain: {
    detected: completeAttackChain.length >= 2,
    total_steps: completeAttackChain.length,
    steps: cleanChainForResponse(completeAttackChain),
  },
  alerts: generatedAlerts,
  scanned_at: new Date().toISOString(),
};
      return res.status(200).json({

        success:
          true,

        message:
          "Environment scan completed successfully.",


        scan:
          results,


        alerts_created:
          generatedAlerts.length,


        // --------------------------------------------------------
        // ATTACK CHAIN SUMMARY
        // --------------------------------------------------------

        attack_chain: {

          detected:
            completeAttackChain.length >= 2,

          total_steps:
            completeAttackChain.length,

          steps:
            cleanChainForResponse(
              completeAttackChain
            )

        },


        // --------------------------------------------------------
        // GENERATED ALERTS
        // --------------------------------------------------------

        alerts:
          generatedAlerts,


        response_time_ms:
          responseTime

      });


    } catch (error) {

      // ==========================================================
      // GLOBAL ERROR HANDLER
      // ==========================================================

      console.error(
        "Environment scan error:",
        error
      );


      return res.status(500).json({

        success:
          false,

        message:
          "Environment scan failed",

        error:
          error.message,

        response_time_ms:
          Date.now() -
          startedAt

      });

    }

  }
);

// ================================================================
// GET /latest
// ================================================================

router.get(
  "/latest",
  (req, res) => {
    if (!latestScanResult) {
      return res.status(200).json({
        success: true,
        data: null,
        message: "No scan has been completed yet.",
      });
    }

    return res.status(200).json({
      success: true,
      data: latestScanResult,
    });
  }
);
// ================================================================
// EXPORT
// ================================================================

module.exports = router;