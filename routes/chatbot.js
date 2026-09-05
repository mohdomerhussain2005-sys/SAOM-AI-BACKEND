/*****************************************************************
 * SAOM-AI JARVIS CHATBOT ROUTE
 * routes/chatbot.js
 *
 * Fast, context-aware JARVIS route.
 *
 * IMPORTANT:
 * - Loads organization statistics
 * - Retrieves only relevant active alerts
 * - Keeps Gemini context compact
 * - Supports historical date questions
 *****************************************************************/

const express = require("express");
const router = express.Router();

const Alert = require("../models/Alert");
const RiskScore = require("../models/RiskScore");

const {
    queryGemini
} = require("../services/geminiService");

const {
    getHistoricalIntelligence
} = require("../services/historicalIntelligence");


/*****************************************************************
 * KNOWN ATTACK TYPES
 *****************************************************************/

const ATTACK_TYPES = [
    "BRUTE_FORCE",
    "PORT_SCAN",
    "SUSPICIOUS_LOGIN",
    "MALWARE",
    "RANSOMWARE",
    "DDOS",
    "PRIVILEGE_ESCALATION",
    "INSIDER_THREAT",
    "PHISHING",
    "DATA_EXFILTRATION"
];


/*****************************************************************
 * EXTRACT USEFUL TERMS FROM USER QUESTION
 *
 * Example:
 *
 * "What does SAOM-AI recommend for the brute-force attack
 *  on VM-EMP-01?"
 *
 * returns:
 *
 * {
 *   hostname: "VM-EMP-01",
 *   attackType: "BRUTE_FORCE"
 * }
 *****************************************************************/

function extractAlertTarget(message) {

    const text =
        String(message || "").trim();


    const upper =
        text.toUpperCase();


    let attackType = null;


    for (const type of ATTACK_TYPES) {

        const readable =
            type
                .replace(/_/g, " ")
                .toLowerCase();


        if (
            upper.includes(type) ||
            text.toLowerCase().includes(readable)
        ) {

            attackType = type;
            break;
        }
    }


    /*
     * Detect common asset/hostname formats.
     *
     * Examples:
     * VM-EMP-01
     * VM-SRV-01
     * VM-DB-01
     * SAOM-TEST-PC01
     */

    const hostnameMatch =
        text.match(
            /\b[A-Za-z0-9]+(?:-[A-Za-z0-9]+){1,}\b/
        );


    let hostname =
        hostnameMatch
            ? hostnameMatch[0]
            : null;


    /*
     * Avoid treating normal words as hostnames.
     */

    if (
        hostname &&
        (
            hostname.length < 5 ||
            hostname.toLowerCase() === "saom-ai"
        )
    ) {
        hostname = null;
    }


    /*
     * Detect IPv4 addresses.
     */

    const ipMatch =
        text.match(
            /\b(?:\d{1,3}\.){3}\d{1,3}\b/
        );


    const ip =
        ipMatch
            ? ipMatch[0]
            : null;


    return {
        hostname,
        ip,
        attackType
    };
}


/*****************************************************************
 * GET LIVE ORGANIZATION STATISTICS
 *****************************************************************/

async function getLiveStatistics() {

    const [
        totalAlerts,
        criticalAlerts,
        highAlerts,
        mediumAlerts,
        lowAlerts,
        activeAlerts,
        resolvedAlerts
    ] = await Promise.all([

        Alert.countDocuments(),

        Alert.countDocuments({
            severity: "Critical"
        }),

        Alert.countDocuments({
            severity: "High"
        }),

        Alert.countDocuments({
            severity: "Medium"
        }),

        Alert.countDocuments({
            severity: "Low"
        }),

        Alert.countDocuments({
            status: {
                $ne: "Resolved"
            }
        }),

        Alert.countDocuments({
            status: "Resolved"
        })

    ]);


    const riskScore =
        await RiskScore
            .findOne()
            .sort({
                updated_at: -1
            })
            .lean();


    return {

        alerts: {

            total:
                totalAlerts,

            active:
                activeAlerts,

            resolved:
                resolvedAlerts,

            severity: {

                critical:
                    criticalAlerts,

                high:
                    highAlerts,

                medium:
                    mediumAlerts,

                low:
                    lowAlerts
            }

        },

        organization_risk: {

            score:
                riskScore?.score ??
                null,

            level:
                riskScore?.level ??
                null,

            active_alerts:
                riskScore?.active_alerts ??
                activeAlerts,

            logs_processed:
                riskScore?.logs_processed ??
                totalAlerts,

            updated_at:
                riskScore?.updated_at ??
                null

        }

    };
}


/*****************************************************************
 * GET RELEVANT LIVE ALERTS
 *
 * This is the main performance improvement.
 *
 * Instead of sending 10 large alerts every time,
 * JARVIS retrieves only matching alerts.
 *****************************************************************/

async function getRelevantAlerts(
    message
) {

    const target =
        extractAlertTarget(
            message
        );


    const conditions = [];


    /*************************************************************
     * HOSTNAME MATCH
     *************************************************************/

    if (target.hostname) {

        conditions.push(

            {
                hostname: {
                    $regex:
                        target.hostname,
                    $options:
                        "i"
                }
            },

            {
                source_hostname: {
                    $regex:
                        target.hostname,
                    $options:
                        "i"
                }
            },

            {
                destination_hostname: {
                    $regex:
                        target.hostname,
                    $options:
                        "i"
                }
            }

        );
    }


    /*************************************************************
     * IP MATCH
     *************************************************************/

    if (target.ip) {

        conditions.push(

            {
                source_ip:
                    target.ip
            },

            {
                destination_ip:
                    target.ip
            }

        );
    }


    /*************************************************************
     * ATTACK TYPE MATCH
     *************************************************************/

    if (target.attackType) {

        conditions.push({

            attack_type:
                target.attackType

        });

    }


    let query = {

        status: {
            $ne: "Resolved"
        }

    };


    /*
     * If the user mentioned something specific,
     * retrieve matching alerts.
     */

    if (conditions.length > 0) {

        query.$or =
            conditions;

    }


    /*
     * Limit to 3 relevant alerts.
     *
     * This keeps the Gemini prompt small.
     */

    let alerts =
        await Alert
            .find(query)
            .sort({
                detected_at: -1
            })
            .limit(3)
            .lean();


    /*
     * If nothing matched a specific query,
     * get the 3 most recent active alerts.
     */

    if (
        alerts.length === 0 &&
        conditions.length > 0
    ) {

        alerts =
            await Alert
                .find({
                    status: {
                        $ne: "Resolved"
                    }
                })
                .sort({
                    detected_at: -1
                })
                .limit(3)
                .lean();

    }


    /*
     * If the user asked a broad question,
     * the query above returns 3 recent active alerts.
     */


    return {

        target,

        alerts:
            alerts.map(
                compactAlert
            )

    };
}


/*****************************************************************
 * COMPACT ALERT
 *
 * Only send useful fields to Gemini.
 *****************************************************************/

function compactAlert(
    alert
) {

    return {

        id:
            alert._id ||
            null,

        detected_at:
            alert.detected_at ||
            null,

        title:
            alert.title ||
            null,

        attack_type:
            alert.attack_type ||
            null,

        attack_stage:
            alert.attack_stage ||
            null,

        severity:
            alert.severity ||
            null,

        risk_score:
            alert.risk_score ??
            null,

        status:
            alert.status ||
            null,


        /*********************************************************
         * SOURCE
         *********************************************************/

        source: {

            ip:
                alert.source_ip ||
                null,

            hostname:
                alert.source_hostname ||
                null

        },


        /*********************************************************
         * DESTINATION
         *********************************************************/

        destination: {

            ip:
                alert.destination_ip ||
                null,

            hostname:
                alert.destination_hostname ||
                null

        },


        /*********************************************************
         * TARGET
         *********************************************************/

        target_asset: {

            hostname:
                alert.hostname ||
                null,

            asset_id:
                alert.asset_id ||
                null,

            department:
                alert.department ||
                null,

            owner:
                alert.owner ||
                null

        },


        /*********************************************************
         * ML
         *********************************************************/

        ml_analysis: {

            classification:
                alert.ml_analysis
                    ?.classification ||
                null,

            classification_confidence:
                alert.ml_analysis
                    ?.classification_confidence ??
                null,

            anomaly:
                alert.ml_analysis
                    ?.anomaly ??
                false,

            anomaly_score:
                alert.ml_analysis
                    ?.anomaly_score ??
                null

        },


        /*********************************************************
         * AI ANALYSIS
         *********************************************************/

        ai_analysis: {

            executive_summary:
                alert.ai_analysis
                    ?.executive_summary ||
                null,

            technical_analysis:
                alert.ai_analysis
                    ?.technical_analysis ||
                null,

            business_impact:
                alert.ai_analysis
                    ?.business_impact ||
                null,

            recommended_actions:
                Array.isArray(
                    alert.ai_analysis
                        ?.recommended_actions
                )
                    ? alert.ai_analysis
                        .recommended_actions
                    : [],

            priority:
                alert.ai_analysis
                    ?.priority ||
                null,

            confidence:
                alert.ai_analysis
                    ?.confidence ||
                null

        },


        /*
         * Our Recommendation Engine stores its
         * recommendations in Alert.description.
         *
         * Keep this field because it is authoritative.
         */

        saom_recommendation:
            alert.description ||
            null

    };
}


/*****************************************************************
 * EXTRACT HISTORICAL DATE
 *****************************************************************/

function extractDate(
    message
) {

    if (
        !message ||
        typeof message !== "string"
    ) {
        return null;
    }


    const text =
        message
            .trim()
            .toLowerCase();


    /*************************************************************
     * YYYY-MM-DD
     *************************************************************/

    const isoMatch =
        text.match(
            /\b(20\d{2})-(\d{1,2})-(\d{1,2})\b/
        );


    if (isoMatch) {

        return formatDate(

            Number(
                isoMatch[1]
            ),

            Number(
                isoMatch[2]
            ),

            Number(
                isoMatch[3]
            )

        );

    }


    const months = {

        january: 1,
        february: 2,
        march: 3,
        april: 4,
        may: 5,
        june: 6,
        july: 7,
        august: 8,
        september: 9,
        october: 10,
        november: 11,
        december: 12

    };


    /*************************************************************
     * August 20, 2026
     *************************************************************/

    const monthFirst =
        text.match(
            /\b(january|february|march|april|may|june|july|august|september|october|november|december)\s+(\d{1,2})(?:st|nd|rd|th)?(?:,)?\s+(20\d{2})\b/
        );


    if (monthFirst) {

        return formatDate(

            Number(
                monthFirst[3]
            ),

            months[
                monthFirst[1]
            ],

            Number(
                monthFirst[2]
            )

        );

    }


    /*************************************************************
     * 20 August 2026
     *************************************************************/

    const dayFirst =
        text.match(
            /\b(\d{1,2})(?:st|nd|rd|th)?\s+(january|february|march|april|may|june|july|august|september|october|november|december)\s+(20\d{2})\b/
        );


    if (dayFirst) {

        return formatDate(

            Number(
                dayFirst[3]
            ),

            months[
                dayFirst[2]
            ],

            Number(
                dayFirst[1]
            )

        );

    }


    return null;
}


/*****************************************************************
 * FORMAT DATE
 *****************************************************************/

function formatDate(
    year,
    month,
    day
) {

    const date =
        new Date(
            Date.UTC(
                year,
                month - 1,
                day
            )
        );


    if (

        date.getUTCFullYear()
            !== year ||

        date.getUTCMonth()
            !== month - 1 ||

        date.getUTCDate()
            !== day

    ) {

        return null;

    }


    return (

        `${year}-` +
        `${String(month).padStart(2, "0")}-` +
        `${String(day).padStart(2, "0")}`

    );

}


/*****************************************************************
 * COMPACT HISTORICAL CONTEXT
 *****************************************************************/

function buildCompactHistoricalContext(
    historical
) {

    if (!historical) {
        return null;
    }


    const alerts =
        (historical.alerts || [])
            .slice(0, 5)
            .map(
                (alert) => ({

                    time:
                        alert.timestamp ||
                        null,

                    event_id:
                        alert.event_id ||
                        null,

                    title:
                        alert.title ||
                        null,

                    attack_type:
                        alert.attack_type ||
                        null,

                    attack_stage:
                        alert.attack_stage ||
                        null,

                    severity:
                        alert.severity ||
                        null,

                    risk_score:
                        alert.risk_score ??
                        null,

                    status:
                        alert.status ||
                        null,

                    target_asset:
                        alert.target_asset
                            ?.hostname ||
                        null,

                    source_ip:
                        alert.source
                            ?.ip ||
                        null,

                    ml_classification:
                        alert.ml_analysis
                            ?.classification ||
                        null,

                    ai_summary:
                        alert.ai_analysis
                            ?.executive_summary ||
                        null,

                    recommended_actions:
                        Array.isArray(
                            alert.ai_analysis
                                ?.recommended_actions
                        )
                            ? alert.ai_analysis
                                .recommended_actions
                            : []

                })
            );


    const attackChains =
        (historical.attack_chains || [])
            .slice(0, 3)
            .map(
                (chain) => ({

                    target_asset_id:
                        chain.target_asset_id ||
                        null,

                    total_steps:
                        chain.total_steps ||
                        0,

                    attack_path:
                        (chain.attack_path || [])
                            .slice(0, 4)
                            .map(
                                (step) => ({

                                    time:
                                        step.detected_at ||
                                        null,

                                    attack_type:
                                        step.attack_type ||
                                        null,

                                    attack_stage:
                                        step.attack_stage ||
                                        null,

                                    source:
                                        step.source
                                            ?.hostname ||
                                        step.source
                                            ?.ip ||
                                        null,

                                    destination:
                                        step.destination
                                            ?.hostname ||
                                        step.destination
                                            ?.ip ||
                                        null

                                })
                            )

                })
            );


    const audits =
        (historical.audits || [])
            .slice(0, 3)
            .map(
                (audit) => ({

                    created_at:
                        audit.timestamp ||
                        null,

                    audit_id:
                        audit.audit_id ||
                        null,

                    audit_name:
                        audit.audit_name ||
                        null,

                    status:
                        audit.audit_status ||
                        null,

                    overall_score:
                        audit.overall_score ??
                        null,

                    security_grade:
                        audit.security_grade ||
                        null,

                    security_posture:
                        audit.security_posture ||
                        null,

                    total_assets:
                        audit.total_assets ??
                        null,

                    assets_at_risk:
                        audit.assets_at_risk ??
                        null,

                    open_alerts:
                        audit.open_alerts ??
                        null,

                    critical_findings:
                        audit.critical_findings ??
                        null,

                    ai_summary:
                        audit.ai_summary ||
                        null,

                    recommendations:
                        audit.recommendations ||
                        []

                })
            );


    const assets =
        (historical.assets || [])
            .slice(0, 5)
            .map(
                (asset) => ({

                    hostname:
                        asset.hostname ||
                        null,

                    ip:
                        asset.ip_address ||
                        asset.ip ||
                        null,

                    status:
                        asset.status ||
                        null,

                    department:
                        asset.department ||
                        null

                })
            );


    return {

        date:
            historical.date,

        summary:
            historical.summary,

        alerts,

        attack_chains:
            attackChains,

        audits,

        assets

    };

}


/*****************************************************************
 * POST /api/chatbot
 *****************************************************************/

router.post(
    "/",
    async (req, res) => {

        const startedAt =
            Date.now();


        try {

            const {
                message,
                history = []
            } = req.body;


            /********************************************************
             * VALIDATE
             ********************************************************/

            if (
                !message ||
                typeof message !== "string" ||
                !message.trim()
            ) {

                return res.status(400).json({

                    success:
                        false,

                    message:
                        "A non-empty message string is required."

                });

            }


            const userMessage =
                message.trim();


            console.log(
                `[JARVIS] Processing Query: "${userMessage}"`
            );


            /********************************************************
             * 1. LIVE ORGANIZATION STATISTICS
             ********************************************************/

            console.log(
                "[JARVIS] Loading live organization statistics..."
            );


            const liveStatistics =
                await getLiveStatistics();


            /********************************************************
             * 2. RELEVANT LIVE ALERTS
             ********************************************************/

            console.log(
                "[JARVIS] Finding relevant live alerts..."
            );


            const liveAlertContext =
                await getRelevantAlerts(
                    userMessage
                );


            console.log(
                `[JARVIS] Relevant alerts loaded: ${liveAlertContext.alerts.length}`
            );


            /********************************************************
             * 3. HISTORICAL DATE
             ********************************************************/

            const historicalDate =
                extractDate(
                    userMessage
                );


            let historicalContext =
                null;


            /********************************************************
             * 4. HISTORICAL INTELLIGENCE
             ********************************************************/

            if (historicalDate) {

                console.log(
                    `[JARVIS] Historical date detected: ${historicalDate}`
                );


                const historicalData =
                    await getHistoricalIntelligence(
                        historicalDate
                    );


                historicalContext =
                    buildCompactHistoricalContext(
                        historicalData
                    );


                console.log(
                    "[JARVIS] Historical context prepared."
                );

            }


            /********************************************************
             * 5. BUILD COMPACT SAOM CONTEXT
             ********************************************************/

            const saomContext = {

                live_organization: {

                    statistics:
                        liveStatistics,

                    relevant_alerts:
                        liveAlertContext.alerts,

                    query_target:
                        liveAlertContext.target

                },

                historical_intelligence:
                    historicalContext

            };


            /********************************************************
             * 6. SEND TO GEMINI
             ********************************************************/

            console.log(
                "[JARVIS] Sending compact SAOM-AI context to Gemini..."
            );


            const result =
                await queryGemini({

                    prompt:
                        userMessage,

                    history,

                    saomContext

                });


            const responseTimeMs =
                Date.now() -
                startedAt;


            /********************************************************
             * 7. GEMINI ERROR
             ********************************************************/

            if (!result.success) {

                console.error(
                    "[JARVIS] Gemini failed:",
                    result.message
                );


                return res.status(503).json({

                    success:
                        false,

                    message:
                        result.message,

                    model:
                        result.model,

                    historical_context_loaded:
                        Boolean(
                            historicalContext
                        ),

                    live_alert_context_loaded:
                        true,

                    relevant_alerts_loaded:
                        liveAlertContext
                            .alerts
                            .length,

                    response_time_ms:
                        responseTimeMs

                });

            }


            /********************************************************
             * 8. SUCCESS
             ********************************************************/

            return res.status(200).json({

                success:
                    true,

                message:
                    result.message,

                model:
                    result.model,

                response_time_ms:
                    responseTimeMs,

                context: {

                    historical_date:
                        historicalDate,

                    historical_loaded:
                        Boolean(
                            historicalContext
                        ),

                    live_alert_context_loaded:
                        true,

                    relevant_alerts_loaded:
                        liveAlertContext
                            .alerts
                            .length

                }

            });


        } catch (error) {

            console.error(
                "[JARVIS API Error]:",
                error
            );


            return res.status(500).json({

                success:
                    false,

                message:
                    "Internal server error processing JARVIS request.",

                error:
                    error.message,

                response_time_ms:
                    Date.now() -
                    startedAt

            });

        }

    }
);


/*****************************************************************
 * EXPORT
 *****************************************************************/

module.exports = router;