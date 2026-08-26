/*****************************************************************
 * SAOM-AI
 * Historical Intelligence Engine
 *
 * Combines:
 *  - Security Alerts
 *  - Attack chains
 *  - Assets involved in incidents
 *  - Security Audits
 *
 * This is the evidence-retrieval layer used by SAOM-AI JARVIS.
 *****************************************************************/

const Alert = require("../models/Alert");
const Audit = require("../models/Audit");
const Asset = require("../models/Asset");


/**
 * Create UTC day range.
 *
 * Example:
 * 2026-06-21
 *
 * becomes:
 * 00:00:00.000Z
 * ->
 * 23:59:59.999Z
 */
function getDayRange(dateString) {

    if (
        !dateString ||
        typeof dateString !== "string"
    ) {
        throw new Error(
            "Date is required in YYYY-MM-DD format."
        );
    }

    const start = new Date(
        `${dateString}T00:00:00.000Z`
    );

    const end = new Date(
        `${dateString}T23:59:59.999Z`
    );

    if (
        Number.isNaN(start.getTime()) ||
        Number.isNaN(end.getTime())
    ) {
        throw new Error(
            "Invalid date. Use YYYY-MM-DD."
        );
    }

    return {
        start,
        end,
    };
}


/**
 * Format an Alert into JARVIS historical context.
 */
function formatAlert(alert) {

    return {

        type: "SECURITY_EVENT",

        timestamp:
            alert.detected_at || null,

        event_id:
            alert.event_id || null,

        title:
            alert.title || null,

        description:
            alert.description || null,

        attack_type:
            alert.attack_type || null,

        attack_stage:
            alert.attack_stage || "UNKNOWN",

        severity:
            alert.severity || null,

        risk_score:
            alert.risk_score ?? null,

        status:
            alert.status || null,

        target_asset: {

            asset_id:
                alert.asset_id || null,

            hostname:
                alert.hostname || null,

            department:
                alert.department || null,

            owner:
                alert.owner || null,
        },

        source: {

            ip:
                alert.source_ip || null,

            asset_id:
                alert.source_asset_id || null,

            hostname:
                alert.source_hostname || null,
        },

        destination: {

            ip:
                alert.destination_ip || null,

            asset_id:
                alert.destination_asset_id || null,

            hostname:
                alert.destination_hostname || null,
        },

        geo: {

            country:
                alert.country || null,

            city:
                alert.city || null,

            latitude:
                alert.lat ?? null,

            longitude:
                alert.lng ?? null,
        },

        ml_analysis: alert.ml_analysis
            ? {

                classification:
                    alert.ml_analysis.classification || null,

                classification_confidence:
                    alert.ml_analysis.classification_confidence ?? null,

                anomaly:
                    alert.ml_analysis.anomaly ?? false,

                anomaly_score:
                    alert.ml_analysis.anomaly_score ?? null,
            }
            : null,

        ai_analysis: alert.ai_analysis
            ? {

                executive_summary:
                    alert.ai_analysis.executive_summary || null,

                technical_analysis:
                    alert.ai_analysis.technical_analysis || null,

                business_impact:
                    alert.ai_analysis.business_impact || null,

                recommended_actions:
                    alert.ai_analysis.recommended_actions || [],

                priority:
                    alert.ai_analysis.priority || null,

                verdict:
                    alert.ai_analysis.ai_verdict || null,
            }
            : null,
    };
}


/**
 * Format an Audit using the ACTUAL Audit schema.
 */
function formatAudit(audit) {

    return {

        type: "SECURITY_AUDIT",

        timestamp:
            audit.created_at || null,

        audit_id:
            audit.audit_id || null,

        audit_name:
            audit.audit_name || null,

        trigger_type:
            audit.trigger_type || null,

        audit_status:
            audit.audit_status || null,

        overall_score:
            audit.overall_score ?? null,

        security_grade:
            audit.security_grade || null,

        security_posture:
            audit.security_posture || null,

        total_assets:
            audit.total_assets ?? null,

        assets_at_risk:
            audit.assets_at_risk ?? null,

        open_alerts:
            audit.open_alerts ?? null,

        resolved_alerts:
            audit.resolved_alerts ?? null,

        critical_findings:
            audit.critical_findings ?? null,

        warnings:
            audit.warnings ?? null,

        passed_checks:
            audit.passed_checks ?? null,

        department_scores:
            audit.department_scores || {},

        module_scores:
            audit.module_scores || [],

        checks:
            audit.checks || [],

        recommendations:
            audit.recommendations || [],

        ai_summary:
            audit.ai_summary || null,

        generated_by:
            audit.generated_by || null,

        report_version:
            audit.report_version || null,

        completed_at:
            audit.completed_at || null,
    };
}


/**
 * Build attack chains from alerts belonging to the
 * requested historical period.
 *
 * We deliberately reconstruct the chain from stored Alert
 * relationships instead of calling the current investigation
 * engine, because the investigation engine currently searches
 * active alerts globally.
 */
function buildHistoricalAttackChains(alerts) {

    const chains = [];

    const destinationMap = new Map();


    // ------------------------------------------------------------
    // Index alerts by destination asset
    // ------------------------------------------------------------

    for (const alert of alerts) {

        if (!alert.destination_asset_id) {
            continue;
        }

        const key =
            String(alert.destination_asset_id);

        if (!destinationMap.has(key)) {
            destinationMap.set(
                key,
                []
            );
        }

        destinationMap
            .get(key)
            .push(alert);
    }


    // ------------------------------------------------------------
    // Attempt reconstruction for each target asset
    // ------------------------------------------------------------

    const processedTargets =
        new Set();


    for (const alert of alerts) {

        if (!alert.asset_id) {
            continue;
        }

        const targetId =
            String(alert.asset_id);

        if (processedTargets.has(targetId)) {
            continue;
        }

        processedTargets.add(targetId);


        const path = [];

        const visited =
            new Set();

        let currentAssetId =
            targetId;


        while (currentAssetId) {

            if (
                visited.has(
                    String(currentAssetId)
                )
            ) {
                break;
            }

            visited.add(
                String(currentAssetId)
            );


            const candidates =
                destinationMap.get(
                    String(currentAssetId)
                ) || [];


            if (!candidates.length) {
                break;
            }


            const previousAlert =
                [...candidates]
                    .sort(
                        (a, b) =>
                            new Date(b.detected_at) -
                            new Date(a.detected_at)
                    )[0];


            path.unshift({

                event_id:
                    previousAlert.event_id || null,

                attack_type:
                    previousAlert.attack_type || null,

                attack_stage:
                    previousAlert.attack_stage ||
                    "UNKNOWN",

                source: {

                    ip:
                        previousAlert.source_ip ||
                        null,

                    asset_id:
                        previousAlert.source_asset_id ||
                        null,

                    hostname:
                        previousAlert.source_hostname ||
                        null,
                },

                destination: {

                    ip:
                        previousAlert.destination_ip ||
                        null,

                    asset_id:
                        previousAlert.destination_asset_id ||
                        null,

                    hostname:
                        previousAlert.destination_hostname ||
                        null,
                },

                detected_at:
                    previousAlert.detected_at ||
                    null,
            });


            if (
                previousAlert.source_asset_id
            ) {

                currentAssetId =
                    previousAlert.source_asset_id;

            } else {

                break;
            }
        }


        if (path.length > 0) {

            chains.push({

                target_asset_id:
                    targetId,

                total_steps:
                    path.length,

                attack_origin:
                    path[0]?.source || null,

                final_target:
                    path[path.length - 1]?.destination ||
                    null,

                attack_path:
                    path,
            });
        }
    }


    return chains;
}


/**
 * Main historical intelligence function.
 *
 * Example:
 *
 * getHistoricalIntelligence("2026-06-21")
 */
async function getHistoricalIntelligence(
    dateString
) {

    const {
        start,
        end,
    } = getDayRange(dateString);


    console.log(
        `[HistoricalIntelligence] Searching ${dateString}`
    );


    // ------------------------------------------------------------
    // Fetch historical evidence
    // ------------------------------------------------------------

    const [
        alerts,
        audits,
    ] = await Promise.all([

        Alert.find({

            detected_at: {
                $gte: start,
                $lte: end,
            },

        })
            .sort({
                detected_at: 1,
            })
            .lean(),


        Audit.find({

            created_at: {
                $gte: start,
                $lte: end,
            },

        })
            .sort({
                created_at: 1,
            })
            .lean(),

    ]);


    // ------------------------------------------------------------
    // Find assets involved in historical events
    // ------------------------------------------------------------

    const assetIds = [

        ...new Set(

            alerts
                .flatMap(
                    (alert) => [

                        alert.asset_id,

                        alert.source_asset_id,

                        alert.destination_asset_id,

                    ]
                )
                .filter(Boolean)
                .map(
                    (id) => String(id)
                )
        ),
    ];


    let assets = [];


    if (assetIds.length > 0) {

        assets =
            await Asset.find({

                _id: {
                    $in: assetIds,
                },

            })
                .lean();
    }


    // ------------------------------------------------------------
    // Format evidence
    // ------------------------------------------------------------

    const formattedAlerts =
        alerts.map(
            formatAlert
        );


    const formattedAudits =
        audits.map(
            formatAudit
        );


    // ------------------------------------------------------------
    // Build attack chains
    // ------------------------------------------------------------

    const attackChains =
        buildHistoricalAttackChains(
            alerts
        );


    // ------------------------------------------------------------
    // Build chronological timeline
    // ------------------------------------------------------------

    const timeline = [

        ...formattedAlerts,

        ...formattedAudits,

    ]
        .sort(
            (a, b) =>
                new Date(a.timestamp || 0) -
                new Date(b.timestamp || 0)
        );


    // ------------------------------------------------------------
    // Statistics
    // ------------------------------------------------------------

    const attackTypes = {};

    const severity = {};

    const targetedAssets =
        new Set();

    let resolvedAlerts = 0;

    let activeAlerts = 0;


    for (const alert of alerts) {

        const attackType =
            alert.attack_type ||
            "UNKNOWN";

        attackTypes[attackType] =
            (attackTypes[attackType] || 0) + 1;


        const alertSeverity =
            alert.severity ||
            "UNKNOWN";

        severity[alertSeverity] =
            (severity[alertSeverity] || 0) + 1;


        if (alert.hostname) {

            targetedAssets.add(
                alert.hostname
            );
        }


        if (
            alert.destination_hostname
        ) {

            targetedAssets.add(
                alert.destination_hostname
            );
        }


        if (
            alert.status === "Resolved"
        ) {

            resolvedAlerts++;

        } else {

            activeAlerts++;
        }
    }


    // ------------------------------------------------------------
    // Final evidence package
    // ------------------------------------------------------------

    return {

        success: true,

        date:
            dateString,

        range: {

            start:
                start.toISOString(),

            end:
                end.toISOString(),
        },


        summary: {

            total_events:
                timeline.length,

            total_alerts:
                alerts.length,

            total_audits:
                audits.length,

            active_alerts:
                activeAlerts,

            resolved_alerts:
                resolvedAlerts,

            attack_types:
                attackTypes,

            severity,

            targeted_assets:
                [...targetedAssets],
        },


        alerts:
            formattedAlerts,


        audits:
            formattedAudits,


        assets,


        attack_chains:
            attackChains,


        timeline,
    };
}


module.exports = {
    getHistoricalIntelligence,
};