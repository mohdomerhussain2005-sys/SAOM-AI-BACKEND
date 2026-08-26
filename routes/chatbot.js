/*****************************************************************
 * SAOM-AI JARVIS CHATBOT ROUTE
 * routes/chatbot.js
 *
 * Fully optimized production route for fast AI context processing.
 *****************************************************************/

const express = require("express");
const router = express.Router();

const Alert = require("../models/Alert");
const RiskScore = require("../models/RiskScore");

const { queryGemini } = require("../services/geminiService");
const { getHistoricalIntelligence } = require("../services/historicalIntelligence");

/**
 * Fetch Current Live Organization Context
 */
async function getLiveContext() {
    try {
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
            Alert.countDocuments({ severity: "Critical" }),
            Alert.countDocuments({ severity: "High" }),
            Alert.countDocuments({ severity: "Medium" }),
            Alert.countDocuments({ severity: "Low" }),
            Alert.countDocuments({ status: { $ne: "Resolved" } }),
            Alert.countDocuments({ status: "Resolved" })
        ]);

        const riskScore = await RiskScore.findOne()
            .sort({ updated_at: -1 })
            .lean();

        return {
            alerts: {
                total: totalAlerts,
                active: activeAlerts,
                resolved: resolvedAlerts,
                severity: {
                    critical: criticalAlerts,
                    high: highAlerts,
                    medium: mediumAlerts,
                    low: lowAlerts
                }
            },
            organization_risk: {
                score: riskScore?.score ?? null,
                level: riskScore?.level ?? null,
                active_alerts: riskScore?.active_alerts ?? activeAlerts,
                logs_processed: riskScore?.logs_processed ?? totalAlerts,
                updated_at: riskScore?.updated_at ?? null
            }
        };
    } catch (error) {
        console.error("[JARVIS Context Error]: Failed to build live context", error);
        return null;
    }
}

/**
 * Extract Target Dates from Natural Language Queries
 * Supports: YYYY-MM-DD, Month DD YYYY, DD Month YYYY
 */
function extractDate(message) {
    if (!message || typeof message !== "string") return null;
    const text = message.trim().toLowerCase();

    // Standard ISO Format: YYYY-MM-DD
    const isoMatch = text.match(/\b(20\d{2})-(\d{1,2})-(\d{1,2})\b/);
    if (isoMatch) {
        return formatDate(Number(isoMatch[1]), Number(isoMatch[2]), Number(isoMatch[3]));
    }

    const months = {
        january: 1, february: 2, march: 3, april: 4, may: 5, june: 6,
        july: 7, august: 8, september: 9, october: 10, november: 11, december: 12
    };

    // Format: August 20, 2026 or August 20 2026
    const monthFirst = text.match(/\b(january|february|march|april|may|june|july|august|september|october|november|december)\s+(\d{1,2})(?:st|nd|rd|th)?(?:,)?\s+(20\d{2})\b/);
    if (monthFirst) {
        return formatDate(Number(monthFirst[3]), months[monthFirst[1]], Number(monthFirst[2]));
    }

    // Format: 20 August 2026 or 20th August 2026
    const dayFirst = text.match(/\b(\d{1,2})(?:st|nd|rd|th)?\s+(january|february|march|april|may|june|july|august|september|october|november|december)\s+(20\d{2})\b/);
    if (dayFirst) {
        return formatDate(Number(dayFirst[3]), months[dayFirst[2]], Number(dayFirst[1]));
    }

    return null;
}

function formatDate(year, month, day) {
    const date = new Date(Date.UTC(year, month - 1, day));
    if (
        date.getUTCFullYear() !== year ||
        date.getUTCMonth() !== month - 1 ||
        date.getUTCDate() !== day
    ) {
        return null;
    }
    return `${year}-${String(month).padStart(2, "0")}-${String(day).padStart(2, "0")}`;
}

/**
 * Sanitize & Prune Historical Context into a Compact Structure
 * Enforces slice limits to guarantee minimal token footprint and high speed.
 */
function buildCompactHistoricalContext(historical) {
    if (!historical) return null;

    const alerts = (historical.alerts || []).slice(0, 5).map((alert) => ({
        time: alert.timestamp || null,
        event_id: alert.event_id || null,
        title: alert.title || null,
        attack_type: alert.attack_type || null,
        attack_stage: alert.attack_stage || null,
        severity: alert.severity || null,
        risk_score: alert.risk_score ?? null,
        status: alert.status || null,
        target_asset: alert.target_asset?.hostname || null,
        source_ip: alert.source?.ip || null,
        ml_classification: alert.ml_analysis?.classification || null,
        ai_summary: alert.ai_analysis?.executive_summary || null
    }));

    const attackChains = (historical.attack_chains || []).slice(0, 3).map((chain) => ({
        target_asset_id: chain.target_asset_id || null,
        total_steps: chain.total_steps || 0,
        attack_path: (chain.attack_path || []).slice(0, 4).map((step) => ({
            time: step.detected_at || null,
            attack_type: step.attack_type || null,
            attack_stage: step.attack_stage || null,
            source: step.source?.hostname || step.source?.ip || null,
            destination: step.destination?.hostname || step.destination?.ip || null
        }))
    }));

    const audits = (historical.audits || []).slice(0, 3).map((audit) => ({
        created_at: audit.timestamp || null,
        audit_id: audit.audit_id || null,
        audit_name: audit.audit_name || null,
        status: audit.audit_status || null,
        overall_score: audit.overall_score ?? null,
        security_grade: audit.security_grade || null,
        security_posture: audit.security_posture || null,
        total_assets: audit.total_assets ?? null,
        assets_at_risk: audit.assets_at_risk ?? null,
        open_alerts: audit.open_alerts ?? null,
        critical_findings: audit.critical_findings ?? null,
        ai_summary: audit.ai_summary || null,
        recommendations: audit.recommendations || []
    }));

    const assets = (historical.assets || []).slice(0, 5).map((asset) => ({
        hostname: asset.hostname || null,
        ip: asset.ip_address || asset.ip || null,
        status: asset.status || null,
        department: asset.department || null
    }));

    return {
        date: historical.date,
        summary: historical.summary,
        alerts,
        attack_chains: attackChains,
        audits,
        assets
    };
}

/**
 * POST /api/chatbot
 */
router.post("/", async (req, res) => {
    const startedAt = Date.now();

    try {
        const { message, history = [] } = req.body;

        if (!message || typeof message !== "string" || !message.trim()) {
            return res.status(400).json({
                success: false,
                message: "A non-empty message string is required."
            });
        }

        const userMessage = message.trim();
        console.log(`[JARVIS] Processing Query: "${userMessage}"`);

        // 1. Fetch live system context
        const liveContext = await getLiveContext();

        // 2. Extract dates and fetch historical context if requested
        const historicalDate = extractDate(userMessage);
        let historicalContext = null;

        if (historicalDate) {
            console.log(`[JARVIS] Querying Historical Intelligence for: ${historicalDate}`);
            const historicalData = await getHistoricalIntelligence(historicalDate);
            historicalContext = buildCompactHistoricalContext(historicalData);
        }

        // 3. Assemble unified AI context
        const saomContext = {
            live_organization: liveContext,
            historical_intelligence: historicalContext
        };

        // 4. Send request to Gemini
        const result = await queryGemini({
            prompt: userMessage,
            history,
            saomContext
        });

        const responseTimeMs = Date.now() - startedAt;

        if (!result.success) {
            return res.status(503).json({
                success: false,
                message: result.message,
                model: result.model,
                historical_context_loaded: Boolean(historicalContext),
                response_time_ms: responseTimeMs
            });
        }

        return res.status(200).json({
            success: true,
            message: result.message,
            model: result.model,
            response_time_ms: responseTimeMs,
            context: {
                historical_date: historicalDate,
                historical_loaded: Boolean(historicalContext)
            }
        });

    } catch (error) {
        console.error("[JARVIS API Error]:", error);
        return res.status(500).json({
            success: false,
            message: "Internal server error processing JARVIS request.",
            error: error.message,
            response_time_ms: Date.now() - startedAt
        });
    }
});

module.exports = router;