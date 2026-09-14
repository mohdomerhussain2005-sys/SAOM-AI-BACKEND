const express = require("express");
const router = express.Router();

const Alert = require("../models/Alert");
const RiskScore = require("../models/RiskScore");
const { redisClient } = require("../config/redis");

/**
 * Versioned cache key prevents old cached responses
 * from hiding the newly added security score.
 */
const CACHE_KEY = "saom:stats:v2";
const CACHE_TTL = 30; // seconds

/**
 * Clamp a number between 0 and 100.
 */
function clampScore(value) {
    const number = Number(value);

    if (!Number.isFinite(number)) {
        return 0;
    }

    return Math.max(0, Math.min(100, Math.round(number)));
}

/**
 * GET DASHBOARD STATS
 * GET /api/stats
 */
router.get("/", async (req, res) => {
    try {
        /**
         * 1. Check Redis cache first
         */
        const cachedStats = await redisClient.get(CACHE_KEY);

        if (cachedStats) {
            console.log("📦 Stats served from Redis");

            return res.status(200).json({
                success: true,
                source: "redis",
                ...JSON.parse(cachedStats),
            });
        }

        /**
         * 2. Fetch alert counts and latest risk score
         * in parallel for better performance.
         */
        const [
            totalAlerts,
            criticalAlerts,
            highAlerts,
            mediumAlerts,
            lowAlerts,
            latestRiskScore,
        ] = await Promise.all([
            Alert.countDocuments(),

            Alert.countDocuments({
                severity: "Critical",
            }),

            Alert.countDocuments({
                severity: "High",
            }),

            Alert.countDocuments({
                severity: "Medium",
            }),

            Alert.countDocuments({
                severity: "Low",
            }),

            RiskScore.findOne()
                .sort({ updated_at: -1 })
                .lean(),
        ]);

        /**
         * 3. Read the latest risk score
         *
         * Your RiskScore model stores a "risk" score.
         * Therefore:
         *
         * securityScore = 100 - riskScore
         *
         * Example:
         * riskScore = 20
         * securityScore = 80
         */
        const riskScore = clampScore(latestRiskScore?.score ?? 0);

        const securityScore = clampScore(100 - riskScore);

        const stats = {
            totalAlerts,
            criticalAlerts,
            highAlerts,
            mediumAlerts,
            lowAlerts,

            // Risk-score information
            riskScore,
            securityScore,
            riskLevel: latestRiskScore?.level ?? "Low",

            // Additional dashboard information
            activeAlerts: latestRiskScore?.active_alerts ?? totalAlerts,
            logsProcessed: latestRiskScore?.logs_processed ?? 0,
            riskScoreUpdatedAt: latestRiskScore?.updated_at ?? null,
        };

        /**
         * 4. Store the complete response in Redis
         */
        await redisClient.setEx(
            CACHE_KEY,
            CACHE_TTL,
            JSON.stringify(stats)
        );

        console.log("💾 Stats stored in Redis");

        /**
         * 5. Return complete dashboard statistics
         */
        return res.status(200).json({
            success: true,
            source: "mongodb",
            ...stats,
        });
    } catch (error) {
        console.error("Stats Error:", error);

        return res.status(500).json({
            success: false,
            message: "Failed to fetch stats",
        });
    }
});

module.exports = router;