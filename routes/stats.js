const express = require("express");
const router = express.Router();

const Alert = require("../models/Alert");
const { redisClient } = require("../config/redis");

const CACHE_KEY = "saom:stats";
const CACHE_TTL = 30; // seconds

/**
 * GET DASHBOARD STATS
 * GET /api/stats
 */
router.get("/", async (req, res) => {
    try {

        // 1. Check Redis first
        const cachedStats = await redisClient.get(CACHE_KEY);

        if (cachedStats) {
            console.log("📦 Stats served from Redis");

            return res.status(200).json({
                success: true,
                source: "redis",
                ...JSON.parse(cachedStats)
            });
        }

        // 2. Redis cache miss → query MongoDB
        console.log("🗄️ Stats fetched from MongoDB");

        const totalAlerts = await Alert.countDocuments();

        const criticalAlerts = await Alert.countDocuments({
            severity: "Critical"
        });

        const highAlerts = await Alert.countDocuments({
            severity: "High"
        });

        const mediumAlerts = await Alert.countDocuments({
            severity: "Medium"
        });

        const lowAlerts = await Alert.countDocuments({
            severity: "Low"
        });

        const stats = {
            totalAlerts,
            criticalAlerts,
            highAlerts,
            mediumAlerts,
            lowAlerts
        };

        // 3. Store result in Redis for 30 seconds
        await redisClient.setEx(
            CACHE_KEY,
            CACHE_TTL,
            JSON.stringify(stats)
        );

        console.log("💾 Stats stored in Redis");

        // 4. Send response
        res.status(200).json({
            success: true,
            source: "mongodb",
            ...stats
        });

    } catch (error) {

        console.error("Stats Error:", error);

        res.status(500).json({
            success: false,
            message: "Failed to fetch stats"
        });
    }
});

module.exports = router;