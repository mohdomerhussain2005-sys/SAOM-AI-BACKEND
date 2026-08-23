const authMiddleware = require("../middleware/authMiddleware");
const express = require("express");
const router = express.Router();
const { redisClient } = require("../config/redis");
const Alert = require("../models/Alert");
const { syncRiskScoreWithAlerts } = require("../services/riskScoreSync");

/**
 * GET ALL ALERTS
 * GET /api/alerts
 */
router.get("/", authMiddleware, async (req, res) => {
    try {

        const alerts = await Alert.find()
            .sort({ detected_at: -1 });

        res.status(200).json({
            success: true,
            count: alerts.length,
            alerts
        });

    } catch (error) {

        console.error(error);

        res.status(500).json({
            success: false,
            message: "Failed to fetch alerts"
        });

    }
});


/**
 * RESOLVE ALERT
 * PUT /api/alerts/:id/resolve
 */
router.put("/:id/resolve", async (req, res) => {
    try {

        const alert = await Alert.findById(req.params.id);

        if (!alert) {
            return res.status(404).json({
                success: false,
                message: "Alert not found"
            });
        }

        if (alert.status === "Resolved") {
            return res.status(400).json({
                success: false,
                message: "Alert already resolved"
            });
        }

        // Update alert status
        alert.status = "Resolved";
        await alert.save();

        // Recalculate RiskScore from live Alerts to avoid counter drift.
        const risk = await syncRiskScoreWithAlerts();

        // Invalidate dashboard stats cache
await redisClient.del("saom:stats");

console.log("🗑️ Stats cache invalidated");

        res.status(200).json({
            success: true,
            message: "Alert resolved successfully",
            alert,
            risk
        });

    } catch (error) {

        console.error(error);

        res.status(500).json({
            success: false,
            message: "Failed to resolve alert"
        });

    }
});
/**
 * UPDATE ALERT ASSET CONTEXT
 * PUT /api/alerts/:id/asset
 */
router.put("/:id/asset", async (req, res) => {
    try {
        const { asset_id, hostname, department, owner } = req.body;

        const alert = await Alert.findById(req.params.id);

        if (!alert) {
            return res.status(404).json({
                success: false,
                message: "Alert not found"
            });
        }

        alert.asset_id = asset_id;
        alert.hostname = hostname;
        alert.department = department;
        alert.owner = owner;

        await alert.save();

        res.status(200).json({
            success: true,
            message: "Alert asset context updated successfully",
            alert
        });

    } catch (error) {
        console.error(error);

        res.status(500).json({
            success: false,
            message: "Failed to update alert asset context"
        });
    }
});
module.exports = router;
