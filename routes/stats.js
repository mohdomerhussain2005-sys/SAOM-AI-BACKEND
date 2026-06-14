const express = require("express");
const router = express.Router();

const Alert = require("../models/Alert");

/**
 * GET DASHBOARD STATS
 * GET /api/stats
 */
router.get("/", async (req, res) => {
    try {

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

        res.status(200).json({
            success: true,
            totalAlerts,
            criticalAlerts,
            highAlerts,
            mediumAlerts,
            lowAlerts
        });

    } catch (error) {

        console.error(error);

        res.status(500).json({
            success: false,
            message: "Failed to fetch stats"
        });
    }
});

module.exports = router;