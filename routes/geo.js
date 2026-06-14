const express = require("express");
const router = express.Router();

const Alert = require("../models/Alert");

/**
 * GET GEO THREATS
 * GET /api/geo-threats
 */
router.get("/", async (req, res) => {
    try {

        const threats = await Alert.find(
            {},
            {
                source_ip: 1,
                country: 1,
                city: 1,
                lat: 1,
                lng: 1,
                severity: 1,
                _id: 0
            }
        );

        res.status(200).json({
            success: true,
            count: threats.length,
            threats
        });

    } catch (error) {

        console.error(error);

        res.status(500).json({
            success: false,
            message: "Failed to fetch geo threats"
        });
    }
});

module.exports = router;