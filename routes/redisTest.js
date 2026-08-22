const express = require("express");
const router = express.Router();

const { redisClient } = require("../config/redis");

router.get("/test", async (req, res) => {
    try {
        await redisClient.set("saom:test", "Redis is working");

        const value = await redisClient.get("saom:test");

        await redisClient.del("saom:test");

        res.status(200).json({
            success: true,
            message: "Redis is working correctly",
            value,
        });
    } catch (error) {
        console.error("Redis Test Error:", error);

        res.status(500).json({
            success: false,
            message: "Redis test failed",
            error: error.message,
        });
    }
});

module.exports = router;