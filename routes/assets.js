const express = require("express");
const router = express.Router();

const Asset = require("../models/Asset");

/**
 * GET ALL ASSETS
 */
router.get("/", async (req, res) => {
  try {
    const assets = await Asset.find();

    res.status(200).json({
      success: true,
      count: assets.length,
      assets,
    });
  } catch (error) {
    console.error(error);

    res.status(500).json({
      success: false,
      message: "Failed to fetch assets",
    });
  }
});

/**
 * CREATE NEW ASSET
 */
router.post("/", async (req, res) => {
  try {
    const asset = await Asset.create(req.body);

    res.status(201).json({
      success: true,
      asset,
    });
  } catch (error) {
    console.error(error);

    // Duplicate hostname
    if (error.code === 11000) {
      return res.status(409).json({
        success: false,
        message: "Asset with this hostname already exists",
      });
    }

    // Validation errors
    if (error.name === "ValidationError") {
      return res.status(400).json({
        success: false,
        message: "Invalid asset data",
        errors: Object.values(error.errors).map((err) => err.message),
      });
    }

    // Other server/database errors
    res.status(500).json({
      success: false,
      message: "Failed to create asset",
    });
  }
});

module.exports = router;