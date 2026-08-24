const express = require("express");

const router = express.Router();

const {
  investigateAttack,
} = require("../services/attackInvestigationEngine");


// GET /api/investigation/asset/:assetId
router.get("/asset/:assetId", async (req, res) => {
  try {

    const { assetId } = req.params;

    const result =
      await investigateAttack(assetId);

    if (!result.success) {
      return res.status(404).json(result);
    }

    res.status(200).json(result);

  } catch (error) {

    console.error(
      "Investigation route error:",
      error
    );

    res.status(500).json({
      success: false,
      message: "Attack investigation failed",
      error: error.message,
    });
  }
});


module.exports = router;