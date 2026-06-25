/*****************************************************************
 * Asset Model
 * Represents a company device or machine
 *****************************************************************/

const mongoose = require("mongoose");

const AssetSchema = new mongoose.Schema(
  {
    hostname: {
      type: String,
      required: true,
      unique: true,
    },

    ip_address: {
      type: String,
      required: true,
    },

    operating_system: {
      type: String,
      required: true,
    },

    department: {
      type: String,
      required: true,
    },

    owner: {
      type: String,
      required: true,
    },

    status: {
      type: String,
      enum: ["Online", "Offline", "Compromised"],
      default: "Online",
    },

    risk_level: {
      type: String,
      enum: ["Low", "Medium", "High", "Critical"],
      default: "Low",
    },

    last_scan: {
      type: Date,
      default: Date.now,
    },
  },
  {
    versionKey: false,
  }
);

module.exports = mongoose.model("Asset", AssetSchema);