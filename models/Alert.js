// /*****************************************************************
//  * SAOM-AI
//  * models/Alert.js
//  *
//  * Threat Alert Schema
//  *****************************************************************/

// const mongoose = require("mongoose");

// const AlertSchema = new mongoose.Schema(
//   {
//     /**
//      * Alert Title
//      */
//     title: {
//       type: String,
//       required: true,
//     },

//     /**
//      * Alert Description
//      */
//     description: {
//       type: String,
//       required: true,
//     },

//     /**
//      * Attack Type
//      */
//     attack_type: {
//       type: String,
//       required: true,
//     },

//     /**
//      * Severity
//      */
//     severity: {
//       type: String,
//       enum: ["Low", "Medium", "High", "Critical"],
//       default: "Low",
//     },

//     /**
//      * Risk Score
//      */
//     risk_score: {
//       type: Number,
//       default: 0,
//     },

//     /**
//      * Source IP
//      */
//     source_ip: {
//       type: String,
//       required: true,
//     },

//     /**
//      * Asset Information
//      */
//     asset_id: {
//       type: mongoose.Schema.Types.ObjectId,
//       ref: "Asset",
//     },

//     hostname: {
//       type: String,
//     },

//     department: {
//       type: String,
//     },

//     owner: {
//       type: String,
//     },

//     /**
//      * Geo Location
//      */
//     country: {
//       type: String,
//       default: "Unknown",
//     },

//     city: {
//       type: String,
//       default: "Unknown",
//     },

//     lat: {
//       type: Number,
//       default: 0,
//     },

//     lng: {
//       type: Number,
//       default: 0,
//     },

//     /**
//      * AI Security Analysis
//      */
//     ai_analysis: {
//       executive_summary: {
//         type: String,
//       },

//       technical_analysis: {
//         type: String,
//       },

//       business_impact: {
//         type: String,
//       },

//       recommended_actions: [
//         {
//           type: String,
//         },
//       ],

//       priority: {
//         type: String,
//       },

//       estimated_recovery: {
//         type: String,
//       },

//       confidence: {
//         type: String,
//       },

//       analyst_note: {
//         type: String,
//       },

//       ai_verdict: {
//         type: String,
//       },
//     },
//     /**
//      * Machine Learning Detection Analysis
//      */
//     ml_analysis: {
//       classification: {
//         type: String,
//       },

//       classification_confidence: {
//         type: Number,
//         default: 0,
//       },

//       anomaly: {
//         type: Boolean,
//         default: false,
//       },

//       anomaly_score: {
//         type: Number,
//         default: 0,
//       },
//     },
//     /**
//      * Alert Status
//      */
//     status: {
//       type: String,
//       enum: ["Open", "Investigating", "Resolved"],
//       default: "Open",
//     },

//     /**
//      * Detection Time
//      */
//     detected_at: {
//       type: Date,
//       default: Date.now,
//     },
//   },
//   {
//     versionKey: false,
//   }
// );

// module.exports = mongoose.model("Alert", AlertSchema);
/*****************************************************************
 * SAOM-AI
 * models/Alert.js
 *
 * Threat Alert Schema
 *****************************************************************/

const mongoose = require("mongoose");

const AlertSchema = new mongoose.Schema(
  {
    /**
     * Alert Title
     */
    title: {
      type: String,
      required: true,
    },

    /**
     * Alert Description
     */
    description: {
      type: String,
      required: true,
    },

    /**
     * Attack Type
     */
    attack_type: {
      type: String,
      required: true,
    },

    /**
     * Severity
     */
    severity: {
      type: String,
      enum: ["Low", "Medium", "High", "Critical"],
      default: "Low",
    },

    /**
     * Risk Score
     */
    risk_score: {
      type: Number,
      default: 0,
    },

    /**
     * ------------------------------------------------------------
     * ATTACK PATH / SOURCE INFORMATION
     * ------------------------------------------------------------
     */

    source_ip: {
      type: String,
      required: true,
    },

    source_asset_id: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Asset",
      default: null,
    },

    source_hostname: {
      type: String,
      default: null,
    },

    /**
     * ------------------------------------------------------------
     * DESTINATION INFORMATION
     * ------------------------------------------------------------
     */

    destination_ip: {
      type: String,
      default: null,
    },

    destination_asset_id: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Asset",
      default: null,
    },

    destination_hostname: {
      type: String,
      default: null,
    },

    /**
     * ------------------------------------------------------------
     * ATTACK CHAIN INFORMATION
     * ------------------------------------------------------------
     */

    attack_stage: {
      type: String,
      enum: [
        "INITIAL_ACCESS",
        "EXECUTION",
        "PERSISTENCE",
        "PRIVILEGE_ESCALATION",
        "DISCOVERY",
        "LATERAL_MOVEMENT",
        "COLLECTION",
        "COMMAND_AND_CONTROL",
        "EXFILTRATION",
        "IMPACT",
        "UNKNOWN",
      ],
      default: "UNKNOWN",
    },

    event_id: {
      type: String,
      default: null,
    },

    /**
     * ------------------------------------------------------------
     * TARGET ASSET INFORMATION
     * ------------------------------------------------------------
     *
     * Kept for compatibility with the existing dashboard/API.
     */

    asset_id: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Asset",
    },

    hostname: {
      type: String,
    },

    department: {
      type: String,
    },

    owner: {
      type: String,
    },

    /**
     * ------------------------------------------------------------
     * GEO LOCATION
     * ------------------------------------------------------------
     */

    country: {
      type: String,
      default: "Unknown",
    },

    city: {
      type: String,
      default: "Unknown",
    },

    lat: {
      type: Number,
      default: 0,
    },

    lng: {
      type: Number,
      default: 0,
    },

    /**
     * ------------------------------------------------------------
     * AI SECURITY ANALYSIS
     * ------------------------------------------------------------
     */

    ai_analysis: {
      executive_summary: {
        type: String,
      },

      technical_analysis: {
        type: String,
      },

      business_impact: {
        type: String,
      },

      recommended_actions: [
        {
          type: String,
        },
      ],

      priority: {
        type: String,
      },

      estimated_recovery: {
        type: String,
      },

      confidence: {
        type: String,
      },

      analyst_note: {
        type: String,
      },

      ai_verdict: {
        type: String,
      },
    },

    /**
     * ------------------------------------------------------------
     * MACHINE LEARNING DETECTION ANALYSIS
     * ------------------------------------------------------------
     */

    ml_analysis: {
      classification: {
        type: String,
      },

      classification_confidence: {
        type: Number,
        default: 0,
      },

      anomaly: {
        type: Boolean,
        default: false,
      },

      anomaly_score: {
        type: Number,
        default: 0,
      },
    },

    /**
     * ------------------------------------------------------------
     * ALERT STATUS
     * ------------------------------------------------------------
     */

    status: {
      type: String,
      enum: ["Open", "Investigating", "Resolved"],
      default: "Open",
    },

    /**
     * ------------------------------------------------------------
     * DETECTION TIME
     * ------------------------------------------------------------
     */

    detected_at: {
      type: Date,
      default: Date.now,
    },
  },
  {
    versionKey: false,
  }
);

module.exports = mongoose.model("Alert", AlertSchema);