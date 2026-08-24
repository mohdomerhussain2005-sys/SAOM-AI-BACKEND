require("dotenv").config();

const mongoose = require("mongoose");

const connectDB = require("./config/db");
const Asset = require("./models/Asset");

const {
  investigateAttack,
} = require("./services/attackInvestigationEngine");


async function testAttackInvestigation() {

  try {

    // --------------------------------------------------
    // 1. Connect to MongoDB
    // --------------------------------------------------

    await connectDB();


    // --------------------------------------------------
    // 2. Find the target asset
    // --------------------------------------------------

    const targetAsset = await Asset.findOne({
      hostname: "VM-DB-01",
    });


    if (!targetAsset) {

      console.log(
        "VM-DB-01 was not found."
      );

      return;
    }


    console.log("\n====================================");
    console.log("SAOM-AI ATTACK INVESTIGATION TEST");
    console.log("====================================");


    console.log(
      `Target: ${targetAsset.hostname}`
    );


    console.log(
      `IP: ${targetAsset.ip_address}`
    );


    console.log("------------------------------------");


    // --------------------------------------------------
    // 3. Run combined investigation
    // --------------------------------------------------

    const result =
      await investigateAttack(
        targetAsset._id
      );


    // --------------------------------------------------
    // 4. Display result
    // --------------------------------------------------

    console.log(
      JSON.stringify(
        result,
        null,
        2
      )
    );


    console.log("====================================\n");


  } catch (error) {

    console.error(
      "Attack investigation test failed:"
    );

    console.error(error);


  } finally {

    await mongoose.connection.close();

  }
}


testAttackInvestigation();