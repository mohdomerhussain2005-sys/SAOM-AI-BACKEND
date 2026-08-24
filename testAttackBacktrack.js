require("dotenv").config();

const mongoose = require("mongoose");

const connectDB = require("./config/db");
const Asset = require("./models/Asset");

const {
  backtrackAttack,
} = require("./services/attackBacktrackEngine");

async function testAttackBacktrack() {
  try {
    await connectDB();

    // Find the database server we want to investigate
    const targetAsset = await Asset.findOne({
      hostname: "VM-DB-01",
    });

    if (!targetAsset) {
      console.log("VM-DB-01 was not found.");
      return;
    }

    console.log("\n====================================");
    console.log("SAOM-AI ATTACK BACKTRACK TEST");
    console.log("====================================");

    console.log(
      `Target: ${targetAsset.hostname}`
    );

    console.log(
      `IP: ${targetAsset.ip_address}`
    );

    console.log("------------------------------------");

    const result = await backtrackAttack(
      targetAsset._id
    );

    console.log(
      JSON.stringify(result, null, 2)
    );

    console.log("====================================\n");

  } catch (error) {
    console.error(
      "Attack backtrack test failed:"
    );

    console.error(error);

  } finally {
    await mongoose.connection.close();
  }
}

testAttackBacktrack();