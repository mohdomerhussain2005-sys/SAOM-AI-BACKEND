const express = require("express");
const router = express.Router();

const Alert = require("../models/Alert");

function clean(value) {
  if (
    value === null ||
    value === undefined ||
    value === ""
  ) {
    return null;
  }

  return String(value);
}

function getNodeType(node) {
  if (!node) return "Unknown";

  if (node.kind === "source") {
    return node.ip
      ? "Malicious IP"
      : "Threat Actor";
  }

  if (node.kind === "asset") {
    return "Compromised Endpoint";
  }

  if (node.kind === "execution") {
    return "Execution";
  }

  if (node.kind === "response") {
    return "Endpoint Isolation";
  }

  return "Security Event";
}

function getNodeId(prefix, value) {
  return `${prefix}:${clean(value)}`;
}

router.get("/", async (req, res) => {
  try {
    const alerts = await Alert.find({
      status: {
        $ne: "Resolved",
      },
    })
      .sort({
        detected_at: 1,
      })
      .limit(100)
      .lean();

    const nodes = new Map();
    const edges = [];

    function addNode({
      id,
      label,
      type,
      kind,
      metadata = {},
    }) {
      if (!id) return;

      if (!nodes.has(id)) {
        nodes.set(id, {
          id,
          label:
            label ||
            id,
          type,
          kind,
          metadata,
        });
      }
    }

    function addEdge(
      from,
      to,
      metadata = {}
    ) {
      if (!from || !to) return;

      const exists = edges.some(
        (edge) =>
          edge.from === from &&
          edge.to === to
      );

      if (!exists) {
        edges.push({
          from,
          to,
          metadata,
        });
      }
    }

    for (const alert of alerts) {
      const sourceIp =
        clean(alert.source_ip);

      const sourceAsset =
        clean(
          alert.source_asset_id
        );

      const sourceHostname =
        clean(
          alert.source_hostname
        );

      const destinationAsset =
        clean(
          alert.destination_asset_id ||
          alert.asset_id
        );

      const destinationHostname =
        clean(
          alert.destination_hostname ||
          alert.hostname
        );

      const attackType =
        clean(alert.attack_type) ||
        "Security Threat";

      const attackStage =
        clean(alert.attack_stage) ||
        "UNKNOWN";

      /*
       * SOURCE
       */

      const sourceId = sourceIp
        ? getNodeId(
            "ip",
            sourceIp
          )
        : getNodeId(
            "source",
            alert._id
          );

      addNode({
        id: sourceId,
        label:
          sourceIp ||
          sourceHostname ||
          "External Source",
        type: getNodeType({
          kind: "source",
          ip: sourceIp,
        }),
        kind: "source",
        metadata: {
          ip: sourceIp,
          hostname: sourceHostname,
          asset_id: sourceAsset,
        },
      });

      /*
       * SOURCE ASSET
       */

      let sourceAssetId = null;

      if (
        sourceAsset ||
        sourceHostname
      ) {
        sourceAssetId =
          getNodeId(
            "asset",
            sourceAsset ||
              sourceHostname
          );

        addNode({
          id: sourceAssetId,
          label:
            sourceHostname ||
            sourceAsset,
          type: "Compromised Endpoint",
          kind: "asset",
          metadata: {
            asset_id: sourceAsset,
            hostname:
              sourceHostname,
          },
        });

        addEdge(
          sourceId,
          sourceAssetId,
          {
            attack_type:
              attackType,
          }
        );
      }

      /*
       * DESTINATION ASSET
       */

      let destinationId = null;

      if (
        destinationAsset ||
        destinationHostname
      ) {
        destinationId =
          getNodeId(
            "asset",
            destinationAsset ||
              destinationHostname
          );

        addNode({
          id: destinationId,
          label:
            destinationHostname ||
            destinationAsset,
          type: "Compromised Endpoint",
          kind: "asset",
          metadata: {
            asset_id:
              destinationAsset,
            hostname:
              destinationHostname,
          },
        });

        if (
          sourceAssetId
        ) {
          addEdge(
            sourceAssetId,
            destinationId,
            {
              attack_type:
                attackType,
              attack_stage:
                attackStage,
            }
          );
        } else {
          addEdge(
            sourceId,
            destinationId,
            {
              attack_type:
                attackType,
              attack_stage:
                attackStage,
            }
          );
        }
      }

      /*
       * ATTACK / EXECUTION NODE
       */

      const attackId =
        getNodeId(
          "attack",
          alert.event_id ||
            alert._id
        );

      addNode({
        id: attackId,
        label: attackType,
        type:
          attackStage ===
          "EXECUTION"
            ? "Execution"
            : "Security Event",
        kind: "execution",
        metadata: {
          event_id:
            alert.event_id,
          attack_type:
            attackType,
          attack_stage:
            attackStage,
          severity:
            alert.severity,
          risk_score:
            alert.risk_score,
          detected_at:
            alert.detected_at,
        },
      });

      if (
        destinationId
      ) {
        addEdge(
          destinationId,
          attackId,
          {
            attack_stage:
              attackStage,
          }
        );
      } else {
        addEdge(
          sourceId,
          attackId,
          {
            attack_stage:
              attackStage,
          }
        );
      }
    }

    /*
     * RESPONSE NODES
     *
     * We only create these when
     * there is an affected asset.
     */

    for (const node of nodes.values()) {
      if (
        node.kind !== "asset"
      ) {
        continue;
      }

      const responseId =
        getNodeId(
          "response",
          node.id
        );

      addNode({
        id: responseId,
        label: "Response Action",
        type: "Endpoint Isolation",
        kind: "response",
        metadata: {
          target:
            node.label,
        },
      });

      addEdge(
        node.id,
        responseId,
        {
          action:
            "ISOLATE_ASSET",
        }
      );
    }

    return res.status(200).json({
      success: true,

      count: alerts.length,

      nodes: Array.from(
        nodes.values()
      ),

      edges,

      stats: {
        nodes:
          nodes.size,

        edges:
          edges.length,

        alerts:
          alerts.length,

        threat_nodes:
          Array.from(
            nodes.values()
          ).filter(
            (node) =>
              node.kind ===
              "source"
          ).length,

        affected_assets:
          Array.from(
            nodes.values()
          ).filter(
            (node) =>
              node.kind ===
              "asset"
          ).length,

        response_actions:
          Array.from(
            nodes.values()
          ).filter(
            (node) =>
              node.kind ===
              "response"
          ).length,
      },
    });
  } catch (error) {
    console.error(
      "[GRAPH] Failed to build attack graph:",
      error
    );

    return res.status(500).json({
      success: false,
      message:
        "Failed to build attack graph.",
    });
  }
});

module.exports = router;