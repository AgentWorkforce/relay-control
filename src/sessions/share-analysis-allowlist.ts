/** Generated from the closed SessionShareAnalysisResult contract. */
export const SHARE_ANALYSIS_ALLOWLIST = {
  "schemaVersion": true,
  "analysisVersion": true,
  "analysis": {
    "schemaVersion": true,
    "title": true,
    "description": true,
    "source": true,
    "sessionId": true,
    "analyzedAt": true,
    "analyzerVersion": true,
    "evidence": {
      "capability": true,
      "discoveryState": true,
      "indexedThroughMs": true,
      "rootEventCount": true,
      "eventCount": true,
      "toolCallCount": true,
      "fileEditCount": true,
      "unlinkedDelegationCount": true,
      "treeTruncated": true,
      "references": [
        {
          "id": true,
          "kind": true,
          "at": true,
          "summary": true,
          "detail": true,
          "truncated": true,
          "isError": true,
          "toolCallId": true
        }
      ],
      "coverage": {
        "byKind": [
          {
            "kind": true,
            "available": true,
            "included": true,
            "truncated": true
          }
        ],
        "metricsOmitted": {
          "models": true,
          "tools": true,
          "filesChanged": true,
          "interactionPeriods": true
        },
        "metricsShortened": true,
        "treeTruncated": true,
        "unlinkedDelegationCount": true,
        "hydrationStatus": true,
        "diagnosticCount": true,
        "indexedThroughMs": true
      }
    },
    "metrics": {
      "models": [
        true
      ],
      "usage": {
        "observed": true,
        "inputTokens": true,
        "outputTokens": true,
        "cachedInputTokens": true,
        "totalTokens": true,
        "costUSD": true
      },
      "tools": [
        {
          "name": true,
          "count": true,
          "errorCount": true,
          "targets": [
            true
          ]
        }
      ],
      "filesChanged": [
        {
          "path": true,
          "editCount": true,
          "linesAdded": true,
          "linesRemoved": true,
          "userModified": true
        }
      ],
      "interactionPeriods": [
        {
          "startedAt": true,
          "endedAt": true,
          "durationMs": true,
          "triggerEvidenceId": true
        }
      ],
      "longestInteractionPeriodMs": true
    },
    "understanding": {
      "description": {
        "text": true,
        "evidenceIds": [
          true
        ],
        "confidence": true,
        "basis": true
      },
      "intents": [
        {
          "text": true,
          "evidenceIds": [
            true
          ],
          "confidence": true,
          "basis": true
        }
      ],
      "constraints": [
        {
          "text": true,
          "evidenceIds": [
            true
          ],
          "confidence": true,
          "basis": true
        }
      ],
      "outcome": {
        "text": true,
        "evidenceIds": [
          true
        ],
        "confidence": true,
        "basis": true
      },
      "outcomes": [
        {
          "id": true,
          "intent": {
            "text": true,
            "evidenceIds": [
              true
            ],
            "confidence": true,
            "basis": true
          },
          "status": true,
          "assessment": {
            "text": true,
            "evidenceIds": [
              true
            ],
            "confidence": true,
            "basis": true
          },
          "changes": [
            {
              "text": true,
              "evidenceIds": [
                true
              ],
              "confidence": true,
              "basis": true
            }
          ],
          "verification": {
            "value": true,
            "explanation": true,
            "evidenceIds": [
              true
            ],
            "confidence": true,
            "basis": true
          },
          "remaining": [
            {
              "text": true,
              "evidenceIds": [
                true
              ],
              "confidence": true,
              "basis": true
            }
          ],
          "contradictions": [
            {
              "text": true,
              "evidenceIds": [
                true
              ],
              "confidence": true,
              "basis": true
            }
          ],
          "supersededBy": true
        }
      ],
      "codeChangeAssessment": {
        "text": true,
        "evidenceIds": [
          true
        ],
        "confidence": true,
        "basis": true
      },
      "decisions": [
        {
          "text": true,
          "evidenceIds": [
            true
          ],
          "confidence": true,
          "basis": true
        }
      ],
      "testing": [
        {
          "text": true,
          "evidenceIds": [
            true
          ],
          "confidence": true,
          "basis": true
        }
      ],
      "risks": [
        {
          "text": true,
          "evidenceIds": [
            true
          ],
          "confidence": true,
          "basis": true
        }
      ],
      "blockers": [
        {
          "text": true,
          "evidenceIds": [
            true
          ],
          "confidence": true,
          "basis": true
        }
      ],
      "skillsUsed": [
        {
          "text": true,
          "evidenceIds": [
            true
          ],
          "confidence": true,
          "basis": true
        }
      ],
      "state": {
        "value": true,
        "explanation": true,
        "evidenceIds": [
          true
        ],
        "confidence": true,
        "basis": true
      },
      "sessionType": {
        "value": true,
        "explanation": true,
        "evidenceIds": [
          true
        ],
        "confidence": true,
        "basis": true
      }
    }
  },
  "durationMs": true
} as const;
