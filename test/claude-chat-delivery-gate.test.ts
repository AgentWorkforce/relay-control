import test from "node:test";
import { verifyGateDelivery } from "./claude-chat-delivery-gate.fixture.js";

test("Claude delivery uses gate policy and persists success before an acknowledgement outage", { timeout: 30_000 }, t => verifyGateDelivery(t));
