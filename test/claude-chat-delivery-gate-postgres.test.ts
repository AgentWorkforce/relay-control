import test from "node:test";
import { verifyGateDelivery } from "./claude-chat-delivery-gate.fixture.js";

const postgresUrl = process.env.TEST_DATABASE_URL;
test("PostgreSQL independent workers renew expired Claude credentials without lock upgrades", {
  skip: !postgresUrl ? "TEST_DATABASE_URL is not set" : false, timeout: 60_000,
}, t => verifyGateDelivery(t, postgresUrl));
