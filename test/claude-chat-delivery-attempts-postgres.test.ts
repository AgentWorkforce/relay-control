import test from "node:test";
import { verifyDeliveryAttempts, verifyDeliveryRebinding } from "./claude-chat-delivery-attempts.fixture.js";

const postgresUrl = process.env.TEST_DATABASE_URL;
test("PostgreSQL Claude delivery concurrent claims and restart never repeat an uncertain dispatch",
  { skip: !postgresUrl ? "TEST_DATABASE_URL is not set" : false }, t => verifyDeliveryAttempts(t, postgresUrl));
test("PostgreSQL Claude delivery receipts remain fenced across association generations",
  { skip: !postgresUrl ? "TEST_DATABASE_URL is not set" : false }, t => verifyDeliveryRebinding(t, postgresUrl));
