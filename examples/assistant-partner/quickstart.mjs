// Connect one customer, ask a question, wait for their decision, then follow up in the same thread.
import { randomUUID } from "node:crypto";
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { relayAssistants } from "./relay-assistants.mjs";
import { scenarios } from "./scenarios.mjs";

export async function quickstart({ relay, userId, scenario, say = console.log, poll = {}, minutes = 30 }) {
  const customer = relay.user(userId);
  let [connection] = await customer.connections();
  if (!connection) {
    const setup = await customer.startConnect();
    say(`Open this as the customer and connect an assistant:\n${setup.url}`);
    let status;
    do {
      await new Promise(resolve => setTimeout(resolve, poll.minMs ?? 2_000));
      status = await customer.connectStatus(setup.id);
    } while (status.status === "pending");
    if (status.status !== "connected") throw new Error("The setup link expired. Run this again.");
    connection = { id: status.connectionId };
  }
  const results = [];
  for (const text of [scenario.first, scenario.next]) {
    // In a real backend, store this object before sending it. After a crash, send the same object again.
    const question = { text, idempotencyKey: randomUUID(), expiresAt: new Date(Date.now() + minutes * 60_000).toISOString() };
    const asked = results[0] ? await customer.followUp(results[0].threadId, question) : await customer.ask(connection.id, question);
    say(`Asked: ${text}\nWaiting for the customer to decide...`);
    const settled = await customer.settled(asked.id, poll);
    say(settled.status === "answered" ? `Answer: ${settled.answer.text}` : `No answer (${settled.status}).`);
    results.push(settled);
    if (settled.status !== "answered") break;
  }
  return results;
}

if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { RELAY_URL, RELAY_ASSISTANT_KEY, CUSTOMER_ORG = "demo", CUSTOMER_ID = "maya" } = process.env;
  const scenario = scenarios[process.argv[2] ?? "scheduling"];
  if (!RELAY_URL || !RELAY_ASSISTANT_KEY || !scenario) {
    console.error(`Set RELAY_URL and RELAY_ASSISTANT_KEY, then run: node quickstart.mjs [${Object.keys(scenarios).join("|")}]`);
    process.exit(1);
  }
  await quickstart({ relay: relayAssistants({ baseUrl: RELAY_URL, apiKey: RELAY_ASSISTANT_KEY, organizationId: CUSTOMER_ORG }), userId: CUSTOMER_ID, scenario });
}
