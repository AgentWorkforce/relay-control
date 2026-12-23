const choices = [
  { provider: "dot", bindingId: "fictional-dot-chat", address: "dot@demo" },
  { provider: "dot", bindingId: "fictional-dot-second-chat", address: "dot-work@demo" },
  { provider: "grok-bot", bindingId: "fictional-grok-grant", address: "grok@demo" },
];

export function demoTransport(scenario = "available") {
  const snapshot = {
    userId: "fictional-customer", choices: structuredClone(choices), connections: [], requests: [], unavailable: [],
  };
  if (scenario === "linked") snapshot.connections = [
    { id: "00000000-0000-4000-8000-000000000001", provider: "dot" },
    { id: "00000000-0000-4000-8000-000000000002", provider: "grok-bot" },
  ];
  if (scenario === "new") snapshot.choices = [];
  if (scenario === "addressless") snapshot.choices = [{ ...choices[0], address: "dot" }];
  if (scenario === "unavailable") {
    snapshot.choices = [structuredClone(choices[1])];
    snapshot.unavailable = [
      { provider: "dot", bindingId: "fictional-dot-chat", error: "fictional-unavailable" },
      { provider: "grok-bot", bindingId: "fictional-grok-grant", error: "fictional-unavailable" },
    ];
  }
  if (scenario === "linked-unavailable") {
    snapshot.choices = [];
    snapshot.connections = [{ id: "00000000-0000-4000-8000-000000000001", provider: "dot" }];
  }
  return async (path, options) => {
    if (scenario === "outage") return Response.json({ error: "unavailable" }, { status: 503 });
    if (scenario === "expired") return Response.json({ error: "unauthorized" }, { status: 401 });
    if (path === "/v1/me" && options.method === "GET") return Response.json(snapshot);
    if (path === "/v1/me/connections" && options.method === "POST") {
      const choice = JSON.parse(options.body);
      if (!snapshot.choices.some(current => current.provider === choice.provider && current.bindingId === choice.bindingId &&
          current.address === choice.address)) return Response.json({ error: "not_found" }, { status: 404 });
      const connection = { id: crypto.randomUUID(), provider: choice.provider };
      snapshot.connections.push(connection);
      return Response.json(connection, { status: 201 });
    }
    if (path.startsWith("/v1/me/connections/") && options.method === "DELETE") {
      snapshot.connections = snapshot.connections.filter(connection => connection.id !== path.split("/").at(-1));
      return Response.json({ revoked: true });
    }
    return Response.json({ error: "not_found" }, { status: 404 });
  };
}
