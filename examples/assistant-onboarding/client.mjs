const providers = new Set(["dot", "grok-bot"]);
const uuid = /^[a-f\d]{8}-[a-f\d]{4}-[a-f\d]{4}-[a-f\d]{4}-[a-f\d]{12}$/i;
const string = value => typeof value === "string" && value.length > 0 && value.length <= 512;

export const addressed = choice => /^[^@\s]+@[^@\s]+$/.test(choice.address);
export const sameChoice = (left, right) => left.provider === right.provider &&
  left.bindingId === right.bindingId && left.address === right.address;
export const selectableChoice = (snapshot, choice) => addressed(choice) &&
  snapshot.choices.some(current => sameChoice(current, choice)) &&
  !(snapshot.unavailable ?? []).some(current => current.provider === choice.provider && current.bindingId === choice.bindingId);

export function reconnectBlockReason(snapshot, provider) {
  if (snapshot.connections.filter(connection => connection.provider === provider).length > 1) {
    return "Reconnect is unavailable while multiple links for this assistant are active. This page cannot replace one independently. Use Disconnect only if you intend to remove a specific link.";
  }
  if (!snapshot.choices.some(choice => choice.provider === provider && selectableChoice(snapshot, choice))) {
    return "Reconnect needs an eligible account. Check setup and refresh before removing your current link to reconnect.";
  }
  return null;
}

export class ConnectionError extends Error {
  constructor(message, status = 0) { super(message); this.status = status; }
}

export function parseSnapshot(data) {
  if (!data || !string(data.userId) || !Array.isArray(data.choices) || !Array.isArray(data.connections) ||
      !data.choices.every(choice => choice && providers.has(choice.provider) && string(choice.bindingId) &&
        typeof choice.address === "string" && choice.address.length <= 512) ||
      !data.connections.every(connection => connection && uuid.test(connection.id) && providers.has(connection.provider)) ||
      data.unavailable !== undefined && (!Array.isArray(data.unavailable) || !data.unavailable.every(choice =>
        choice && providers.has(choice.provider) && string(choice.bindingId) && string(choice.error)))) {
    throw new ConnectionError("The connection service returned an unexpected response. Refresh before continuing.");
  }
  return {
    userId: data.userId,
    choices: data.choices.map(({ provider, bindingId, address }) => ({ provider, bindingId, address })),
    connections: data.connections.map(({ id, provider }) => ({ id, provider })),
    unavailable: (data.unavailable ?? []).map(({ provider, bindingId, error }) => ({ provider, bindingId, error })),
  };
}

export function ownerClient(token, transport = globalThis.fetch.bind(globalThis), timeoutMs = 15000) {
  if (!string(token) || /\s/.test(token)) throw new ConnectionError("Enter your owner session access code.");
  return authenticatedOwnerClient((path, options) => transport(path, {
    ...options, headers: { ...options.headers, Authorization: "Bearer " + token },
  }), timeoutMs);
}

export function authenticatedOwnerClient(transport, timeoutMs = 15000) {
  if (typeof transport !== "function") throw new ConnectionError("The host must provide an authenticated owner session.");
  async function request(path, method = "GET", body) {
    let response;
    try {
      response = await transport("/v1/me" + path, {
        method, headers: { "Content-Type": "application/json" },
        credentials: "omit", cache: "no-store", redirect: "error",
        signal: AbortSignal.timeout(timeoutMs),
        ...(body ? { body: JSON.stringify(body) } : {}),
      });
    } catch {
      throw new ConnectionError("The connection service could not be reached. Refresh to check the current state before trying again.");
    }
    if (!response.ok) {
      const messages = {
        400: "The connection details were rejected. Refresh and choose an account again.",
        401: "Your owner session has expired. Sign in again.",
        403: "This session cannot manage these connections. Sign in with the correct owner account.",
        404: "This account or owner route is unavailable. Refresh; ask your host to check access if this continues.",
        409: "The connection changed. Refresh before trying again.",
        429: "Too many requests. Wait a moment, then refresh.",
      };
      throw new ConnectionError(messages[response.status] ??
        "The service is temporarily unavailable. This does not mean your assistant was disconnected. Refresh to check.", response.status);
    }
    try { return await response.json(); }
    catch { throw new ConnectionError("The connection service returned an unreadable response. Refresh before continuing."); }
  }
  return {
    read: async () => parseSnapshot(await request("")),
    connect: choice => request("/connections", "POST", {
      provider: choice.provider, bindingId: choice.bindingId, address: choice.address,
    }),
    disconnect: id => {
      if (!uuid.test(id)) throw new ConnectionError("Choose a current connection before disconnecting.");
      return request("/connections/" + encodeURIComponent(id), "DELETE");
    },
  };
}

export class Onboarding {
  constructor(client, changed = () => {}) {
    this.client = client;
    this.changed = changed;
    this.state = { snapshot: null, busy: false, fresh: false, notice: "", error: "", signedOut: false, checkedAt: null };
    this.disposed = false;
  }

  dispose() { this.disposed = true; this.state.snapshot = null; }
  emit() { if (!this.disposed) this.changed(this.state); }

  async run(action) {
    if (this.state.busy || this.disposed || this.state.signedOut) return;
    this.state.busy = true;
    this.state.error = "";
    this.state.notice = "";
    this.emit();
    try { await action(); }
    catch (error) {
      if (this.disposed) return;
      this.state.fresh = false;
      this.state.error = error instanceof ConnectionError ? error.message : "Something went wrong. Refresh before continuing.";
      if (error.status === 401 || error.status === 403) {
        this.state.snapshot = null;
        this.state.signedOut = true;
      }
    } finally {
      this.state.busy = false;
      this.emit();
    }
  }

  async read() {
    this.state.fresh = false;
    const snapshot = await this.client.read();
    if (this.disposed) return;
    this.state.snapshot = snapshot;
    this.state.fresh = true;
    this.state.checkedAt = new Date();
  }

  refresh(verifyId) {
    return this.run(async () => {
      await this.read();
      if (this.disposed) return;
      this.state.notice = verifyId ? (this.state.snapshot.connections.some(connection => connection.id === verifyId)
        ? "Link found. Delivery and reply readiness are still unverified; no test message was sent."
        : "That link is no longer active. Choose an available account to reconnect.") : "Connection list refreshed.";
    });
  }

  connect(choice) {
    return this.run(async () => {
      if (!this.state.fresh || !this.state.snapshot || !selectableChoice(this.state.snapshot, choice)) {
        throw new ConnectionError("Refresh and choose an available account before connecting.");
      }
      if (this.state.snapshot.connections.some(connection => connection.provider === choice.provider)) {
        throw new ConnectionError("This assistant is already linked. Disconnect the existing link before connecting again.");
      }
      this.state.fresh = false;
      const created = await this.client.connect(choice);
      await this.read();
      this.state.notice = this.state.snapshot?.connections.some(connection => connection.id === created?.id && connection.provider === choice.provider)
        ? "Account linked. Delivery is unverified. You choose which replies to share."
        : "The connection request completed, but the link is no longer in the refreshed list. Check the current state before continuing.";
    });
  }

  disconnect(id, reconnect = false) {
    return this.run(async () => {
      if (reconnect) {
        await this.read();
        if (this.disposed) return;
      }
      if (!this.state.fresh || !this.state.snapshot?.connections.some(connection => connection.id === id)) {
        throw new ConnectionError("Refresh and choose a current connection before disconnecting.");
      }
      const provider = this.state.snapshot.connections.find(connection => connection.id === id).provider;
      const reason = reconnect && reconnectBlockReason(this.state.snapshot, provider);
      if (reason) throw new ConnectionError(reason);
      this.state.fresh = false;
      await this.client.disconnect(id);
      await this.read();
      const remaining = this.state.snapshot?.connections.some(connection => connection.provider === provider);
      this.state.notice = "Selected link disconnected. Its pending requests are cancelled; approved replies remain shared." +
        (remaining ? " Another link for this assistant remains active."
          : reconnect ? " Choose an available account below and confirm the new link." : "");
    });
  }
}
