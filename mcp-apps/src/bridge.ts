// Minimal MCP Apps view bridge (postMessage JSON-RPC, protocol 2026-01-26).
//
// Replaces the `App` class from @modelcontextprotocol/ext-apps, which pulls the
// MCP client SDK and all of zod into the bundle (~470 KB of the old 713 KB
// resource). The MCP Apps docs allow implementing the postMessage protocol
// directly; the Relay inbox app does the same. Only what this view uses is
// here: ui/initialize, tools/call, ui/update-model-context, host context
// updates, teardown and auto-resize.

export const PROTOCOL_VERSION = "2026-01-26";

type JsonRpcId = number | string;
type Message = {
  jsonrpc?: string;
  id?: JsonRpcId;
  method?: string;
  params?: Record<string, unknown>;
  result?: unknown;
  error?: { code?: unknown; message?: unknown; data?: unknown };
};

export type HostStyles = { variables?: Record<string, string | undefined> };
export type HostContext = { styles?: HostStyles; [key: string]: unknown };
export type HostCapabilities = {
  serverTools?: Record<string, unknown>;
  updateModelContext?: { text?: Record<string, unknown> };
  [key: string]: unknown;
};
export type CallToolResult = {
  isError?: boolean;
  content: { type: string; text?: string }[];
  structuredContent?: unknown;
};

/** A JSON-RPC failure. `code` -32001 is a request timeout, -32000 a closed connection. */
export class BridgeError extends Error {
  constructor(
    readonly code: number,
    message: string,
  ) {
    super(message);
    this.name = "BridgeError";
  }
}

/** Sets the host's CSS variables (`--color-*`, `--font-*`) on the document root. */
export function applyHostStyleVariables(
  variables: Record<string, string | undefined>,
  root: HTMLElement = document.documentElement,
): void {
  for (const [key, value] of Object.entries(variables))
    if (typeof value === "string" && key.startsWith("--"))
      root.style.setProperty(key, value);
}

export class AppBridge {
  private nextId = 1;
  private pending = new Map<
    JsonRpcId,
    { resolve(value: unknown): void; reject(error: Error): void }
  >();
  private connected = false;
  private closed = false;
  private hostCapabilities: HostCapabilities | undefined;
  private hostContext: HostContext | undefined;
  private stopResize: (() => void) | undefined;
  onhostcontextchanged: ((context: HostContext) => void) | undefined;
  /** Called once the host has torn the view down; the bridge is closed by then. */
  onteardown: (() => void) | undefined;

  constructor(
    private readonly appInfo: { name: string; version: string },
    private readonly host: Window = window.parent,
  ) {
    window.addEventListener("message", this.receive);
  }

  getHostCapabilities(): HostCapabilities | undefined {
    return this.hostCapabilities;
  }
  getHostContext(): HostContext | undefined {
    return this.hostContext;
  }

  async connect(timeout: number): Promise<void> {
    if (this.host === window)
      throw new BridgeError(-32000, "No MCP Apps host.");
    const result = await this.request(
      "ui/initialize",
      {
        protocolVersion: PROTOCOL_VERSION,
        appInfo: this.appInfo,
        appCapabilities: { availableDisplayModes: ["inline", "fullscreen"] },
      },
      timeout,
    );
    if (!result || typeof result !== "object")
      throw new Error("Host sent an invalid initialize result.");
    const init = result as {
      hostCapabilities?: HostCapabilities;
      hostContext?: HostContext;
    };
    this.hostCapabilities = init.hostCapabilities ?? {};
    this.hostContext = init.hostContext ?? {};
    this.notify("ui/notifications/initialized", {});
    this.connected = true;
    this.stopResize = this.observeSize();
  }

  async callServerTool(
    params: { name: string; arguments: Record<string, unknown> },
    timeout: number,
  ): Promise<CallToolResult> {
    this.requireConnection();
    const result = (await this.request("tools/call", params, timeout)) as
      | CallToolResult
      | undefined;
    if (!result || !Array.isArray(result.content))
      throw new Error("Host sent an invalid tool result.");
    return result;
  }

  async updateModelContext(
    params: { content: { type: "text"; text: string }[] },
    timeout: number,
  ): Promise<void> {
    this.requireConnection();
    await this.request("ui/update-model-context", params, timeout);
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.stopResize?.();
    window.removeEventListener("message", this.receive);
    for (const { reject } of this.pending.values())
      reject(new BridgeError(-32000, "Connection closed"));
    this.pending.clear();
  }

  private requireConnection() {
    if (!this.connected || this.closed)
      throw new Error("The host connection is not ready.");
  }

  private send(message: Record<string, unknown>) {
    this.host.postMessage({ jsonrpc: "2.0", ...message }, "*");
  }
  private notify(method: string, params: Record<string, unknown>) {
    this.send({ method, params });
  }

  private request(
    method: string,
    params: Record<string, unknown>,
    timeout: number,
  ): Promise<unknown> {
    if (this.closed)
      return Promise.reject(new BridgeError(-32000, "Connection closed"));
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new BridgeError(-32001, "Request timed out"));
      }, timeout);
      this.pending.set(id, {
        resolve: (value) => {
          clearTimeout(timer);
          resolve(value);
        },
        reject: (error) => {
          clearTimeout(timer);
          reject(error);
        },
      });
      this.send({ id, method, params });
    });
  }

  private receive = (event: MessageEvent) => {
    if (event.source !== this.host) return;
    const message = event.data as Message;
    if (!message || typeof message !== "object" || message.jsonrpc !== "2.0")
      return;
    if (message.method === undefined) {
      const waiter =
        message.id === undefined ? undefined : this.pending.get(message.id);
      if (!waiter || message.id === undefined) return;
      this.pending.delete(message.id);
      if (message.error)
        waiter.reject(
          new BridgeError(
            typeof message.error.code === "number"
              ? message.error.code
              : -32603,
            typeof message.error.message === "string"
              ? message.error.message
              : "The host rejected the request.",
          ),
        );
      else waiter.resolve(message.result);
      return;
    }
    if (message.id !== undefined) {
      // Host -> view requests: answer the ones a view must handle.
      if (message.method === "ping") this.send({ id: message.id, result: {} });
      else if (message.method === "ui/resource-teardown") {
        // Acknowledge, then stop: reject pending calls, refuse new ones, stop
        // resizing, and let the view disable its controls.
        this.send({ id: message.id, result: {} });
        this.close();
        this.onteardown?.();
      } else
        this.send({
          id: message.id,
          error: { code: -32601, message: "Method not found" },
        });
      return;
    }
    if (message.method === "ui/notifications/host-context-changed") {
      const update = (message.params ?? {}) as HostContext;
      this.hostContext = { ...this.hostContext, ...update };
      this.onhostcontextchanged?.(update);
    }
    // Tool input/result notifications carry no request provenance and cannot
    // change this view's scope, so they are ignored.
  };

  private observeSize(): () => void {
    let scheduled = false;
    let lastWidth = 0;
    let lastHeight = 0;
    const measure = () => {
      if (scheduled) return;
      scheduled = true;
      requestAnimationFrame(() => {
        scheduled = false;
        const root = document.documentElement;
        const previous = root.style.height;
        root.style.height = "max-content";
        const height = Math.ceil(root.getBoundingClientRect().height);
        root.style.height = previous;
        const width = Math.ceil(window.innerWidth);
        if (width === lastWidth && height === lastHeight) return;
        lastWidth = width;
        lastHeight = height;
        this.notify("ui/notifications/size-changed", { width, height });
      });
    };
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(document.documentElement);
    observer.observe(document.body);
    return () => observer.disconnect();
  }
}
