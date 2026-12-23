import type { McpEventInput } from "@relayfile/mcp-events";

// Fixed publisher scope, backed by real owned rows in the consumer fixture.
export const PUBLISHED_WORKSPACE = "rw_01234567";
export const PUBLISHED_CONNECTION = "11111111-1111-4111-8111-111111111111";
export const PUBLISHED_PAGE = "0123456789abcdef0123456789abcdef";
export const publishedInput = (eventType: string, payload: Record<string, unknown>): McpEventInput => ({
  workspaceId:PUBLISHED_WORKSPACE, connectionId:PUBLISHED_CONNECTION, deliveryId:"published-output-1",eventType,payload,
});
export const PUBLISHED_WORKFLOW_SHA = "0123456789abcdef0123456789abcdef01234567";
export const publishedWorkflowInput = (run: Record<string, unknown> = {}, top: Record<string, unknown> = {}): McpEventInput =>
  publishedInput("workflow_run.completed", {
    repository: { id: 42, full_name: "Acme/API" }, action: "completed",
    workflow: { id: 17, name: "Build", path: ".github/workflows/build.yml" },
    workflow_run: { id: 12345, workflow_id: 17, run_attempt: 1, run_number: 20,
      head_sha: PUBLISHED_WORKFLOW_SHA, head_branch: "review/fix", head_repository: { id: 43, full_name: "Contributor/API" },
      status: "completed", conclusion: "failure", event: "pull_request", updated_at: "2026-12-22T18:00:00Z",
      pull_requests: [], ...run }, ...top,
  });
export const PUBLISHED_EVENT_FIXTURES: {name:string; args:Record<string,unknown>; make:(text:unknown)=>McpEventInput}[] = [
 {name:"github.pull_request",args:{repo:"acme/api"},make:body=>publishedInput("pull_request.opened",{repository:{full_name:"acme/api"},action:"opened",pull_request:{number:1,title:"Change",body,html_url:"https://github.com/acme/api/pull/1"}})},
 {name:"github.issue",args:{repo:"acme/api"},make:body=>publishedInput("issues.opened",{repository:{full_name:"acme/api"},action:"opened",issue:{number:1,title:"Issue",body,labels:[],html_url:"https://github.com/acme/api/issues/1"}})},
 {name:"github.branch",args:{repo:"acme/api"},make:message=>publishedInput("push",{repository:{full_name:"acme/api"},ref:"refs/heads/topic",created:true,after:"abc",head_commit:{id:"abc",message,url:"https://github.com/acme/api/commit/abc"}})},
 {name:"github.workflow_run",args:{repo:"acme/api"},make:name=>publishedWorkflowInput({}, {workflow:{id:17,name,path:".github/workflows/build.yml"}})},
 {name:"slack.message.created",args:{channel:"C12345678"},make:text=>publishedInput("message.created",{channel:"C12345678",ts:"1700000000.000001",text})},
 {name:"notion.page.updated",args:{page:PUBLISHED_PAGE},make:content=>publishedInput("page.content_updated",{id:PUBLISHED_PAGE,title:"Plan",content,url:"https://notion.so/page",last_edited_time:"2026-12-01T00:00:00Z"})},
 {name:"linear.issue",args:{issue:"i"},make:description=>publishedInput("issue.update",{type:"Issue",action:"update",data:{id:"i",identifier:"ENG-1",title:"Issue",projectId:"p",description}})},
 {name:"linear.comment",args:{issue:"i"},make:body=>publishedInput("comment.create",{type:"Comment",action:"create",data:{id:"c",issueId:"i",issue:{id:"i",projectId:"p"},body}})},
 {name:"jira.issue",args:{issue:"i"},make:description=>publishedInput("issue.updated",{issue:{id:"i",key:"ENG-1",fields:{summary:"Issue",project:{id:"p"},description}}})},
 {name:"jira.comment",args:{issue:"i"},make:body=>publishedInput("comment.created",{comment:{id:"c",body},issue:{id:"i",fields:{project:{id:"p"}}}})},
 {name:"gitlab.merge_request",args:{project:"acme/api"},make:description=>publishedInput("merge_request.open",{object_kind:"merge_request",project:{path_with_namespace:"acme/api"},object_attributes:{iid:1,title:"Change",description,url:"https://gitlab.com/acme/api/-/merge_requests/1"}})},
];

/** Exercise only the installed package API; no sibling checkout/source imports. */
export async function publishedEnvelope(name: string, source: McpEventInput) {
  const { MCP_EVENT_REGISTRY } = await import("@relayfile/mcp-events");
  const entry = MCP_EVENT_REGISTRY.get(name);
  if (!entry) throw new Error(`Missing published event: ${name}`);
  const event = await entry.declaration.normalize(source);
  if (!event) throw new Error(`Published normalizer refused fixture: ${name}`);
  const projection = entry.projectFields(event.data, { ...event, recordRef: event.recordRef ?? {
    id: event.sourceId, path: `/${entry.providerId}/record`,
    ...(typeof event.data.url === "string" ? { url: event.data.url } : {}),
  } });
  const wire = { version: 2, catalogVersion: MCP_EVENT_REGISTRY.catalogVersion, name, provider: entry.providerId,
    workspaceId: source.workspaceId, providerAccountId: source.connectionId, sourceId: event.sourceId,
    occurredAt: event.occurredAt?.toISOString() ?? null, fields: projection.fields,
    summary: entry.declaration.summarize(event), detail: entry.declaration.detail(event), recordRef: projection.recordRef,
    ...(projection.truncated ? { truncated: true } : {}),
  };
  return { entry, event, wire };
}
