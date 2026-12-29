import { z } from "zod";
import { issue, issueId, renderComment, sha256, type Aggregate, type LinearIssue } from "./linear-contract.js";

export class LinearPluginError extends Error {
  constructor(readonly status: number, readonly code: string) { super(code); }
}
const upstream = () => new LinearPluginError(502, "linear_upstream_unavailable");
const endpoint = "https://api.linear.app/graphql";
const issueFields = "id identifier title team { id } updatedAt";
const providerIssue = z.object({
  id: issueId, identifier: issue.shape.key, title: issue.shape.title,
  team: z.object({ id: issueId }), updatedAt: z.iso.datetime({ offset: true }),
});
export type ProviderIssue = z.infer<typeof providerIssue>;
export const wireIssue = ({ id, identifier, title }: ProviderIssue): LinearIssue => ({ id, key: identifier, title });
const response = z.object({
  errors: z.array(z.unknown()).optional(),
  data: z.unknown().optional(),
});
const missingIssue = z.object({
  message: z.literal("Entity not found: Issue"),
  path: z.tuple([z.literal("issue")]).optional(),
  extensions: z.object({
    code: z.enum(["ENTITY_NOT_FOUND", "INVALID_INPUT", "INPUT_ERROR"]).optional(),
    type: z.enum(["invalid input", "entity not found"]).optional(),
  }).optional(),
});
function confirmedMissingIssue(wrapped: z.infer<typeof response>): boolean {
  return wrapped.data === null && wrapped.errors?.length === 1 && missingIssue.safeParse(wrapped.errors[0]).success;
}
const pageInfo = z.object({ hasNextPage: z.boolean(), endCursor: z.string().max(1024).nullable() });
const issueQuery = z.object({ issues: z.object({ nodes: z.array(providerIssue).max(100), pageInfo }) });
const attachmentsQuery = z.object({
  attachmentsForURL: z.object({ nodes: z.array(z.object({ issue: providerIssue.nullable() })).max(10), pageInfo }),
});
const identityQuery = z.object({ viewer: z.object({ id: issueId, organization: z.object({ id: issueId }) }) });
const foundComment = z.object({ id: issueId, body: z.string().max(20_000), user: z.object({ id: issueId }).nullable() });
const commentQuery = z.object({ issue: z.object({
  id: issueId, comments: z.object({ nodes: z.array(foundComment).max(1), pageInfo }),
}) });
const mutationPayload = z.object({ success: z.literal(true) });
const commentCreated = mutationPayload.extend({ comment: z.object({ id: issueId, issue: z.object({ id: issueId }) }) });

// Control-only proof ties a recovered Linear mutation to its durable reservation.
const custodyMarker = (token: string) => `\n\nAgent Relay reference: ${token}`;

export function linearProvider(token: string, fetcher: typeof fetch = globalThis.fetch) {
  async function query<T>(
    operation: string, variables: Record<string, unknown>, shape: z.ZodType<T>, absent?: () => T,
  ): Promise<T> {
    try {
      const result = await fetcher(endpoint, {
        method: "POST", redirect: "error", signal: AbortSignal.timeout(6_000),
        headers: { "Content-Type": "application/json", Authorization: token },
        body: JSON.stringify({ query: operation, variables }),
      });
      if (result.status === 429) throw new LinearPluginError(503, "linear_rate_limited");
      if (!result.ok) throw upstream();
      const wrapped = response.parse(await result.json());
      if (wrapped.errors?.length) {
        if (absent && confirmedMissingIssue(wrapped)) return absent();
        throw upstream();
      }
      return shape.parse(wrapped.data);
    } catch (error) {
      if (error instanceof LinearPluginError) throw error;
      throw upstream();
    }
  }

  async function identity() {
    return (await query("query PluginViewer { viewer { id organization { id } } }", {}, identityQuery)).viewer;
  }

  return {
    identity,
    async page(teams: string[], cursor: string | null) {
      const { issues } = await query(`query PluginList($teams:[ID!]!, $after:String) {
        issues(first:100, after:$after, filter:{team:{id:{in:$teams}}}) {
          nodes { ${issueFields} } pageInfo { hasNextPage endCursor }
        }
      }`, { teams, after: cursor }, issueQuery);
      if (issues.pageInfo.hasNextPage && !issues.pageInfo.endCursor) throw upstream();
      return {
        issues: issues.nodes.filter((record) => teams.includes(record.team.id)),
        cursor: issues.pageInfo.hasNextPage ? issues.pageInfo.endCursor : null,
      };
    },
    async lookup(teams: string[], selector: { key: string } | { pullRequest: string }) {
      if ("key" in selector) {
        const { issues } = await query(`query PluginIssue($teams:[ID!]!, $key:ID!) {
          issues(first:1, filter:{id:{eq:$key},team:{id:{in:$teams}}}) {
            nodes { ${issueFields} } pageInfo { hasNextPage endCursor }
          }
        }`, { teams, key: selector.key }, issueQuery);
        return issues.nodes.filter((record) => teams.includes(record.team.id));
      }
      const { attachmentsForURL } = await query(`query PluginPullRequest($url:String!) {
        attachmentsForURL(url:$url, first:10) {
          nodes { issue { ${issueFields} } } pageInfo { hasNextPage endCursor }
        }
      }`, { url: selector.pullRequest }, attachmentsQuery);
      if (attachmentsForURL.pageInfo.hasNextPage) return [];
      return attachmentsForURL.nodes.flatMap(({ issue: record }) => record && teams.includes(record.team.id) ? [record] : []);
    },
    async lookupId(teams: string[], id: string) {
      const { issues } = await query(`query PluginIssueId($teams:[ID!]!, $id:ID!) {
        issues(first:1, filter:{id:{eq:$id},team:{id:{in:$teams}}}) {
          nodes { ${issueFields} } pageInfo { hasNextPage endCursor }
        }
      }`, { teams, id }, issueQuery);
      return issues.nodes.find((record) => record.id === id && teams.includes(record.team.id));
    },
    async find(issue: string, id: string, actor: string, organization: string, custodyToken?: string) {
      const result = await query<z.infer<typeof commentQuery> | undefined>(`query PluginFindComment($issue:String!,$id:ID!) {
        issue(id:$issue) { id comments(first:1, filter:{id:{eq:$id}}) {
          nodes { id body user { id } } pageInfo { hasNextPage endCursor }
        } }
      }`, { issue, id }, commentQuery, () => undefined);
      if (!result) {
        // Reconfirm the credential before accepting an issue-level absence.
        const viewer = await identity();
        if (viewer.id !== actor || viewer.organization.id !== organization) throw upstream();
        return { present: false } as const;
      }
      if (result.issue.id !== issue || result.issue.comments.pageInfo.hasNextPage) throw upstream();
      const found = result.issue.comments.nodes[0];
      if (!found) return { present: false } as const;
      if (found.id !== id || found.user?.id !== actor) throw new LinearPluginError(409, "linear_comment_custody");
      const marker = custodyToken ? custodyMarker(custodyToken) : "";
      if (!found.body.endsWith(marker)) throw new LinearPluginError(409, "linear_comment_custody");
      const body = marker ? found.body.slice(0, -marker.length) : found.body;
      return { present: true, digest: sha256(body), body } as const;
    },
    async create(issue: string, id: string, aggregate: Aggregate, custodyToken: string) {
      const { commentCreate } = await query(`mutation PluginCreateComment($input:CommentCreateInput!) {
        commentCreate(input:$input) { success comment { id issue { id } } }
      }`, { input: { issueId: issue, id, body: renderComment(aggregate) + custodyMarker(custodyToken), doNotSubscribeToIssue: true } },
      z.object({ commentCreate: commentCreated }));
      if (commentCreate.comment.id !== id || commentCreate.comment.issue.id !== issue) throw upstream();
    },
    async update(issue: string, id: string, body: string, custodyToken: string) {
      const { commentUpdate } = await query(`mutation PluginUpdateComment($id:String!,$input:CommentUpdateInput!) {
        commentUpdate(id:$id,input:$input) { success comment { id issue { id } } }
      }`, { id, input: { body: body + custodyMarker(custodyToken) } }, z.object({ commentUpdate: commentCreated }));
      if (commentUpdate.comment.id !== id || commentUpdate.comment.issue.id !== issue) throw upstream();
    },
  };
}
export type LinearProvider = ReturnType<typeof linearProvider>;
