// Query.history - APPSYNC_JS 1.0.0 unit resolver over the Calculations table.
// Partition key is always the caller's Cognito sub (never an argument).
import { util } from '@aws-appsync/utils';

const DEFAULT_LIMIT = 20;
const MAX_LIMIT = 100;
// Sort keys are "{createdAt}#{txId}" with createdAt as ISO-8601 UTC with milliseconds,
// so a lexicographic comparison is only correct for UTC "Z" timestamps
// (the AWSDateTime scalar already guarantees the rest of the format).

export function request(ctx) {
  const sub = ctx.identity && ctx.identity.sub;
  // AppSync accepts access tokens too; only an ID token may read the history.
  const claims = ctx.identity && ctx.identity.claims;
  if (!sub || !claims || claims.token_use !== 'id') {
    util.unauthorized();
  }

  let limit = DEFAULT_LIMIT;
  if (ctx.args.limit !== null && ctx.args.limit !== undefined) {
    if (ctx.args.limit < 1) {
      util.error('limit must be at least 1', 'BadRequest');
    }
    limit = Math.min(ctx.args.limit, MAX_LIMIT);
  }

  let expression = 'userId = :userId';
  const values = { ':userId': sub };

  const since = ctx.args.since;
  if (since !== null && since !== undefined) {
    if (since.charAt(since.length - 1) !== 'Z') {
      util.error('since must be a UTC timestamp ending in Z', 'BadRequest');
    }
    // "2026-01-01T00:00:00Z" has no fraction: add one so it sorts like stored keys.
    const normalized = since.indexOf('.') === -1 ? since.replace('Z', '.000Z') : since;
    expression = 'userId = :userId AND sk > :since';
    values[':since'] = normalized;
  }

  return {
    operation: 'Query',
    query: {
      expression,
      expressionValues: util.dynamodb.toMapValues(values),
    },
    // APPSYNC_JS uses lowercase "scanIndexForward" (VTL used ScanIndexForward); verified by the e2e (newest first).
    scanIndexForward: false,
    limit,
    nextToken: ctx.args.nextToken,
  };
}

export function response(ctx) {
  if (ctx.error) {
    // Detail goes to the log only; the client gets a generic message.
    console.log(`history backend error: ${ctx.error.type}`);
    util.error('Internal error', 'InternalError');
  }
  const items = (ctx.result.items || []).map((item) => ({
    txId: item.txId,
    a: item.a,
    b: item.b,
    op: item.op,
    result: item.result === undefined ? null : item.result,
    status: item.status,
    errorCode: item.errorCode === undefined ? null : item.errorCode,
    source: item.source === undefined ? 'single' : item.source,
    batchId: item.batchId === undefined ? null : item.batchId,
    createdAt: item.createdAt,
  }));
  return { items, nextToken: ctx.result.nextToken };
}
