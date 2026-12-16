// Channel namespace "ops" - APPSYNC_JS event handlers of the AppSync Events API.
// Publishing is IAM only: onPublish refuses every Cognito identity and forwards events unchanged.
// Subscribing is Cognito only: an ID token (not an access token), a member of the "ops" group,
// on a channel inside the "ops" namespace. Anything missing is a refusal (fail closed).
// This file is copied inline into the ops nested template (CodeHandlers); CI checks both copies
// are identical. It holds no identifiers.
import { util } from '@aws-appsync/utils';

const NAMESPACE = '/ops';
const GROUP = 'ops';

export function onPublish(ctx) {
  const identity = ctx.identity;
  // IAM callers carry userArn; Cognito callers carry claims. Only a pure IAM identity may publish.
  if (!identity || identity.claims || typeof identity.userArn !== 'string' || !identity.userArn) {
    util.unauthorized();
  }
  return ctx.events;
}

export function onSubscribe(ctx) {
  const identity = ctx.identity;
  const claims = identity && identity.claims;
  if (!claims || claims.token_use !== 'id') {
    util.unauthorized();
  }
  // groups is absent when the token has no cognito:groups claim.
  const groups = identity.groups;
  if (!Array.isArray(groups) || !groups.includes(GROUP)) {
    util.unauthorized();
  }
  const path = ctx.info && ctx.info.channel && ctx.info.channel.path;
  if (typeof path !== 'string' || !(path === NAMESPACE || path.startsWith(NAMESPACE + '/'))) {
    util.unauthorized();
  }
}
