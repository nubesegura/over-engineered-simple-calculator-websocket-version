# One line per change of a `terragrunt show -json` plan: actions, address and type, nothing else. A line starting with
# BLOCKED stops the run. A deployment may not delete, replace or forget, except the two replacements of the design and
# the temporary entries of allowed-changes.txt ($allow) for this unit ($unit). A destroy ($destroy) may only delete.
def permanent: [
  "functions replace module.core_layer.aws_lambda_layer_version.this",
  "api replace module.websocket_api.aws_apigatewayv2_deployment.this"
];
# Never allowed by a temporary entry: the data, the key and the APIs.
def never: [
  "aws_dynamodb_table", "aws_kms_key", "aws_appsync_graphql_api", "aws_appsync_api", "aws_apigatewayv2_api"
];
def entries:
  $allow | split("\n") | map(rtrimstr("\r") | select(. != "" and (startswith("#") | not)))
  | map(if test("^[a-z-]+ (replace|delete|forget) [^ ].*$") then . else error("bad entry in the allow-list") end);
def kind($a):
  if ($a | index("forget")) != null then "forget"
  elif ($a | index("delete")) == null then null
  elif ($a | index("create")) != null then "replace"
  else "delete" end;

if (.format_version | type) != "string" then error("not a plan") else . end
| entries as $entries
| (.resource_changes // [])[]
| .change.actions as $a
| select($a != ["no-op"] and $a != ["read"])
| kind($a) as $kind
| .type as $type
| "\($unit) \($kind) \(.address)" as $key
| (if $destroy then $a != ["delete"]
   elif $kind == null then false
   elif (permanent | index([$key])) != null then false
   else (never | index([$type])) != null or ($entries | index([$key])) == null
   end) as $blocked
| (if $blocked then "BLOCKED " else "" end) + "\($a | join("+")) \(.address) \(.type)"
