// Revoking sessions is quick to undo: the user signs in again.
permit (
  principal is AgentCore::IamEntity,
  action == AgentCore::Action::"Run___revoke_iam_sessions",
  resource == AgentCore::Gateway::"${GatewayArn}"
)
when { context.input.finding_targets.contains(context.input.target) };
