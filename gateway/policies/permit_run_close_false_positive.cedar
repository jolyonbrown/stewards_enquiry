// Closing a finding changes nothing in the account, so it needs no human.
permit (
  principal is AgentCore::IamEntity,
  action == AgentCore::Action::"Run___close_false_positive",
  resource == AgentCore::Gateway::"${GatewayArn}"
)
when { context.input.finding_targets.contains(context.input.target) };
