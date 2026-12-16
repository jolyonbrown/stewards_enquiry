// Cutting off a production workload's sessions needs a human.
forbid (
  principal is AgentCore::IamEntity,
  action == AgentCore::Action::"Run___revoke_iam_sessions",
  resource == AgentCore::Gateway::"${GatewayArn}"
)
when { context.input.environment == "production" };
