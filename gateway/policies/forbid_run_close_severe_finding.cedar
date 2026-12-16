// Severity 7 and above is never closed without a human.
forbid (
  principal is AgentCore::IamEntity,
  action == AgentCore::Action::"Run___close_false_positive",
  resource == AgentCore::Gateway::"${GatewayArn}"
)
when { context.input.severity >= 7 };
