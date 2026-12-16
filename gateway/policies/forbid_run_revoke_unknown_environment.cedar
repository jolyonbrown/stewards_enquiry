// The example amendment. Deployed as LOG_ONLY: evaluated, not enforced.
// GuardDuty does not say whether an IAM user matters to production.
forbid (
  principal is AgentCore::IamEntity,
  action == AgentCore::Action::"Run___revoke_iam_sessions",
  resource == AgentCore::Gateway::"${GatewayArn}"
)
when { context.input.environment == "unknown" };
