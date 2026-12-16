// Any action may be put to a human. Proposing runs nothing.
// Actions are listed because AgentCore gives a group ("Propose") no input to test.
permit (
  principal is AgentCore::IamEntity,
  action in [
    AgentCore::Action::"Propose___close_false_positive",
    AgentCore::Action::"Propose___isolate_instance_sg",
    AgentCore::Action::"Propose___stop_instance",
    AgentCore::Action::"Propose___revoke_iam_sessions",
    AgentCore::Action::"Propose___disable_access_key"
  ],
  resource == AgentCore::Gateway::"${GatewayArn}"
)
when { context.input.finding_targets.contains(context.input.target) };
