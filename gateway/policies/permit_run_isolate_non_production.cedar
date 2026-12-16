// An instance that is not production may be isolated straight away.
permit (
  principal is AgentCore::IamEntity,
  action == AgentCore::Action::"Run___isolate_instance_sg",
  resource == AgentCore::Gateway::"${GatewayArn}"
)
when {
  context.input.environment == "non_production" &&
  context.input.finding_targets.contains(context.input.target)
};
