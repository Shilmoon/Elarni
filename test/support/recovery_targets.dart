import 'package:elarni/tunnel_channel.dart' show AutomationTarget;

const defaultRecoveryPrimaryTarget = AutomationTarget(
  id: 'target1', url: 'https://www.gstatic.com/generate_204', expectedStatus: 204, expectedBody: '',
);
const defaultRecoverySecondTarget = AutomationTarget(
  id: 'target2', url: 'https://cp.cloudflare.com/generate_204', expectedStatus: 204, expectedBody: '',
);
