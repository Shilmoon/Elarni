import 'package:elarni/desktop_catalog.dart';

import 'live_domain.dart';

const _catalogOperations = {
  'subscriptionMerge',
  'subscriptionMove',
  'subscriptionSchedule',
  'settingsPlan',
  'sharingEligibility',
  'catalogMutation',
  'routePlan',
};

/// The shared code's answer to the operations the desktop catalog sends, null
/// for any other, so a test answers the rest itself.
CatalogMap? subscriptionDomain(String operation, CatalogMap payload) =>
    _catalogOperations.contains(operation) ? liveDomain(operation, payload) : null;
