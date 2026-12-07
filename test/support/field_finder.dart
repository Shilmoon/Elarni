import 'package:elarni/elarni_widgets.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

/// The [TextField] inside the [ElarniField] labelled [label].
Finder fieldLabeled(String label) => find.descendant(
  of: find.widgetWithText(ElarniField, label),
  matching: find.byType(TextField),
);
