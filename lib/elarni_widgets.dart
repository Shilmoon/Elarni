import 'dart:async';

import 'package:flutter/cupertino.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';

import 'elarni_palette.dart';
import 'tunnel_channel.dart';
import 'strings.dart';

export 'elarni_palette.dart';

ThemeData elarniTheme({
  required Brightness brightness,
  required PaletteAccent accent,
  required bool windows,
  bool linux = false,
}) {
  final dark = brightness == Brightness.dark;
  final surface = ElarniPalette.page.of(brightness);
  final secondary = ElarniPalette.secondary.of(brightness);
  final border = ElarniPalette.border.of(brightness);
  final scheme =
      ColorScheme.fromSeed(
        seedColor: accent.light,
        brightness: brightness,
        surface: surface,
      ).copyWith(
        primary: accent.tint(brightness),
        onPrimary: ElarniPalette.onTint.of(brightness),
        onSurface: ElarniPalette.text.of(brightness),
        onSurfaceVariant: secondary,
        outline: border,
        outlineVariant: border,
        surfaceContainerLow: ElarniPalette.raised.of(brightness),
        surfaceContainerHighest: ElarniPalette.field.of(brightness),
        error: ElarniPalette.danger.of(brightness),
        onError: ElarniPalette.dangerBackground.of(brightness),
        errorContainer: ElarniPalette.dangerBackground.of(brightness),
        onErrorContainer: ElarniPalette.danger.of(brightness),
      );
  final disabled = scheme.onSurface.withValues(
    alpha: ElarniPalette.disabledOpacity,
  );
  final shape = RoundedRectangleBorder(borderRadius: BorderRadius.circular(8));
  OutlineInputBorder fieldBorder(Color color, [double width = 1]) =>
      OutlineInputBorder(
        borderRadius: BorderRadius.circular(8),
        borderSide: BorderSide(color: color, width: width),
      );
  final base = ThemeData(
    useMaterial3: true,
    platform: linux
        ? TargetPlatform.linux
        : windows
        ? TargetPlatform.windows
        : TargetPlatform.macOS,
    fontFamily: linux
        ? 'sans'
        : windows
        ? 'Segoe UI'
        : '.AppleSystemUIFont',
    colorScheme: scheme,
    scaffoldBackgroundColor: surface,
    disabledColor: disabled,
    // Action icons are grey, as IconButton draws them: PopupMenuButton and
    // plain icons would take Flutter's black otherwise.
    iconTheme: IconThemeData(color: secondary),
    visualDensity: VisualDensity.standard,
  );
  final titleLarge = base.textTheme.titleLarge?.copyWith(
    fontSize: 20,
    fontWeight: FontWeight.w600,
    color: scheme.onSurface,
  );
  return base.copyWith(
    textTheme: base.textTheme.copyWith(
      bodyLarge: base.textTheme.bodyLarge?.copyWith(fontSize: 15),
      bodyMedium: base.textTheme.bodyMedium?.copyWith(fontSize: 14),
      titleMedium: base.textTheme.titleMedium?.copyWith(
        fontSize: 16,
        fontWeight: FontWeight.w500,
      ),
      titleLarge: titleLarge,
    ),
    appBarTheme: AppBarTheme(
      backgroundColor: scheme.surfaceContainerLow,
      surfaceTintColor: Colors.transparent,
      centerTitle: false,
    ),
    dividerTheme: DividerThemeData(color: border, thickness: 1, space: 1),
    cardTheme: CardThemeData(
      color: surface,
      elevation: 0,
      margin: EdgeInsets.zero,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(10),
        side: BorderSide(color: border),
      ),
    ),
    filledButtonTheme: FilledButtonThemeData(
      style: FilledButton.styleFrom(
        minimumSize: const Size(44, 40),
        padding: const EdgeInsets.symmetric(horizontal: 16),
        shape: shape,
        textStyle: base.textTheme.labelLarge?.copyWith(
          fontSize: 14,
          fontWeight: FontWeight.w500,
        ),
      ),
    ),
    outlinedButtonTheme: OutlinedButtonThemeData(
      style: OutlinedButton.styleFrom(
        minimumSize: const Size(44, 40),
        padding: const EdgeInsets.symmetric(horizontal: 16),
        shape: shape,
        foregroundColor: scheme.onSurface,
        backgroundColor: scheme.surfaceContainerLow,
        side: BorderSide(color: border),
        textStyle: base.textTheme.labelLarge?.copyWith(
          fontSize: 14,
          fontWeight: FontWeight.w500,
        ),
      ),
    ),
    textButtonTheme: TextButtonThemeData(
      style: TextButton.styleFrom(
        minimumSize: const Size(44, 40),
        shape: shape,
        textStyle: base.textTheme.labelLarge?.copyWith(
          fontSize: 14,
          fontWeight: FontWeight.w500,
        ),
      ),
    ),
    iconButtonTheme: IconButtonThemeData(
      style: IconButton.styleFrom(
        foregroundColor: scheme.onSurfaceVariant,
        disabledForegroundColor: disabled,
        minimumSize: const Size(40, 40),
        iconSize: 21,
        shape: shape,
      ).copyWith(
        iconColor: WidgetStateProperty.resolveWith(
          (states) => states.contains(WidgetState.disabled)
              ? disabled
              : scheme.onSurfaceVariant,
        ),
      ),
    ),
    inputDecorationTheme: InputDecorationTheme(
      filled: true,
      fillColor: scheme.surfaceContainerLow,
      isDense: true,
      contentPadding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8.5),
      prefixIconConstraints: const BoxConstraints(minWidth: 40, minHeight: 40),
      suffixIconConstraints: const BoxConstraints(minWidth: 40, minHeight: 40),
      hintStyle: TextStyle(color: secondary, fontSize: 14),
      labelStyle: TextStyle(color: secondary),
      border: fieldBorder(border),
      enabledBorder: fieldBorder(border),
      disabledBorder: fieldBorder(border),
      focusedBorder: fieldBorder(scheme.primary, 2),
      errorBorder: fieldBorder(scheme.error),
      focusedErrorBorder: fieldBorder(scheme.error, 2),
    ),
    listTileTheme: ListTileThemeData(
      iconColor: secondary,
      minVerticalPadding: 12,
      subtitleTextStyle: base.textTheme.bodyMedium?.copyWith(
        color: secondary,
        height: 1.4,
      ),
    ),
    expansionTileTheme: const ExpansionTileThemeData(
      shape: Border(),
      collapsedShape: Border(),
      tilePadding: EdgeInsets.symmetric(horizontal: 20, vertical: 4),
    ),
    dialogTheme: DialogThemeData(
      backgroundColor: surface,
      surfaceTintColor: Colors.transparent,
      titleTextStyle: titleLarge,
      constraints: const BoxConstraints(
        minWidth: 280,
        maxWidth: elarniDialogMaxWidth,
      ),
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(14)),
    ),
    menuTheme: MenuThemeData(
      style: MenuStyle(
        backgroundColor: WidgetStatePropertyAll(surface),
        surfaceTintColor: const WidgetStatePropertyAll(Colors.transparent),
        side: WidgetStatePropertyAll(BorderSide(color: border)),
        elevation: const WidgetStatePropertyAll(2),
        shape: WidgetStatePropertyAll(
          RoundedRectangleBorder(borderRadius: BorderRadius.circular(8)),
        ),
      ),
    ),
    popupMenuTheme: PopupMenuThemeData(
      iconColor: secondary,
      color: surface,
      surfaceTintColor: Colors.transparent,
      elevation: 2,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(8),
        side: BorderSide(color: border),
      ),
    ),
    progressIndicatorTheme: ProgressIndicatorThemeData(
      color: scheme.primary,
      linearTrackColor: scheme.surfaceContainerHighest,
      borderRadius: BorderRadius.circular(8),
    ),
    tooltipTheme: TooltipThemeData(
      padding: const EdgeInsets.symmetric(horizontal: 11, vertical: 9),
      textStyle: TextStyle(fontSize: 12.5, color: scheme.onSurface),
      decoration: BoxDecoration(
        color: dark ? scheme.surfaceContainerHighest : scheme.surface,
        borderRadius: BorderRadius.circular(8),
        border: Border.all(color: scheme.outlineVariant),
        boxShadow: [
          BoxShadow(
            color: ElarniPalette.shadow
                .of(brightness)
                .withValues(alpha: dark ? .35 : .12),
            blurRadius: 12,
            offset: const Offset(0, 4),
          ),
        ],
      ),
    ),
  );
}

/// Fill and foreground for selected segments, sidebar items, and menu choices.
({Color fill, Color foreground}) elarniSelectedColors(BuildContext context) {
  final theme = Theme.of(context);
  final scheme = theme.colorScheme;
  final dark = theme.brightness == Brightness.dark;
  return (
    fill: scheme.primary.withValues(alpha: dark ? .24 : .14),
    foreground: dark ? scheme.onSurface : scheme.primary,
  );
}

/// Page and dialog titles: 20 / w600, onSurface.
TextStyle elarniTitleStyle(BuildContext context) => TextStyle(
  fontSize: 20,
  fontWeight: FontWeight.w600,
  color: Theme.of(context).colorScheme.onSurface,
);

/// Card, step, panel and settings section headings: 15 / w600, onSurface.
TextStyle elarniSectionStyle(BuildContext context) => TextStyle(
  fontSize: 15,
  fontWeight: FontWeight.w600,
  color: Theme.of(context).colorScheme.onSurface,
);

/// Group and sub-list headings: 12.5 / w600, onSurfaceVariant.
TextStyle elarniGroupStyle(BuildContext context) => TextStyle(
  fontSize: 12.5,
  fontWeight: FontWeight.w600,
  color: Theme.of(context).colorScheme.onSurfaceVariant,
);

/// Shared monospace style for JSON, logs, route tables, links, and rule details.
const elarniMonoStyle = TextStyle(
  fontFamily: 'monospace',
  fontFamilyFallback: ['Menlo', 'Consolas', 'DejaVu Sans Mono'],
);

/// Vertical gap between a field or selector label and its control.
const double elarniFieldLabelGap = 4;

/// The widest a desktop page's list grows, centred in a wider pane.
const double elarniPageMaxWidth = 920;

/// The widest a dialog grows for its text.
const double elarniDialogMaxWidth = 480;

/// Shared label text style above desktop fields and selectors: 13, onSurfaceVariant.
TextStyle elarniFieldLabelStyle(BuildContext context) => TextStyle(
  fontSize: 13,
  color: Theme.of(context).colorScheme.onSurfaceVariant,
);

enum DesktopPage { home, subscriptions, routing, settings }

/// Compact button sizing for buttons placed inline inside a text or list row.
ButtonStyle elarniCompactButton(BuildContext context) => const ButtonStyle(
  minimumSize: WidgetStatePropertyAll(Size(0, 28)),
  padding: WidgetStatePropertyAll(EdgeInsets.symmetric(horizontal: 8)),
  tapTargetSize: MaterialTapTargetSize.shrinkWrap,
  visualDensity: VisualDensity.compact,
);

/// Red filled confirmation button for actions that delete, hide, remove, reset,
/// or lower protection.
class ElarniDangerButton extends StatelessWidget {
  const ElarniDangerButton({
    required this.onPressed,
    required this.child,
    super.key,
  });

  final VoidCallback? onPressed;
  final Widget child;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return FilledButton(
      style: FilledButton.styleFrom(
        backgroundColor: scheme.error,
        foregroundColor: scheme.onError,
      ),
      onPressed: onPressed,
      child: child,
    );
  }
}

/// A text field with its label above it rather than floating inside the box.
class ElarniField extends StatelessWidget {
  const ElarniField({
    required this.label,
    required this.child,
    this.semanticLabel,
    super.key,
  });

  final String label;

  /// What a screen reader says when the visible label alone is ambiguous.
  final String? semanticLabel;
  final Widget child;

  @override
  Widget build(BuildContext context) => Column(
    mainAxisSize: MainAxisSize.min,
    crossAxisAlignment: CrossAxisAlignment.stretch,
    children: [
      ExcludeSemantics(
        child: Text(label, style: elarniFieldLabelStyle(context)),
      ),
      const SizedBox(height: elarniFieldLabelGap),
      Semantics(label: semanticLabel ?? label, child: child),
    ],
  );
}

/// Shared desktop single-choice control. Values stay owned by the caller so a
/// failed save or refreshed profile is immediately reflected in the menu.
class ElarniSelect<T> extends StatefulWidget {
  const ElarniSelect({
    required this.value,
    required this.items,
    required this.onChanged,
    this.headings = const {},
    this.label,
    this.hint,
    this.selectedChild,
    this.isExpanded = false,
    this.borderColor,
    super.key,
  });

  final T? value;
  final List<DropdownMenuItem<T>> items;
  final ValueChanged<T?>? onChanged;

  /// Non-selectable group headings inserted before the item at each index.
  final Map<int, String> headings;
  final String? label;
  final Widget? hint;

  /// Shown in the closed control in place of the chosen item's child.
  final Widget? selectedChild;
  final bool isExpanded;

  /// The closed control's border in place of the outline colour, such as
  /// for a value that is not saved yet.
  final Color? borderColor;

  @override
  State<ElarniSelect<T>> createState() => _ElarniSelectState<T>();
}

class _ElarniSelectState<T> extends State<ElarniSelect<T>> {
  final _controller = MenuController();
  final _focus = FocusNode();
  final _anchorKey = GlobalKey();
  final _menuStorage = PageStorageBucket();
  static const double _menuPadding = 5;
  static const double _maxMenuHeight = 9 * 40 + _menuPadding * 2;
  double _menuWidth = 210;

  bool get _enabled =>
      widget.onChanged != null && widget.items.any((item) => item.enabled);

  void _open() {
    if (!_enabled) return;
    // Measure after layout; LayoutBuilder prevents AlertDialog from measuring
    // its intrinsic height. The popup must match the actual constrained button.
    final box = _anchorKey.currentContext!.findRenderObject()! as RenderBox;
    setState(() => _menuWidth = box.size.width);
    _controller.open();
  }

  @override
  void didUpdateWidget(covariant ElarniSelect<T> oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (!_enabled && _controller.isOpen) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted && !_enabled) _controller.close();
      });
    }
  }

  @override
  void dispose() {
    _focus.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final selectedColors = elarniSelectedColors(context);
    final selected = widget.items
        .where((item) => item.value == widget.value)
        .firstOrNull;
    final firstEnabled = widget.items.where((item) => item.enabled).firstOrNull;
    final textStyle = theme.textTheme.bodyMedium!.copyWith(
      fontSize: 14,
      fontWeight: FontWeight.w400,
    );
    final control = SizedBox(
      key: _anchorKey,
      width: widget.isExpanded ? double.infinity : 210,
      // Menu scroll offsets must not share an ExpansionTile's stored bool.
      child: PageStorage(
        bucket: _menuStorage,
        child: MenuAnchor(
          controller: _controller,
          childFocusNode: _focus,
          crossAxisUnconstrained: false,
          alignmentOffset: const Offset(0, 5),
          style: MenuStyle(
            alignment: AlignmentDirectional.bottomStart,
            // The width is fixed by min and max; a fixed height would
            // stretch a short menu to the maximum.
            minimumSize: WidgetStatePropertyAll(Size(_menuWidth, 0)),
            maximumSize: WidgetStatePropertyAll(
              Size(_menuWidth, _maxMenuHeight),
            ),
            padding: const WidgetStatePropertyAll(EdgeInsets.all(_menuPadding)),
            shadowColor: WidgetStatePropertyAll(
              ElarniPalette.shadow
                  .of(Theme.of(context).brightness)
                  .withValues(alpha: .3),
            ),
          ),
          menuChildren: [
            for (final (index, item) in widget.items.indexed) ...[
              if (widget.headings[index] case final heading?) ...[
                if (index > 0) const Divider(height: 9),
                ExcludeFocus(
                  child: Padding(
                    padding: const EdgeInsets.fromLTRB(12, 6, 8, 4),
                    child: Semantics(
                      header: true,
                      child: Text(heading, style: elarniGroupStyle(context)),
                    ),
                  ),
                ),
              ],
              Semantics(
                selected: item == selected,
                child: MenuItemButton(
                  autofocus: item == (selected ?? firstEnabled),
                  onPressed: !_enabled || !item.enabled
                      ? null
                      : () {
                          _focus.requestFocus();
                          widget.onChanged?.call(item.value);
                        },
                  style: ButtonStyle(
                    minimumSize: const WidgetStatePropertyAll(Size(0, 40)),
                    padding: const WidgetStatePropertyAll(EdgeInsets.all(8)),
                    tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                    textStyle: WidgetStatePropertyAll(textStyle),
                    foregroundColor: WidgetStateProperty.resolveWith(
                      (states) => states.contains(WidgetState.disabled)
                          ? theme.disabledColor
                          : scheme.onSurface,
                    ),
                    backgroundColor: WidgetStatePropertyAll(
                      item == selected
                          ? selectedColors.fill
                          : Colors.transparent,
                    ),
                    shape: WidgetStatePropertyAll(
                      RoundedRectangleBorder(
                        borderRadius: BorderRadius.circular(6),
                      ),
                    ),
                  ),
                  child: Row(
                    children: [
                      SizedBox(
                        width: 16,
                        child: item == selected
                            ? ExcludeSemantics(
                                child: Icon(
                                  CupertinoIcons.check_mark,
                                  size: 16,
                                  color: scheme.primary,
                                ),
                              )
                            : null,
                      ),
                      const SizedBox(width: 9),
                      Expanded(child: item.child),
                    ],
                  ),
                ),
              ),
            ],
          ],
          builder: (context, controller, child) => CallbackShortcuts(
            bindings: {
              const SingleActivator(LogicalKeyboardKey.arrowDown): _open,
              const SingleActivator(LogicalKeyboardKey.arrowUp): _open,
            },
            child: Semantics(
              label: widget.label,
              expanded: controller.isOpen,
              child: OutlinedButton(
                focusNode: _focus,
                onPressed: !_enabled
                    ? null
                    : () => controller.isOpen ? controller.close() : _open(),
                style: OutlinedButton.styleFrom(
                  minimumSize: const Size(0, 40),
                  padding: const EdgeInsets.symmetric(
                    horizontal: 12,
                    vertical: 8,
                  ),
                  tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                  textStyle: textStyle,
                  side: BorderSide(color: widget.borderColor ?? scheme.outline),
                ),
                child: Row(
                  children: [
                    Expanded(
                      child: selected == null
                          ? widget.hint ?? Text(l10n.select)
                          : widget.selectedChild ?? selected.child,
                    ),
                    const SizedBox(width: 12),
                    Icon(
                      CupertinoIcons.chevron_up_chevron_down,
                      size: 15,
                      color: _enabled
                          ? scheme.onSurfaceVariant
                          : theme.disabledColor,
                    ),
                  ],
                ),
              ),
            ),
          ),
        ),
      ),
    );
    if (widget.label == null) return control;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      mainAxisSize: MainAxisSize.min,
      children: [
        Text(widget.label!, style: elarniFieldLabelStyle(context)),
        const SizedBox(height: elarniFieldLabelGap),
        control,
      ],
    );
  }
}

/// A setting row gives long labels and scaled text room above the selector.
class ElarniSelectTile extends StatelessWidget {
  const ElarniSelectTile({
    required this.title,
    required this.trailing,
    this.subtitle,
    this.contentPadding,
    this.onTap,
    super.key,
  });

  final Widget title;
  final Widget trailing;
  final Widget? subtitle;
  final EdgeInsetsGeometry? contentPadding;
  final VoidCallback? onTap;

  @override
  Widget build(BuildContext context) => LayoutBuilder(
    builder: (context, constraints) {
      if (constraints.maxWidth >= 440 &&
          MediaQuery.textScalerOf(context).scale(1) < 1.5) {
        return ListTile(
          onTap: onTap,
          contentPadding: contentPadding,
          title: title,
          subtitle: subtitle,
          trailing: trailing,
        );
      }
      return InkWell(
        onTap: onTap,
        child: Padding(
          padding:
              (contentPadding ?? const EdgeInsets.symmetric(horizontal: 16))
                  .add(const EdgeInsets.symmetric(vertical: 12)),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              title,
              if (subtitle != null) ...[const SizedBox(height: 4), subtitle!],
              const SizedBox(height: 10),
              trailing,
            ],
          ),
        ),
      );
    },
  );
}

/// A row of choices with one chosen, such as Block | Direct | Proxy: a tap on
/// another chooses it. Each choice's key is [keyPrefix]:its value's name.
class SegmentSwitch<T> extends StatelessWidget {
  const SegmentSwitch({
    super.key,
    required this.segments,
    required this.selected,
    required this.onSelected,
    required this.keyPrefix,
    this.disabled = const <Never>{},
    this.reselect = false,
  });

  final List<({T value, String label})> segments;
  final T selected;
  final ValueChanged<T> onSelected;
  final String keyPrefix;
  final Set<T> disabled;
  final bool reselect;

  static String _name(Object? value) => value is Enum ? value.name : '$value';

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final dark = theme.brightness == Brightness.dark;
    final selectedColors = elarniSelectedColors(context);
    final radius = BorderRadius.circular(8);
    Widget segmentButton(({T value, String label}) segment) {
      final isSelected = segment.value == selected;
      final isDisabled = disabled.contains(segment.value);
      return Semantics(
        button: true,
        selected: isSelected,
        enabled: !isDisabled,
        child: Material(
          color: isSelected ? selectedColors.fill : Colors.transparent,
          child: InkWell(
            key: ValueKey('$keyPrefix:${_name(segment.value)}'),
            onTap: isDisabled || (isSelected && !reselect)
                ? null
                : () => onSelected(segment.value),
            child: Container(
              height: 32,
              padding: const EdgeInsets.symmetric(horizontal: 12),
              alignment: Alignment.center,
              child: Text(
                segment.label,
                style: TextStyle(
                  fontSize: 13,
                  fontWeight: isSelected ? FontWeight.w600 : FontWeight.normal,
                  color: isDisabled
                      ? theme.disabledColor
                      : isSelected
                      ? selectedColors.foreground
                      : dark
                      ? scheme.onSurfaceVariant
                      : scheme.onSurface,
                ),
              ),
            ),
          ),
        ),
      );
    }

    return Container(
      decoration: BoxDecoration(
        border: Border.all(color: scheme.outlineVariant),
        borderRadius: radius,
      ),
      child: ClipRRect(
        borderRadius: radius,
        child: SingleChildScrollView(
          scrollDirection: Axis.horizontal,
          child: Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              for (final (index, segment) in segments.indexed) ...[
                if (index > 0)
                  Container(width: 1, height: 32, color: scheme.outlineVariant),
                segmentButton(segment),
              ],
            ],
          ),
        ),
      ),
    );
  }
}

/// Compact radio row for use inside a [RadioGroup].
class ElarniRadioTile<T> extends StatelessWidget {
  const ElarniRadioTile({
    required this.value,
    required this.title,
    this.subtitle,
    this.enabled = true,
    this.toggleable = false,
    super.key,
  });

  final T value;
  final String title;
  final String? subtitle;
  final bool enabled;

  /// Reports a tap on the selected row too (as null), for pickers that close on any choice.
  final bool toggleable;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return RadioListTile<T>(
      value: value,
      enabled: enabled,
      toggleable: toggleable,
      dense: true,
      contentPadding: EdgeInsets.zero,
      visualDensity: VisualDensity.compact,
      title: Text(title, style: const TextStyle(fontSize: 14)),
      subtitle: subtitle == null
          ? null
          : Text(
              subtitle!,
              style: TextStyle(
                fontSize: 12.5,
                color: enabled ? scheme.onSurfaceVariant : null,
              ),
            ),
    );
  }
}

class ElarniImportButton extends StatelessWidget {
  const ElarniImportButton({
    required this.busy,
    required this.onSelected,
    this.importing = false,
    super.key,
  });

  // Busy disables the button for any work; only an import changes its label.
  final bool busy, importing;
  final ValueChanged<String> onSelected;

  @override
  Widget build(BuildContext context) => MenuAnchor(
    menuChildren: [
      for (final source in [
        ('url', l10n.enterSubscriptionUrl, CupertinoIcons.link),
        ('server', l10n.newServer, CupertinoIcons.add),
        ('file', l10n.importFromFile, CupertinoIcons.doc),
        (
          'clipboard',
          l10n.importFromClipboard,
          CupertinoIcons.doc_on_clipboard,
        ),
        ('qrImage', l10n.importFromQrImage, CupertinoIcons.qrcode),
        ('camera', l10n.importScanQr, CupertinoIcons.viewfinder),
      ])
        MenuItemButton(
          key: Key('import-${source.$1}'),
          leadingIcon: Icon(source.$3, size: 19),
          onPressed: busy ? null : () => onSelected(source.$1),
          child: Text(source.$2),
        ),
    ],
    builder: (context, controller, child) => OutlinedButton.icon(
      key: const Key('import-toggle'),
      onPressed: busy
          ? null
          : () => controller.isOpen ? controller.close() : controller.open(),
      icon: const Icon(CupertinoIcons.square_arrow_down, size: 18),
      label: Text(importing ? l10n.importingEllipsis : l10n.importAction),
    ),
  );
}

/// Enter subscription URL: one link the user types or pastes, added only by
/// Add. [onSubmit] adds it and gives the error to show under the field, which
/// keeps the draft, or null once the dialog may close. The dialog never reads
/// or writes the clipboard, and it clears the link when it closes.
class SubscriptionUrlDialog extends StatefulWidget {
  const SubscriptionUrlDialog({required this.onSubmit, super.key});

  final Future<String?> Function(String url) onSubmit;

  @override
  State<SubscriptionUrlDialog> createState() => _SubscriptionUrlDialogState();
}

class _SubscriptionUrlDialogState extends State<SubscriptionUrlDialog> {
  final _link = TextEditingController();
  String? _error;
  // One add at a time; the dialog stays open until it answers.
  bool _pending = false;

  @override
  void dispose() {
    _link
      ..clear()
      ..dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    final url = _link.text.trim();
    if (_pending || url.isEmpty) return;
    setState(() {
      _pending = true;
      _error = null;
    });
    final error = await widget.onSubmit(url);
    if (!mounted) return;
    if (error == null) {
      Navigator.pop(context);
      return;
    }
    setState(() {
      _pending = false;
      _error = error;
    });
  }

  @override
  Widget build(BuildContext context) => PopScope(
    canPop: !_pending,
    child: AlertDialog(
      title: Text(l10n.enterSubscriptionUrl),
      content: SizedBox(
        width: 440,
        child: TextField(
          key: const Key('subscription-url-field'),
          controller: _link,
          autofocus: true,
          readOnly: _pending,
          keyboardType: TextInputType.url,
          textInputAction: TextInputAction.done,
          autocorrect: false,
          enableSuggestions: false,
          smartDashesType: SmartDashesType.disabled,
          smartQuotesType: SmartQuotesType.disabled,
          onChanged: (_) => setState(() => _error = null),
          onSubmitted: (_) => _submit(),
          decoration: InputDecoration(
            labelText: l10n.subscriptionUrlLabel,
            helperText: l10n.enterSubscriptionLink,
            helperMaxLines: 2,
            errorText: _error,
            errorMaxLines: 4,
          ),
        ),
      ),
      actions: [
        TextButton(
          key: const Key('subscription-url-cancel'),
          onPressed: _pending ? null : () => Navigator.pop(context),
          child: Text(l10n.cancel),
        ),
        FilledButton(
          key: const Key('subscription-url-add'),
          onPressed: _pending || _link.text.trim().isEmpty ? null : _submit,
          child: Text(
            _pending ? l10n.importingEllipsis : l10n.addSubscriptionAction,
          ),
        ),
      ],
    ),
  );
}

/// Keeps setting explanations beside their label, available by hover or click.
class ElarniHelpLabel extends StatefulWidget {
  const ElarniHelpLabel(this.title, {required this.help, super.key});

  final String title;
  final String help;

  @override
  State<ElarniHelpLabel> createState() => _ElarniHelpLabelState();
}

class _ElarniHelpLabelState extends State<ElarniHelpLabel> {
  final _tooltip = GlobalKey<TooltipState>();

  @override
  Widget build(BuildContext context) => Row(
    mainAxisSize: MainAxisSize.min,
    children: [
      Flexible(child: Text(widget.title)),
      const SizedBox(width: 4),
      Tooltip(
        key: _tooltip,
        constraints: const BoxConstraints(maxWidth: 300),
        message: widget.help,
        child: IconButton(
          onPressed: () => _tooltip.currentState?.ensureTooltipVisible(),
          style: IconButton.styleFrom(
            minimumSize: const Size(24, 24),
            fixedSize: const Size(24, 24),
            padding: EdgeInsets.zero,
            tapTargetSize: MaterialTapTargetSize.shrinkWrap,
            visualDensity: VisualDensity.compact,
          ),
          icon: Icon(
            CupertinoIcons.question_circle,
            size: 16,
            semanticLabel: l10n.helpFor(widget.title),
          ),
        ),
      ),
    ],
  );
}

/// The one on/off switch in the desktop UI: Cupertino geometry scaled to ~38x22.
class ElarniSwitch extends StatelessWidget {
  const ElarniSwitch({
    required this.value,
    required this.onChanged,
    super.key,
  });

  final bool value;
  final ValueChanged<bool>? onChanged;

  @override
  Widget build(BuildContext context) => SizedBox(
    width: 44,
    height: 28,
    child: FittedBox(
      child: CupertinoSwitch(
        value: value,
        activeTrackColor: Theme.of(context).colorScheme.primary,
        onChanged: onChanged,
      ),
    ),
  );
}

/// The same Cupertino control on both desktop platforms, with a full row target.
class ElarniSwitchTile extends StatelessWidget {
  const ElarniSwitchTile({
    required this.title,
    required this.value,
    required this.onChanged,
    this.subtitle,
    this.contentPadding,
    this.tag,
    super.key,
  });
  final Widget title;
  final Widget? subtitle;
  final EdgeInsetsGeometry? contentPadding;
  final bool value;
  final ValueChanged<bool>? onChanged;

  /// Shown after the title, such as that the value is not saved; the
  /// switch is still named by the title alone.
  final Widget? tag;

  @override
  Widget build(BuildContext context) => ListTile(
    contentPadding: contentPadding,
    title: switch (tag) {
      null => title,
      final tag => Row(
        children: [
          Flexible(child: title),
          const SizedBox(width: 7),
          tag,
        ],
      ),
    },
    subtitle: subtitle,
    onTap: onChanged == null ? null : () => onChanged!(!value),
    trailing: Semantics(
      label: switch (title) {
        Text(:final data) => data,
        ElarniHelpLabel(:final title) => title,
        _ => null,
      },
      child: ElarniSwitch(value: value, onChanged: onChanged),
    ),
  );
}

enum SettingsCategory {
  general(CupertinoIcons.slider_horizontal_3),
  appearance(CupertinoIcons.paintbrush),
  connection(CupertinoIcons.globe),
  dns(CupertinoIcons.globe),
  advanced(CupertinoIcons.gear_alt),
  ping(CupertinoIcons.waveform_path),
  backup(CupertinoIcons.arrow_clockwise),
  system(CupertinoIcons.info_circle),
  routes(CupertinoIcons.list_bullet);

  const SettingsCategory(this.icon);
  final IconData icon;
  String get label => switch (this) {
    general => l10n.settingsGeneral,
    appearance => l10n.settingsAppearance,
    connection => l10n.settingsConnection,
    dns => 'DNS',
    advanced => l10n.settingsAdvanced,
    ping => l10n.settingsServerTests,
    backup => l10n.settingsBackupAndRepair,
    system => l10n.settingsSystemInfo,
    routes => l10n.settingsRouteTable,
  };
}

/// A heading between the rows of a settings category.
class ElarniSettingsSection extends StatelessWidget {
  const ElarniSettingsSection(this.title, {super.key});
  final String title;

  @override
  Widget build(BuildContext context) => Padding(
    padding: const EdgeInsets.fromLTRB(16, 24, 16, 8),
    child: Semantics(
      header: true,
      child: Text(title, style: elarniSectionStyle(context)),
    ),
  );
}

/// The words a settings row is found by: its label, its help and the text
/// under the label. A row's own button or menu is not what it is called.
String settingSearchText(Widget? row) => switch (row) {
  Text(:final data?) => data,
  ElarniHelpLabel(:final title, :final help) => '$title $help',
  ElarniSwitchTile(
    title: final Widget? title,
    subtitle: final Widget? subtitle,
  ) ||
  ElarniSelectTile(
    title: final Widget? title,
    subtitle: final Widget? subtitle,
  ) ||
  ListTile(
    title: final Widget? title,
    subtitle: final Widget? subtitle,
  ) => '${settingSearchText(title)} ${settingSearchText(subtitle)}',
  ElarniSelect(:final label?) => label,
  ElarniField(:final label) => label,
  TextField(:final decoration?) => decoration.labelText ?? '',
  ButtonStyleButton(:final child) ||
  SingleChildRenderObjectWidget(:final child) => settingSearchText(child),
  MultiChildRenderObjectWidget(:final children) =>
    children.map(settingSearchText).join(' '),
  _ => '',
};

/// The rows of one settings category that [query] finds, by their own words
/// or by the heading they stand under. Headings themselves are left out.
List<Widget> settingSearchResults(List<Widget> rows, String query) {
  final words = query.trim().toLowerCase();
  var underMatchingHeading = false;
  return [
    for (final row in rows)
      if (row case ElarniSettingsSection(:final title))
        ...() {
          underMatchingHeading = title.toLowerCase().contains(words);
          return const <Widget>[];
        }()
      else if (underMatchingHeading ||
          settingSearchText(row).toLowerCase().contains(words))
        row,
  ];
}

class ElarniSettings extends StatelessWidget {
  const ElarniSettings({
    required this.category,
    required this.onSelect,
    required this.children,
    required this.search,
    required this.onSearch,
    this.results,
    this.help,
    super.key,
  });
  final SettingsCategory category;
  final ValueChanged<SettingsCategory> onSelect;
  final List<Widget> children;
  final String? help;

  /// The search field's text, and the rows it found in each category while it
  /// is not empty. Results take the place of the open category.
  final TextEditingController search;
  final ValueChanged<String> onSearch;
  final List<(SettingsCategory, List<Widget>)>? results;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final selectedColors = elarniSelectedColors(context);
    return LayoutBuilder(
      builder: (context, constraints) {
        final compact =
            constraints.maxWidth < 740 ||
            MediaQuery.textScalerOf(context).scale(1) >= 1.5;
        final searchField = TextField(
          key: const Key('settings-search'),
          controller: search,
          onChanged: onSearch,
          decoration: InputDecoration(
            hintText: l10n.searchSettings,
            prefixIcon: const Icon(CupertinoIcons.search, size: 18),
            suffixIcon: results == null
                ? null
                : IconButton(
                    tooltip: l10n.clearSearch,
                    icon: const Icon(CupertinoIcons.xmark, size: 16),
                    onPressed: () {
                      search.clear();
                      onSearch('');
                    },
                  ),
          ),
        );
        final content = ListView(
          key: ValueKey(
            results == null
                ? 'settings-list-${category.name}'
                : 'settings-list-search',
          ),
          padding: EdgeInsets.all(compact ? 16 : 32),
          children: [
            if (results case final results?) ...[
              if (results.isEmpty)
                Text(
                  l10n.noMatchingSettings,
                  style: TextStyle(color: scheme.onSurfaceVariant),
                ),
              for (final (found, rows) in results) ...[
                Padding(
                  padding: const EdgeInsets.fromLTRB(16, 12, 16, 4),
                  child: Semantics(
                    header: true,
                    child: Text(
                      found.label,
                      style: elarniGroupStyle(context),
                    ),
                  ),
                ),
                ...rows,
              ],
            ] else ...[
              if (help case final help?)
                DefaultTextStyle.merge(
                  style: elarniTitleStyle(context),
                  child: ElarniHelpLabel(category.label, help: help),
                )
              else
                Text(category.label, style: elarniTitleStyle(context)),
              const SizedBox(height: 24),
              ...children,
            ],
          ],
        );
        if (compact) {
          return Column(
            children: [
              Padding(
                padding: const EdgeInsets.fromLTRB(12, 12, 12, 0),
                child: searchField,
              ),
              if (results == null)
                Padding(
                  padding: const EdgeInsets.all(12),
                  child: ElarniSelect<SettingsCategory>(
                    key: const Key('settings-category'),
                    value: category,
                    isExpanded: true,
                    label: l10n.settingsCategory,
                    items: [
                      for (final value in SettingsCategory.values)
                        DropdownMenuItem(
                          value: value,
                          child: Text(value.label),
                        ),
                    ],
                    onChanged: (value) {
                      if (value != null) onSelect(value);
                    },
                  ),
                ),
              Expanded(child: content),
            ],
          );
        }
        return Row(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            SizedBox(
              width: 212,
              child: Material(
                color: scheme.surfaceContainerLow,
                child: ListView(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 12,
                    vertical: 28,
                  ),
                  children: [
                    Padding(
                      padding: const EdgeInsets.only(bottom: 6),
                      child: searchField,
                    ),
                    for (final group in {
                      l10n.settingsGroupPreferences: [
                        SettingsCategory.general,
                        SettingsCategory.appearance,
                      ],
                      l10n.settingsGroupNetwork: [
                        SettingsCategory.connection,
                        SettingsCategory.dns,
                        SettingsCategory.advanced,
                        SettingsCategory.ping,
                      ],
                      l10n.settingsGroupSupport: [
                        SettingsCategory.backup,
                        SettingsCategory.system,
                        SettingsCategory.routes,
                      ],
                    }.entries) ...[
                      Padding(
                        padding: const EdgeInsets.fromLTRB(12, 16, 12, 6),
                        child: Semantics(
                          header: true,
                          child: Text(
                            group.key,
                            style: elarniGroupStyle(context),
                          ),
                        ),
                      ),
                      for (final value in group.value)
                        Padding(
                          padding: const EdgeInsets.only(bottom: 4),
                          child: ListTile(
                            key: Key('settings-tab-${value.name}'),
                            selected: results == null && value == category,
                            selectedTileColor: selectedColors.fill,
                            selectedColor: selectedColors.foreground,
                            shape: RoundedRectangleBorder(
                              borderRadius: BorderRadius.circular(8),
                            ),
                            contentPadding: const EdgeInsets.symmetric(
                              horizontal: 12,
                            ),
                            dense: true,
                            title: Text(
                              value.label,
                              style: const TextStyle(fontSize: 14),
                            ),
                            onTap: () => onSelect(value),
                          ),
                        ),
                    ],
                  ],
                ),
              ),
            ),
            const VerticalDivider(width: 1),
            Expanded(
              child: Align(
                alignment: Alignment.topCenter,
                child: ConstrainedBox(
                  constraints: const BoxConstraints(maxWidth: 820),
                  child: content,
                ),
              ),
            ),
          ],
        );
      },
    );
  }
}

/// A scrolling page: its title row, then its rows. As the shell and the
/// settings, a narrow window keeps its width for content.
class ElarniPageList extends StatelessWidget {
  const ElarniPageList(
    this.listKey,
    this.title,
    this.children, {
    required this.narrowPage,
    this.action,
    this.caption,
    this.controller,
    this.bottom,
    super.key,
  });

  /// Names the list itself: another page's list starts at its own top.
  final String listKey;
  final String? title;
  final List<Widget> children;
  final bool narrowPage;
  final Widget? action;
  final String? caption;
  final ScrollController? controller;

  /// Pinned under the list across the pane, on screen at any scroll offset.
  final Widget? bottom;

  @override
  Widget build(BuildContext context) {
    final items = [
      if (title case final title?)
        Row(
          // The action sits by the title, not by the caption under it.
          crossAxisAlignment: caption == null
              ? CrossAxisAlignment.center
              : CrossAxisAlignment.start,
          children: [
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(title, style: elarniTitleStyle(context)),
                  if (caption case final caption?)
                    Padding(
                      padding: const EdgeInsets.only(top: 2),
                      child: Text(
                        caption,
                        style: TextStyle(
                          fontSize: 13,
                          color: Theme.of(context).colorScheme.onSurfaceVariant,
                        ),
                      ),
                    ),
                ],
              ),
            ),
            ?action,
          ],
        ),
      if (title != null) SizedBox(height: caption == null ? 20 : 16),
      ...children,
    ];
    // An item of slivers stands between the lists of what is above and under it.
    final slivers = <Widget>[];
    var start = 0;
    void list(int end) {
      final sliver = SliverList(
        delegate: SliverChildListDelegate([
          for (final item in items.getRange(start, end))
            if (item is Card)
              Padding(padding: const EdgeInsets.only(bottom: 8), child: item)
            else
              item,
        ], semanticIndexOffset: start),
      );
      slivers.add(start == 0 ? sliver : ElarniLateSliver(sliver: sliver));
    }

    for (final (index, item) in items.indexed) {
      if (item is! ElarniSliverCard && item is! ElarniPageSliver) continue;
      list(index);
      slivers.add(
        _SliverIndex(
          index: index,
          sliver: item is ElarniSliverCard
              ? SliverPadding(
                  padding: const EdgeInsets.only(bottom: 8),
                  sliver: item,
                )
              : item,
        ),
      );
      start = index + 1;
    }
    list(items.length);
    return Material(
      color: Theme.of(context).colorScheme.surfaceContainerLow,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Expanded(
            child: Align(
              alignment: Alignment.topCenter,
              child: ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: elarniPageMaxWidth),
                child: CustomScrollView(
                  key: ValueKey(listKey),
                  controller: controller,
                  semanticChildCount: items.length,
                  slivers: [
                    SliverPadding(
                      padding: EdgeInsets.all(narrowPage ? 16 : 24),
                      sliver: slivers.length == 1
                          ? slivers.single
                          : SliverMainAxisGroup(slivers: slivers),
                    ),
                  ],
                ),
              ),
            ),
          ),
          ?bottom,
        ],
      ),
    );
  }
}

/// An item of an [ElarniPageList] that is a sliver, so that a long table in it
/// makes only the rows on screen.
class ElarniPageSliver extends StatelessWidget {
  const ElarniPageSliver({required this.sliver, super.key});

  final Widget sliver;

  @override
  Widget build(BuildContext context) => sliver;
}

/// A [Card] whose content is slivers, so that a long table in it makes only
/// the rows on screen. It looks and reads as a card that clips its content.
class ElarniSliverCard extends StatelessWidget {
  const ElarniSliverCard({required this.slivers, super.key});

  final List<Widget> slivers;

  @override
  Widget build(BuildContext context) {
    final card = CardTheme.of(context);
    return SliverSemantics(
      container: true,
      sliver: _SliverCardPaint(
        color: card.color!,
        shape: card.shape!,
        sliver: SliverMainAxisGroup(slivers: slivers),
      ),
    );
  }
}

/// Leaves [sliver] out until the page is scrolled near it, as a list does with
/// its items. A sliver under a long table is otherwise there from the start,
/// at the edge of the page: the arrows would go to it before the next row.
class ElarniLateSliver extends StatelessWidget {
  const ElarniLateSliver({required this.sliver, super.key});

  final Widget sliver;

  @override
  Widget build(BuildContext context) => SliverLayoutBuilder(
    builder: (context, constraints) => constraints.remainingCacheExtent > 0
        ? sliver
        : const SliverToBoxAdapter(),
  );
}

/// [IndexedSemantics] for a sliver: which item of the page it is, for a screen
/// reader. A list says it of its own items.
class _SliverIndex extends SingleChildRenderObjectWidget {
  const _SliverIndex({required this.index, required Widget sliver})
    : super(child: sliver);

  final int index;

  @override
  _RenderSliverIndex createRenderObject(BuildContext context) =>
      _RenderSliverIndex(index);

  @override
  void updateRenderObject(BuildContext context, _RenderSliverIndex sliver) =>
      sliver.index = index;
}

class _RenderSliverIndex extends RenderProxySliver {
  _RenderSliverIndex(this._index);

  int _index;
  set index(int value) {
    if (value == _index) return;
    _index = value;
    markNeedsSemanticsUpdate();
  }

  @override
  void describeSemanticsConfiguration(SemanticsConfiguration config) {
    super.describeSemanticsConfiguration(config);
    config.indexInParent = _index;
  }
}

class _SliverCardPaint extends SingleChildRenderObjectWidget {
  const _SliverCardPaint({
    required this.color,
    required this.shape,
    required Widget sliver,
  }) : super(child: sliver);

  final Color color;
  final ShapeBorder shape;

  @override
  _RenderSliverCard createRenderObject(BuildContext context) =>
      _RenderSliverCard(color, shape);

  @override
  void updateRenderObject(BuildContext context, _RenderSliverCard card) => card
    ..color = color
    ..shape = shape;
}

/// Paints what [Material] paints for a card: the fill, the content clipped to
/// the shape, and the border over it.
class _RenderSliverCard extends RenderProxySliver {
  _RenderSliverCard(this._color, this._shape);

  Color _color;
  set color(Color value) {
    if (value == _color) return;
    _color = value;
    markNeedsPaint();
  }

  ShapeBorder _shape;
  set shape(ShapeBorder value) {
    if (value == _shape) return;
    _shape = value;
    markNeedsPaint();
  }

  @override
  void paint(PaintingContext context, Offset offset) {
    if (!geometry!.visible) return;
    // The whole card, though most of it is off screen. Its end is an estimate
    // until the last row is laid out, and never above the rows that are.
    final rect =
        Offset.zero & Size(constraints.crossAxisExtent, geometry!.scrollExtent);
    final origin = offset.translate(0, -constraints.scrollOffset);
    final outline = _shape.getOuterPath(rect);
    context.canvas.drawPath(outline.shift(origin), Paint()..color = _color);
    layer = context.pushClipPath(
      needsCompositing,
      origin,
      rect,
      outline,
      (context, origin) {
        super.paint(context, offset);
        _shape.paint(context.canvas, rect.shift(origin));
      },
      oldLayer: layer as ClipPathLayer?,
    );
  }
}

/// A row of a long table that makes only the rows on screen. It stays while
/// the keyboard focus is in it, and Tab and the arrows go on from it after it
/// was scrolled away.
class ElarniTableRow extends StatefulWidget {
  const ElarniTableRow({required this.index, required this.child, super.key});

  /// The place among the rows: those beside this one are one off.
  final int index;
  final Widget child;

  @override
  State<ElarniTableRow> createState() => _ElarniTableRowState();
}

class _ElarniTableRowState extends State<ElarniTableRow>
    with AutomaticKeepAliveClientMixin {
  bool _focused = false;
  late final _moves = <Type, Action<Intent>>{
    NextFocusIntent: _MoveFromRow(NextFocusAction(), context),
    PreviousFocusIntent: _MoveFromRow(PreviousFocusAction(), context),
    DirectionalFocusIntent: _MoveFromRow(DirectionalFocusAction(), context),
  };

  @override
  bool get wantKeepAlive => _focused;

  /// An edit can take away the control that has the focus. The one before gets
  /// it then, which after scrolling can be far away or gone: keep it near.
  @override
  void didUpdateWidget(ElarniTableRow old) {
    super.didUpdateWidget(old);
    final had = primaryFocus?.context;
    if (!_focused || had == null) return;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted || had.mounted) return;
      // Nothing tells the row that the focus left it with the control. If it
      // comes back here, the row hears of that.
      _focused = false;
      updateKeepAlive();
      int? away(FocusNode? node) => switch (node?.context
          ?.findAncestorWidgetOfExactType<ElarniTableRow>()) {
        final row? => (row.index - widget.index).abs(),
        null => null,
      };
      final scope = FocusScope.of(context, createDependency: false);
      if (away(scope.focusedChild) case 0 || 1) return;
      final all = scope.traversalDescendants;
      (all.where((node) => away(node) == 0).firstOrNull ??
              all.where((node) => away(node) == 1).firstOrNull)
          ?.requestFocus();
      _reveal(context);
    });
  }

  @override
  Widget build(BuildContext context) {
    super.build(context);
    return ElarniRowTicker(
      child: Actions(
        actions: _moves,
        child: Focus(
          canRequestFocus: false,
          skipTraversal: true,
          includeSemantics: false,
          onFocusChange: (focused) {
            _focused = focused;
            updateKeepAlive();
          },
          child: widget.child,
        ),
      ),
    );
  }
}

void _reveal(BuildContext target) {
  for (final edge in const [
    ScrollPositionAlignmentPolicy.keepVisibleAtStart,
    ScrollPositionAlignmentPolicy.keepVisibleAtEnd,
  ]) {
    Scrollable.ensureVisible(target, alignmentPolicy: edge);
  }
}

/// Moves the focus from [row], once what has it is back on screen: the rows
/// next to one that was scrolled away may not be built.
class _MoveFromRow<T extends Intent> extends Action<T> {
  _MoveFromRow(this.move, this.row);

  final Action<T> move;
  final BuildContext row;

  @override
  Object? invoke(T intent) {
    final focused = primaryFocus!.context!;
    final target = focused.findRenderObject()!;
    final viewport = RenderAbstractViewport.of(target);
    final position = Scrollable.of(row).position;
    // How far the page is scrolled as the target enters and leaves it.
    final enters =
        viewport.getOffsetToReveal(target, 1).offset - target.paintBounds.height;
    final leaves =
        viewport.getOffsetToReveal(target, 0).offset + target.paintBounds.height;
    if (position.pixels > enters && position.pixels < leaves)
      return move.invoke(intent);
    _reveal(focused);
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (row.mounted) move.invoke(intent);
    });
    return true;
  }

  @override
  KeyEventResult toKeyEventResult(T intent, Object? invokeResult) =>
      move.toKeyEventResult(intent, invokeResult);
}

/// Lets Shift+Tab from a control beside a page with an [ElarniTableRow] table
/// go to the end of that page: its last rows may not be built.
class ElarniBackIntoTable extends StatelessWidget {
  const ElarniBackIntoTable({required this.child, super.key});

  final Widget child;
  static final _moves = <Type, Action<Intent>>{
    PreviousFocusIntent: _MoveBackIntoTable(),
  };

  @override
  Widget build(BuildContext context) => Actions(actions: _moves, child: child);
}

class _MoveBackIntoTable extends PreviousFocusAction {
  @override
  bool invoke(PreviousFocusIntent intent) {
    final from = primaryFocus!;
    final moved = super.invoke(intent);
    final row = from.nearestScope?.focusedChild?.context
        ?.findAncestorStateOfType<_ElarniTableRowState>();
    if (row == null) return moved;
    final page = Scrollable.of(row.context);
    if (Scrollable.maybeOf(from.context!) == page) return moved;
    // Until the end is built, a key would press the control the focus leaves.
    KeyEventResult hold(KeyEvent _) => from.hasPrimaryFocus
        ? KeyEventResult.handled
        : KeyEventResult.ignored;
    void toEnd() {
      final position = page.position;
      if (position.extentAfter == 0) {
        FocusManager.instance.removeEarlyKeyEventHandler(hold);
        super.invoke(intent);
        return;
      }
      // Where the end is stays an estimate until the last row is laid out.
      position.jumpTo(position.maxScrollExtent);
      WidgetsBinding.instance.addPostFrameCallback((_) {
        // The control can be gone by now, or the focus elsewhere.
        if (page.mounted && from.hasPrimaryFocus) {
          toEnd();
        } else {
          FocusManager.instance.removeEarlyKeyEventHandler(hold);
        }
      });
    }

    if (page.position.extentAfter == 0) return moved;
    from.requestFocus();
    FocusManager.instance.addEarlyKeyEventHandler(hold);
    toEnd();
    return true;
  }
}

/// Gives a row of a long list its own [TickerMode], which follows the page's.
/// Each animated widget listens to the nearest one, and leaving it searches
/// all its listeners: with one for the page, dropping many rows at once takes
/// quadratic time.
class ElarniRowTicker extends StatelessWidget {
  const ElarniRowTicker({required this.child, super.key});

  final Widget child;

  @override
  Widget build(BuildContext context) => TickerMode(enabled: true, child: child);
}

/// A message over the page, with a button for it when it has one.
class ElarniMessageBanner extends StatelessWidget {
  const ElarniMessageBanner({
    required this.message,
    required this.onDismiss,
    this.actionLabel,
    this.onAction,
    super.key,
  });

  final String message;
  final String? actionLabel;
  final VoidCallback? onAction;
  final VoidCallback onDismiss;

  @override
  Widget build(BuildContext context) => Align(
    alignment: Alignment.topCenter,
    child: ConstrainedBox(
      constraints: const BoxConstraints(maxWidth: 420),
      child: Material(
        color: Theme.of(context).colorScheme.surfaceContainerLow,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(10),
          side: BorderSide(color: Theme.of(context).colorScheme.outlineVariant),
        ),
        child: Padding(
          padding: const EdgeInsets.fromLTRB(16, 8, 4, 8),
          child: LayoutBuilder(
            builder: (context, constraints) {
              final action = actionLabel;
              var stackAction = false;
              if (action != null) {
                final painter = TextPainter(
                  text: TextSpan(
                    text: action,
                    style: Theme.of(context).textTheme.labelLarge,
                  ),
                  maxLines: 1,
                  textDirection: Directionality.of(context),
                  textScaler: MediaQuery.textScalerOf(context),
                )..layout();
                stackAction = painter.width + 24 > constraints.maxWidth * 0.25;
                painter.dispose();
              }
              final message = Semantics(
                liveRegion: true,
                child: Text(this.message),
              );
              final actionButton = action == null
                  ? null
                  : TextButton(onPressed: onAction, child: Text(action));
              final dismiss = IconButton(
                tooltip: l10n.dismissMessage,
                icon: const Icon(CupertinoIcons.xmark, size: 18),
                onPressed: onDismiss,
              );
              if (stackAction && actionButton != null) {
                return Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    Row(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Expanded(
                          child: Padding(
                            padding: const EdgeInsets.only(top: 6),
                            child: message,
                          ),
                        ),
                        dismiss,
                      ],
                    ),
                    Align(
                      alignment: AlignmentDirectional.centerEnd,
                      child: Padding(
                        padding: const EdgeInsets.only(right: 8),
                        child: actionButton,
                      ),
                    ),
                  ],
                );
              }
              return Row(
                children: [
                  Expanded(child: message),
                  if (actionButton != null) actionButton,
                  dismiss,
                ],
              );
            },
          ),
        ),
      ),
    ),
  );
}

/// Says that a change waits for its turn, once it has waited for a second, and
/// then for a second at least, so that it does not flash.
class ElarniWaitingStrip extends StatefulWidget {
  const ElarniWaitingStrip({required this.waiting, super.key});

  final ValueListenable<bool> waiting;

  @override
  State<ElarniWaitingStrip> createState() => _ElarniWaitingStripState();
}

class _ElarniWaitingStripState extends State<ElarniWaitingStrip> {
  static const _after = Duration(seconds: 1), _hold = Duration(seconds: 1);
  Timer? _timer;
  bool _shown = false;

  @override
  void initState() {
    super.initState();
    widget.waiting.addListener(_changed);
    _changed();
  }

  @override
  void dispose() {
    widget.waiting.removeListener(_changed);
    _timer?.cancel();
    super.dispose();
  }

  void _changed() {
    if (_shown) {
      // While the timer runs, the strip has not been up for its second yet.
      if (!widget.waiting.value && _timer == null) {
        setState(() => _shown = false);
      }
      return;
    }
    _timer?.cancel();
    _timer = widget.waiting.value ? Timer(_after, _show) : null;
  }

  void _show() {
    setState(() => _shown = true);
    _timer = Timer(_hold, () {
      _timer = null;
      _changed();
    });
  }

  @override
  Widget build(BuildContext context) {
    if (!_shown) return const SizedBox.shrink();
    final scheme = Theme.of(context).colorScheme;
    return Container(
      key: const Key('waiting-strip'),
      padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 9),
      decoration: BoxDecoration(
        color: scheme.surfaceContainerLow,
        border: Border(top: BorderSide(color: scheme.outlineVariant)),
      ),
      child: LayoutBuilder(
        builder: (context, constraints) => Row(
          children: [
            // Large text wraps before it takes the line's place.
            ConstrainedBox(
              constraints: BoxConstraints(maxWidth: constraints.maxWidth - 64),
              child: Semantics(
                liveRegion: true,
                child: Text(
                  l10n.waiting,
                  style: TextStyle(
                    fontSize: 14,
                    color: scheme.onSurfaceVariant,
                  ),
                ),
              ),
            ),
            const SizedBox(width: 16),
            const Expanded(
              child: ExcludeSemantics(
                child: LinearProgressIndicator(minHeight: 3),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class ElarniShell extends StatelessWidget {
  const ElarniShell({
    required this.page,
    required this.onNavigate,
    required this.onImport,
    required this.importBusy,
    required this.child,
    this.importing = false,
    this.waiting,
    super.key,
  });

  /// Whether a change waits for its turn, for the strip under every page.
  final ValueListenable<bool>? waiting;
  final DesktopPage page;
  final ValueChanged<DesktopPage> onNavigate;
  final ValueChanged<String> onImport;
  final bool importBusy, importing;
  final Widget child;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final selectedColors = elarniSelectedColors(context);
    final child = switch (waiting) {
      final waiting? => Column(
        children: [
          Expanded(child: this.child),
          ElarniWaitingStrip(waiting: waiting),
        ],
      ),
      null => this.child,
    };
    return Scaffold(
      body: SafeArea(
        child: LayoutBuilder(
          builder: (context, constraints) {
            final compact = constraints.maxWidth < 700;
            final labels =
                constraints.maxWidth >= 1100 &&
                MediaQuery.textScalerOf(context).scale(1) < 1.5;
            final sidebarWidth = labels ? 176.0 : 68.0;
            Widget destination(
              DesktopPage target,
              IconData icon,
              String label,
            ) {
              final selected = page == target;
              return Padding(
                padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                child: Tooltip(
                  message: label,
                  child: Semantics(
                    selected: selected,
                    button: true,
                    child: Material(
                      color: selected
                          ? selectedColors.fill
                          : Colors.transparent,
                      borderRadius: BorderRadius.circular(8),
                      child: InkWell(
                        key: Key('nav-${target.name}'),
                        borderRadius: BorderRadius.circular(8),
                        onTap: () => onNavigate(target),
                        child: Padding(
                          padding: const EdgeInsets.symmetric(
                            horizontal: 12,
                            vertical: 13,
                          ),
                          child: Row(
                            mainAxisSize: compact
                                ? MainAxisSize.min
                                : MainAxisSize.max,
                            mainAxisAlignment: labels
                                ? MainAxisAlignment.start
                                : MainAxisAlignment.center,
                            children: [
                              Icon(
                                icon,
                                size: 23,
                                color: selected
                                    ? selectedColors.foreground
                                    : scheme.onSurfaceVariant,
                              ),
                              if (labels) ...[
                                const SizedBox(width: 10),
                                Flexible(
                                  child: FittedBox(
                                    fit: BoxFit.scaleDown,
                                    alignment: AlignmentDirectional.centerStart,
                                    child: Text(
                                      label,
                                      maxLines: 1,
                                      softWrap: false,
                                      style: TextStyle(
                                        color: scheme.onSurface,
                                        fontSize: 14,
                                      ),
                                    ),
                                  ),
                                ),
                              ],
                            ],
                          ),
                        ),
                      ),
                    ),
                  ),
                ),
              );
            }

            final toolbar = Container(
              constraints: const BoxConstraints(minHeight: 60),
              padding: EdgeInsets.symmetric(
                horizontal: compact ? 12 : 20,
                vertical: 8,
              ),
              decoration: BoxDecoration(
                color: scheme.surfaceContainerLow,
                border: Border(
                  bottom: BorderSide(color: scheme.outlineVariant),
                ),
              ),
              child: Row(
                children: [
                  Expanded(
                    child: Row(
                      children: [
                        Flexible(
                          child: Text(
                            'Elarni',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: Theme.of(
                              context,
                            ).textTheme.titleLarge?.copyWith(fontSize: 19),
                          ),
                        ),
                        const SizedBox(width: 8),
                        Image.asset(
                          'assets/branding/elarni-app-icon.png',
                          width: 28,
                          height: 28,
                          cacheWidth: 84,
                          cacheHeight: 84,
                          excludeFromSemantics: true,
                        ),
                      ],
                    ),
                  ),
                  ElarniImportButton(
                    busy: importBusy,
                    importing: importing,
                    onSelected: onImport,
                  ),
                ],
              ),
            );
            final destinations = [
              (DesktopPage.home, CupertinoIcons.house, l10n.home),
              (
                DesktopPage.subscriptions,
                CupertinoIcons.rectangle_stack,
                l10n.subscriptions,
              ),
              (DesktopPage.routing, CupertinoIcons.arrow_branch, l10n.routing),
              (DesktopPage.settings, CupertinoIcons.gear_alt, l10n.settings),
            ];
            // As on the phone apps, a narrow window keeps its pages in reach
            // of the bottom edge.
            final bottomBar = Container(
              decoration: BoxDecoration(
                color: scheme.surfaceContainerLow,
                border: Border(top: BorderSide(color: scheme.outlineVariant)),
              ),
              child: Row(
                children: [
                  for (final (target, icon, label) in destinations)
                    Expanded(
                      child: Center(child: destination(target, icon, label)),
                    ),
                ],
              ),
            );
            return Column(
              children: [
                toolbar,
                Expanded(
                  child: compact
                      ? child
                      : Row(
                          children: [
                            Container(
                              width: sidebarWidth,
                              decoration: BoxDecoration(
                                color: scheme.surfaceContainerLow,
                                border: Border(
                                  right: BorderSide(
                                    color: scheme.outlineVariant,
                                  ),
                                ),
                              ),
                              child: Column(
                                children: [
                                  const SizedBox(height: 12),
                                  for (final (target, icon, label)
                                      in destinations) ...[
                                    if (target == DesktopPage.settings)
                                      const Spacer(),
                                    destination(target, icon, label),
                                  ],
                                  const SizedBox(height: 18),
                                ],
                              ),
                            ),
                            Expanded(child: child),
                          ],
                        ),
                ),
                if (compact) bottomBar,
              ],
            );
          },
        ),
      ),
    );
  }
}

/// Account figures reported by the provider, never session traffic or an
/// assumed billing period. A missing value has no meaningful progress fraction.
class SubscriptionUsage {
  SubscriptionUsage(Map<String, Object?> metadata, DateTime now) {
    num? number(String key) {
      final value = metadata[key];
      return value is num && value.isFinite && value >= 0 ? value : null;
    }

    final total = number('total');
    final upload = number('upload');
    final download = number('download');
    if (upload != null && download != null) used = upload + download;
    if (total == 0) {
      data = l10n.unlimited;
      unlimitedData = true;
    } else if (total != null && upload != null && download != null) {
      this.total = total;
      final remaining = (total - upload - download).clamp(0, total);
      data = remaining == 0
          ? l10n.dataExhausted
          : l10n.amountLeft(bytes(remaining));
      dataFraction = (remaining / total).toDouble();
      exhausted = remaining == 0;
    }
    final expire = number('expire');
    if (expire == 0) {
      time = l10n.noExpiry;
      noExpiry = true;
    } else if (expire != null && expire <= 253402300799) {
      expiresAt = DateTime.fromMillisecondsSinceEpoch((expire * 1000).toInt());
      final remaining = expire - now.millisecondsSinceEpoch / 1000;
      expired = remaining <= 0;
      final days = (remaining / Duration.secondsPerDay).ceil();
      expiringSoon = !expired && days <= 7;
      time = expired
          ? l10n.expired
          : remaining < Duration.secondsPerDay
          ? l10n.lessThanDayLeft
          : l10n.daysLeft(days);
    }
  }

  String time = l10n.notProvided;
  String data = l10n.notProvided;
  double? dataFraction;
  // Bytes used, and the allowance when it is not unlimited.
  num? used, total;
  DateTime? expiresAt;
  bool unlimitedData = false;
  bool noExpiry = false;
  bool expired = false;
  bool exhausted = false;
  bool expiringSoon = false;

  /// At least 85% of the allowance used, but not all of it.
  bool get nearlyUsed =>
      !exhausted && dataFraction != null && dataFraction! <= .15;

  static String bytes(num count) {
    for (final (size, unit) in [
      (1073741824, l10n.gibibytes),
      (1048576, l10n.mebibytes),
      (1024, l10n.kibibytes),
    ]) {
      if (count >= size) {
        final value = count / size;
        return '${value.toStringAsFixed(value == value.roundToDouble() ? 0 : 1)} $unit';
      }
    }
    return l10n.bytesCount(count.toStringAsFixed(0));
  }
}

/// What a subscription says while its figures are old, and whether that is a
/// warning.
(String, bool) staleFiguresNotice(
  String status, {
  required bool refreshFailed,
}) => switch (refreshFailed ? 'refresh_failed' : status) {
  'refresh_failed' => (l10n.refreshFailedLastReported, true),
  'refreshing' => (l10n.refreshingLastReported, false),
  'pending' => (l10n.notDownloadedYet, false),
  _ => (l10n.providerAttentionLastReported, true),
};

class ProtocolTag extends StatelessWidget {
  const ProtocolTag(this.protocol, {super.key});
  final String protocol;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return Tooltip(
      message: l10n.protocolTooltip(protocol),
      child: DecoratedBox(
        decoration: BoxDecoration(
          color: scheme.surfaceContainerHighest,
          borderRadius: BorderRadius.circular(6),
        ),
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
          child: Text(
            protocol,
            style: TextStyle(
              fontSize: 11,
              fontWeight: FontWeight.w600,
              color: scheme.onSurface,
            ),
          ),
        ),
      ),
    );
  }
}

class LatencyBadge extends StatelessWidget {
  const LatencyBadge(
    this.latencyMs, {
    this.labelKey,
    this.semanticsLabel,
    super.key,
  });

  final int latencyMs;
  final Key? labelKey;
  final String? semanticsLabel;

  @override
  Widget build(BuildContext context) {
    final (foreground, background) = statusToneColors(
      context,
      switch (latencyMs) {
        < 100 => StatusTone.good,
        < 300 => StatusTone.warning,
        _ => StatusTone.bad,
      },
    );
    return DecoratedBox(
      decoration: ShapeDecoration(
        color: background,
        shape: RoundedSuperellipseBorder(
          borderRadius: BorderRadius.circular(6),
        ),
      ),
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 3, vertical: 1),
        child: Text(
          l10n.latencyMs(latencyMs),
          key: labelKey,
          semanticsLabel: semanticsLabel,
          style: TextStyle(
            fontSize: 10,
            fontWeight: FontWeight.w600,
            color: foreground,
          ),
        ),
      ),
    );
  }
}

enum StatusTone { good, warning, bad }

/// The text and background colours of a state shown in colour: the latency
/// badge's green, amber and red.
(Color, Color) statusToneColors(BuildContext context, StatusTone tone) {
  final brightness = Theme.of(context).brightness;
  final (foreground, background) = switch (tone) {
    StatusTone.good => (ElarniPalette.good, ElarniPalette.goodBackground),
    StatusTone.warning => (ElarniPalette.warning, ElarniPalette.warningBackground),
    StatusTone.bad => (ElarniPalette.danger, ElarniPalette.dangerBackground),
  };
  return (foreground.of(brightness), background.of(brightness));
}

/// A state in a few words, with a dot in its colour.
class StatusPill extends StatelessWidget {
  const StatusPill(this.label, {required this.tone, super.key});

  final String label;
  final StatusTone tone;

  @override
  Widget build(BuildContext context) {
    final (foreground, background) = statusToneColors(context, tone);
    return DecoratedBox(
      decoration: ShapeDecoration(
        color: background,
        shape: const StadiumBorder(),
      ),
      child: Padding(
        padding: const EdgeInsets.fromLTRB(8, 3, 10, 3),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            DecoratedBox(
              decoration: BoxDecoration(
                color: foreground,
                shape: BoxShape.circle,
              ),
              child: const SizedBox.square(dimension: 7),
            ),
            const SizedBox(width: 6),
            Text(
              label,
              style: TextStyle(
                fontSize: 12,
                fontWeight: FontWeight.w600,
                color: foreground,
              ),
            ),
          ],
        ),
      ),
    );
  }
}

/// One thing the subscription details have to say, with its icon: amber for
/// a [warning], tinted with the accent otherwise, and the one [action] it
/// offers.
class DetailNotice extends StatelessWidget {
  const DetailNotice({
    required this.icon,
    required this.title,
    this.body,
    this.warning = false,
    this.action,
    super.key,
  });

  final IconData icon;
  final String title;
  final String? body;
  final bool warning;
  final Widget? action;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final (foreground, background) = warning
        ? statusToneColors(context, StatusTone.warning)
        : (scheme.primary, scheme.primary.withValues(alpha: .08));
    return DecoratedBox(
      decoration: BoxDecoration(
        color: background,
        borderRadius: BorderRadius.circular(10),
      ),
      child: Padding(
        padding: const EdgeInsets.fromLTRB(12, 10, 12, 10),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Padding(
              padding: const EdgeInsets.only(top: 1),
              child: Icon(icon, size: 16, color: foreground),
            ),
            const SizedBox(width: 10),
            Expanded(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    title,
                    style: elarniGroupStyle(
                      context,
                    ).copyWith(color: warning ? foreground : scheme.onSurface),
                  ),
                  if (body case final body?) ...[
                    const SizedBox(height: 2),
                    Text(
                      body,
                      style: TextStyle(
                        fontSize: 13,
                        height: 1.35,
                        color: scheme.onSurfaceVariant,
                      ),
                    ),
                  ],
                  if (action case final action?) ...[
                    const SizedBox(height: 8),
                    action,
                  ],
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}

/// Provider-authored content stays attributed and never becomes app guidance.
class ProviderNotice extends StatefulWidget {
  const ProviderNotice({
    required this.group,
    required this.onOpenLink,
    this.compact = false,
    super.key,
  });

  final SubscriptionGroup group;
  final VoidCallback? onOpenLink;
  final bool compact;

  static List<String> messages(SubscriptionGroup group) => {
    for (final key in ['announcement', 'bannerText'])
      if (group.metadata[key] case final String text)
        if (text.trim().isNotEmpty) text.trim(),
  }.toList();

  @override
  State<ProviderNotice> createState() => _ProviderNoticeState();
}

class _ProviderNoticeState extends State<ProviderNotice> {
  bool _expanded = false;

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    // ExpansionTile restores this same value while building. Mirror it before
    // its callback so restoring an open notice does not rebuild its ancestor.
    final stored = PageStorage.maybeOf(context)?.readState(context);
    _expanded = stored is bool ? stored : false;
  }

  @override
  Widget build(BuildContext context) {
    final messages = ProviderNotice.messages(widget.group);
    if (messages.isEmpty) return const SizedBox.shrink();
    final scheme = Theme.of(context).colorScheme;
    return ConstrainedBox(
      constraints: BoxConstraints(
        maxWidth: widget.compact ? double.infinity : 440,
      ),
      child: Material(
            // Over the server table it is a card like the table, its edges on
            // the table's edges.
            color: widget.compact
                ? Theme.of(context).cardTheme.color
                : scheme.surfaceContainerLow,
            shape: widget.compact
                ? Theme.of(context).cardTheme.shape
                : RoundedRectangleBorder(
                    borderRadius: BorderRadius.circular(10),
                  ),
            clipBehavior: Clip.antiAlias,
            child: ExpansionTile(
              key: ValueKey('provider-notice:${widget.group.id}'),
              onExpansionChanged: (value) {
                if (value != _expanded) setState(() => _expanded = value);
              },
              // In compact, the icon and the text stand where the table's
              // flags and names start.
              tilePadding: EdgeInsets.symmetric(
                horizontal: widget.compact ? 24 : 14,
                vertical: 4,
              ),
              childrenPadding: widget.compact
                  ? const EdgeInsets.fromLTRB(24, 0, 24, 12)
                  : const EdgeInsets.fromLTRB(16, 0, 16, 12),
              leading: widget.compact
                  ? Icon(
                      CupertinoIcons.chat_bubble,
                      size: 20,
                      color: scheme.onSurfaceVariant,
                    )
                  : null,
              title: LayoutBuilder(
                builder: (context, constraints) {
                  final title = Text(
                    l10n.messageFrom(widget.group.name),
                    style: elarniSectionStyle(context),
                  );
                  if (!widget.compact || _expanded) return title;
                  final narrow =
                      constraints.maxWidth < 400 ||
                      MediaQuery.textScalerOf(context).scale(1) >= 1.5;
                  final excerpt = Text(
                    messages.first.replaceAll(RegExp(r'\s+'), ' '),
                    maxLines: narrow ? 2 : 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      color: scheme.onSurfaceVariant,
                      fontSize: 14,
                    ),
                  );
                  if (narrow) {
                    return Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [title, const SizedBox(height: 4), excerpt],
                    );
                  }
                  return Row(
                    children: [
                      Flexible(child: title),
                      const SizedBox(width: 14),
                      Expanded(child: excerpt),
                    ],
                  );
                },
              ),
              subtitle: _expanded || widget.compact
                  ? null
                  : Padding(
                      padding: const EdgeInsets.only(top: 6),
                      child: Text(
                        messages.first.replaceAll(RegExp(r'\s+'), ' '),
                        maxLines: 2,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          color: scheme.onSurfaceVariant,
                          height: 1.4,
                        ),
                      ),
                    ),
              children: [
                for (var i = 0; i < messages.length; i++)
                  Padding(
                    padding: const EdgeInsets.only(bottom: 12),
                    child: Align(
                      alignment: AlignmentDirectional.centerStart,
                      child: SelectableText(
                        messages[i],
                        key: PageStorageKey(
                          'provider-text:${widget.group.id}:$i',
                        ),
                        style: TextStyle(
                          color: scheme.onSurfaceVariant,
                          height: 1.5,
                        ),
                      ),
                    ),
                  ),
                if (widget.group.actions.contains('banner'))
                Align(
                  alignment: AlignmentDirectional.centerStart,
                      child:
                        TextButton.icon(
                          onPressed: widget.onOpenLink,
                          icon: const Icon(
                            CupertinoIcons.arrow_up_right_square,
                            size: 16,
                          ),
                          label: Text(
                            widget.group.metadata['bannerButtonText']
                                    as String? ??
                                l10n.openProviderPage,
                          ),
                        ),
                ),
              ],
            ),
          ),
    );
  }
}

class SubscriptionSummary extends StatelessWidget {
  const SubscriptionSummary({
    required this.group,
    required this.onOpen,
    this.refreshFailed = false,
    super.key,
  });
  final SubscriptionGroup group;
  final VoidCallback onOpen;
  final bool refreshFailed;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;

    return SizedBox(
      width: 340,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          TextButton(
            key: const Key('current-subscription'),
            style: TextButton.styleFrom(
              padding: EdgeInsets.zero,
              foregroundColor: scheme.onSurface,
            ),
            onPressed: onOpen,
            child: Row(
              children: [
                Icon(
                  CupertinoIcons.checkmark_shield,
                  color: scheme.onSurfaceVariant,
                  size: 25,
                ),
                const SizedBox(width: 14),
                Expanded(
                  child: Text(group.name, style: const TextStyle(fontSize: 16)),
                ),
                const SizedBox(width: 8),
                const Icon(CupertinoIcons.chevron_right, size: 21),
              ],
            ),
          ),
          SubscriptionUsageIndicators(
            group: group,
            refreshFailed: refreshFailed,
          ),
        ],
      ),
    );
  }
}

/// Reported allowance and warnings for the Home subscription summary.
class SubscriptionUsageIndicators extends StatelessWidget {
  const SubscriptionUsageIndicators({
    required this.group,
    this.refreshFailed = false,
    super.key,
  });

  final SubscriptionGroup group;
  final bool refreshFailed;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final usage = SubscriptionUsage(group.metadata, DateTime.now());
    final (staleTitle, staleWarning) = staleFiguresNotice(
      group.status,
      refreshFailed: refreshFailed,
    );
    Widget metric(
      String id,
      String label,
      String value, {
      double? fraction,
      bool warning = false,
      bool unlimited = false,
    }) {
      return Padding(
        padding: const EdgeInsets.only(top: 18),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Wrap(
              alignment: WrapAlignment.spaceBetween,
              spacing: 16,
              runSpacing: 4,
              children: [
                Text(label, style: TextStyle(color: scheme.onSurfaceVariant)),
                if (unlimited)
                  Icon(
                    CupertinoIcons.infinite,
                    size: 18,
                    color: scheme.onSurfaceVariant,
                    semanticLabel: '$label: $value',
                  )
                else
                  Text(
                    value,
                    style: TextStyle(
                      color: warning ? scheme.error : scheme.onSurface,
                    ),
                  ),
              ],
            ),
            // Unlimited allowances use a full bar without announcing 100%.
            if (unlimited || fraction != null) ...[
              const SizedBox(height: 8),
              ExcludeSemantics(
                excluding: unlimited,
                child: LinearProgressIndicator(
                  key: Key('subscription-$id-progress'),
                  value: unlimited ? 1 : fraction,
                  minHeight: 8,
                  color: warning ? scheme.error : null,
                  semanticsLabel: l10n.remainingSemantics(label, value),
                ),
              ),
            ],
          ],
        ),
      );
    }

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        if (!group.isLocal) ...[
          metric(
            'time',
            l10n.usageTime,
            usage.time,
            warning: usage.expired,
            unlimited: usage.noExpiry,
          ),
          metric(
            'data',
            l10n.usageData,
            usage.data,
            fraction: usage.dataFraction,
            warning: usage.exhausted,
            unlimited: usage.unlimitedData,
          ),
          if (refreshFailed || group.status != 'ready') ...[
            const SizedBox(height: 14),
            Text(
              staleTitle,
              style: TextStyle(
                color: staleWarning
                    ? statusToneColors(context, StatusTone.bad).$1
                    : scheme.onSurfaceVariant,
                fontSize: 13,
              ),
            ),
          ],
        ],
      ],
    );
  }
}
