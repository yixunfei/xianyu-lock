import '../../../i18n/app_i18n.dart';

import 'package:flutter/material.dart';

/// Presentation destinations only; switching never changes runtime admission.
enum SecureCommunicationDestination {
  conversation,
  pairing,
  channels,
  history,
  security;

  String label(BuildContext context) => switch (this) {
    conversation => AppI18n(
      Localizations.localeOf(context).languageCode,
    ).t('toolbox.crypto.secure_communication.session_picker.conversation'),
    pairing => AppI18n(
      Localizations.localeOf(context).languageCode,
    ).t('toolbox.crypto.secure_communication.destination.pairing_identity'),
    channels => AppI18n(
      Localizations.localeOf(context).languageCode,
    ).t('toolbox.crypto.secure_communication.destination.channels'),
    history => AppI18n(
      Localizations.localeOf(context).languageCode,
    ).t('toolbox.crypto.secure_communication.destination.history_recovery'),
    security => AppI18n(
      Localizations.localeOf(context).languageCode,
    ).t('toolbox.crypto.secure_communication.destination.security_diagnostics'),
  };

  String description(BuildContext context) => switch (this) {
    conversation => AppI18n(Localizations.localeOf(context).languageCode).t(
      'toolbox.crypto.secure_communication.destination.choose_a_conversation_compose_an_encrypted_message',
    ),
    pairing => AppI18n(Localizations.localeOf(context).languageCode).t(
      'toolbox.crypto.secure_communication.destination.prepare_your_identity_exchange_invitations_then_compare',
    ),
    channels => AppI18n(Localizations.localeOf(context).languageCode).t(
      'toolbox.crypto.secure_communication.destination.select_a_transport_and_configure_its_connection',
    ),
    history => AppI18n(Localizations.localeOf(context).languageCode).t(
      'toolbox.crypto.secure_communication.destination.review_sends_verify_pending_inbox_items_and',
    ),
    security => AppI18n(Localizations.localeOf(context).languageCode).t(
      'toolbox.crypto.secure_communication.destination.manage_the_security_profile_runtime_requirements_and',
    ),
  };

  IconData get icon => switch (this) {
    conversation => Icons.forum_outlined,
    pairing => Icons.person_add_alt_1_outlined,
    channels => Icons.settings_ethernet_outlined,
    history => Icons.history_outlined,
    security => Icons.shield_outlined,
  };
}

final class SecureCommunicationNavigation extends InheritedWidget {
  const SecureCommunicationNavigation({
    required this.selected,
    required this.onSelected,
    required super.child,
    super.key,
  });

  final SecureCommunicationDestination selected;
  final ValueChanged<SecureCommunicationDestination> onSelected;

  static SecureCommunicationNavigation? maybeOf(BuildContext context) => context
      .dependOnInheritedWidgetOfExactType<SecureCommunicationNavigation>();

  @override
  bool updateShouldNotify(SecureCommunicationNavigation oldWidget) =>
      oldWidget.selected != selected || oldWidget.onSelected != onSelected;
}

/// Keeps one element tree for channel owners, drafts and pending operations.
/// Hidden controls cannot retain keyboard focus or appear in accessibility.
final class SecureCommunicationDestinationView extends StatelessWidget {
  const SecureCommunicationDestinationView({
    required this.destinations,
    required this.child,
    super.key,
  });

  final Set<SecureCommunicationDestination> destinations;
  final Widget child;

  @override
  Widget build(BuildContext context) {
    final navigation = SecureCommunicationNavigation.maybeOf(context);
    final visible =
        navigation == null || destinations.contains(navigation.selected);
    return Offstage(
      offstage: !visible,
      child: ExcludeFocus(
        excluding: !visible,
        child: TickerMode(enabled: visible, child: child),
      ),
    );
  }
}
