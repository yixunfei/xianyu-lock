import 'package:flutter/material.dart';

import '../../features/public_space/public_space.dart';
import '../pages/toolbox/toolbox_ui_components.dart';
import 'crypto_tool_widgets.dart';

bool isOptionalSha256Valid(String value) {
  final digest = value.trim();
  return digest.isEmpty || RegExp(r'^[0-9a-fA-F]{64}$').hasMatch(digest);
}

enum ShareOutputKind {
  plaintext,
  encrypted,
  carrier;

  String get uploadKey => 'toolbox.crypto.public_share.upload_$name';
  String get saveKey => 'toolbox.crypto.public_share.save_$name';
}

Future<bool?> confirmPublicOutput(
  BuildContext context, {
  required ShareOutputKind kind,
  required String host,
  required String fileName,
  required String size,
}) => showDialog<bool>(
  context: context,
  barrierDismissible: false,
  builder: (dialog) => AlertDialog(
    scrollable: true,
    title: Text(cryptoToolText(dialog, kind.uploadKey)),
    content: Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      mainAxisSize: MainAxisSize.min,
      children: [
        Text(
          cryptoToolText(
            dialog,
            'toolbox.crypto.public_share.warning_body',
            params: {'provider': host},
          ),
        ),
        const SizedBox(height: 12),
        Text(fileName, maxLines: 4, overflow: TextOverflow.ellipsis),
        Text(size),
      ],
    ),
    actions: [
      TextButton(
        onPressed: () => Navigator.pop(dialog, false),
        child: Text(cryptoToolText(dialog, 'toolbox.crypto.action.cancel')),
      ),
      FilledButton(
        key: const ValueKey('public_output_confirm'),
        onPressed: () => Navigator.pop(dialog, true),
        style: kind == ShareOutputKind.plaintext
            ? FilledButton.styleFrom(
                backgroundColor: Theme.of(dialog).colorScheme.error,
                foregroundColor: Theme.of(dialog).colorScheme.onError,
              )
            : null,
        child: Text(cryptoToolText(dialog, kind.uploadKey)),
      ),
    ],
  ),
);

final class ToolboxPublicSharePanel extends StatelessWidget {
  const ToolboxPublicSharePanel({
    required this.title,
    required this.riskText,
    required this.waitingText,
    required this.uploadLabel,
    required this.uploadingLabel,
    required this.copyLabel,
    required this.openLabel,
    required this.provider,
    required this.providers,
    required this.result,
    required this.busy,
    required this.uploading,
    required this.onProviderChanged,
    required this.onUpload,
    required this.onCopy,
    required this.onOpen,
    required this.formatBytes,
    super.key,
  });

  final String title;
  final String riskText;
  final String waitingText;
  final String uploadLabel;
  final String uploadingLabel;
  final String copyLabel;
  final String openLabel;
  final ToolboxPublicShareProviderId provider;
  final List<ToolboxPublicShareProviderInfo> providers;
  final ToolboxPublicShareResult? result;
  final bool busy;
  final bool uploading;
  final ValueChanged<ToolboxPublicShareProviderId> onProviderChanged;
  final VoidCallback onUpload;
  final VoidCallback onCopy;
  final VoidCallback onOpen;
  final String Function(int bytes) formatBytes;

  @override
  Widget build(BuildContext context) {
    final selected = providers.firstWhere(
      (entry) => entry.id == provider,
      orElse: () => throw StateError('Selected public-space provider missing.'),
    );
    return CryptoToolPreviewFrame(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Row(
            children: <Widget>[
              Icon(
                Icons.public_rounded,
                color: Theme.of(context).colorScheme.primary,
              ),
              const SizedBox(width: 10),
              Expanded(
                child: Text(
                  title,
                  style: Theme.of(context).textTheme.titleSmall,
                ),
              ),
            ],
          ),
          const SizedBox(height: 8),
          _buildNotice(context),
          const SizedBox(height: 10),
          DropdownButtonFormField<ToolboxPublicShareProviderId>(
            key: const ValueKey<String>('public_share_provider_dropdown'),
            initialValue: provider,
            isExpanded: true,
            decoration: InputDecoration(
              labelText: cryptoToolText(
                context,
                'toolbox.crypto.public_share.channel',
              ),
              helperText: cryptoToolText(
                context,
                'toolbox.crypto.public_share.expiry',
                params: <String, Object?>{'expiry': selected.expiryHint},
              ),
              helperMaxLines: 2,
            ),
            items: providers
                .map(
                  (entry) => DropdownMenuItem<ToolboxPublicShareProviderId>(
                    value: entry.id,
                    child: Row(
                      children: <Widget>[
                        Expanded(
                          child: Text(
                            cryptoToolText(context, entry.labelKey),
                            overflow: TextOverflow.ellipsis,
                          ),
                        ),
                      ],
                    ),
                  ),
                )
                .toList(growable: false),
            onChanged: busy || uploading
                ? null
                : (value) {
                    if (value != null) {
                      onProviderChanged(value);
                    }
                  },
          ),
          const SizedBox(height: 10),
          _buildProviderDetails(context, selected),
          const SizedBox(height: 10),
          SizedBox(
            width: double.infinity,
            child: FilledButton.tonalIcon(
              onPressed: busy || uploading ? null : onUpload,
              icon: uploading
                  ? const SizedBox.square(
                      dimension: 18,
                      child: CircularProgressIndicator(strokeWidth: 2),
                    )
                  : const Icon(Icons.cloud_upload_rounded),
              label: Text(uploading ? uploadingLabel : uploadLabel),
            ),
          ),
          const SizedBox(height: 10),
          if (result == null)
            Text(waitingText)
          else
            _buildResult(context, result!),
        ],
      ),
    );
  }

  Widget _buildNotice(BuildContext context) {
    final theme = Theme.of(context);
    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Icon(
          Icons.warning_amber_rounded,
          size: 20,
          color: theme.colorScheme.error,
        ),
        const SizedBox(width: 8),
        Expanded(child: Text(riskText, style: theme.textTheme.bodySmall)),
      ],
    );
  }

  Widget _buildProviderDetails(
    BuildContext context,
    ToolboxPublicShareProviderInfo selected,
  ) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        _buildProviderDetail(
          context,
          icon: Icons.info_outline_rounded,
          textKey: selected.descriptionKey,
          textKeyForTesting: 'public_share_provider_description',
        ),
        const SizedBox(height: 6),
        _buildProviderDetail(
          context,
          icon: Icons.timer_outlined,
          textKey: selected.retentionPolicyKey,
          textKeyForTesting: 'public_share_provider_retention',
        ),
        const SizedBox(height: 6),
        _buildProviderDetail(
          context,
          icon: Icons.public_off_outlined,
          textKey: selected.networkNoticeKey,
          textKeyForTesting: 'public_share_provider_network',
          warning: true,
        ),
      ],
    );
  }

  Widget _buildProviderDetail(
    BuildContext context, {
    required IconData icon,
    required String textKey,
    required String textKeyForTesting,
    bool warning = false,
  }) {
    final theme = Theme.of(context);
    final color = warning
        ? theme.colorScheme.error
        : theme.colorScheme.onSurfaceVariant;
    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Icon(icon, size: 18, color: color),
        const SizedBox(width: 8),
        Expanded(
          child: Text(
            cryptoToolText(context, textKey),
            key: ValueKey<String>(textKeyForTesting),
            style: theme.textTheme.bodySmall?.copyWith(color: color),
          ),
        ),
      ],
    );
  }

  Widget _buildResult(BuildContext context, ToolboxPublicShareResult share) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        CipherVaultSensitiveText(share.url.toString()),
        const SizedBox(height: 8),
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: <Widget>[
            ToolboxInfoPill(
              text: cryptoToolText(
                context,
                providers
                    .firstWhere((entry) => entry.id == share.provider)
                    .labelKey,
              ),
              accent: const Color(0xFF1F7A72),
              backgroundColor: const Color(0xFF1F7A72).withValues(alpha: 0.08),
            ),
            if (share.name.isNotEmpty)
              ToolboxInfoPill(
                text: share.name,
                accent: const Color(0xFF1F7A72),
                backgroundColor: const Color(0xFF1F7A72)
                    .withValues(alpha: 0.08),
              ),
            if (share.sizeBytes != null)
              ToolboxInfoPill(
                text: formatBytes(share.sizeBytes!),
                accent: const Color(0xFF1F7A72),
                backgroundColor: const Color(0xFF1F7A72)
                    .withValues(alpha: 0.08),
              ),
            if (share.expiry case final expiry? when expiry.isNotEmpty)
              ToolboxInfoPill(
                text: expiry,
                accent: const Color(0xFF1F7A72),
                backgroundColor: const Color(0xFF1F7A72)
                    .withValues(alpha: 0.08),
              ),
          ],
        ),
        const SizedBox(height: 10),
        Row(
          children: <Widget>[
            Expanded(
              child: OutlinedButton.icon(
                onPressed: busy ? null : onCopy,
                icon: const Icon(Icons.link_rounded),
                label: Text(copyLabel),
              ),
            ),
            const SizedBox(width: 10),
            IconButton.filledTonal(
              tooltip: openLabel,
              onPressed: busy ? null : onOpen,
              icon: const Icon(Icons.open_in_new_rounded),
            ),
          ],
        ),
      ],
    );
  }
}
