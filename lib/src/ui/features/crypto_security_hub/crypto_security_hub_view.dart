import 'dart:io';

import 'package:flutter/services.dart';

import 'hub_dependencies.dart';
import 'saved_outputs_page.dart';
import 'hub_models.dart';
import 'hub_quick_access.dart';
import 'hub_sections.dart';

Future<void> _saveShortcut(BuildContext context, Future<bool> save) async {
  if (!await save && context.mounted) {
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(
          cryptoToolText(context, 'cipher_vault.settings.display.save_failed'),
        ),
      ),
    );
  }
}

class CryptoSecurityHubView extends StatelessWidget {
  const CryptoSecurityHubView({
    required this.sectionsBuilder,
    required this.settingsPageBuilder,
    super.key,
  });

  final HubSectionsBuilder sectionsBuilder;
  final WidgetBuilder settingsPageBuilder;

  @override
  Widget build(BuildContext context) {
    final controller = CipherVaultSettingsScope.of(context);
    final colorScheme = Theme.of(context).colorScheme;
    final sections = sectionsBuilder(context);
    final allModules = <HubModule>[
      for (final section in sections)
        for (final module in section.modules) ...[module, ...module.actions],
    ];
    final modulesById = <String, HubModule>{
      for (final module in allModules) module.id: module,
    };
    final quickModules = <HubModule>[
      for (final id in controller.quickModuleIds)
        if (modulesById[id] != null) modulesById[id]!,
    ];
    Future<void> search() async {
      if (ModalRoute.of(context)?.isCurrent == false) return;
      final selected = await Navigator.of(context).push<HubModule>(
        MaterialPageRoute(builder: (_) => _ToolSearch(modules: allModules)),
      );
      if (context.mounted && ModalRoute.of(context)?.isCurrent == true) {
        selected?.open(context);
      }
    }

    return CallbackShortcuts(
      bindings: {
        const SingleActivator(LogicalKeyboardKey.keyK, control: true): search,
        const SingleActivator(LogicalKeyboardKey.keyK, meta: true): search,
      },
      child: Focus(
        autofocus: true,
        child: CipherVaultToolPage(
          title: cryptoToolText(context, 'cipher_vault.app.title'),
          subtitle: cryptoToolText(context, 'cipher_vault.app.subtitle'),
          showPageHeader: false,
          appBarActions: <Widget>[
            if (Platform.isAndroid || Platform.isIOS)
              IconButton(
                tooltip: cryptoToolText(
                  context,
                  'toolbox.crypto.outputs.title',
                ),
                icon: const Icon(Icons.folder_open_rounded),
                onPressed: () => Navigator.of(context).push(
                  MaterialPageRoute<void>(
                    builder: (_) => const SavedOutputsPage(),
                  ),
                ),
              ),
            IconButton(
              tooltip: cryptoToolText(
                context,
                'cipher_vault.settings.open_tooltip',
              ),
              icon: const Icon(Icons.settings_rounded),
              onPressed: () => Navigator.of(context)
                  .push(MaterialPageRoute<void>(builder: settingsPageBuilder)),
            ),
          ],
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Material(
                color: colorScheme.surfaceContainerHigh,
                borderRadius: BorderRadius.circular(28),
                child: InkWell(
                  key: const ValueKey('hub_search_tools'),
                  customBorder: const StadiumBorder(),
                  onTap: search,
                  child: Padding(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 14,
                      vertical: 10,
                    ),
                    child: Row(
                      children: [
                        ClipRRect(
                          borderRadius: BorderRadius.circular(10),
                          child: Image.asset(
                            'logo.png',
                            width: 36,
                            height: 36,
                            errorBuilder: (_, _, _) =>
                                const Icon(Icons.shield_rounded),
                          ),
                        ),
                        const SizedBox(width: 12),
                        Expanded(
                          child: Text(
                            cryptoToolText(
                              context,
                              'cipher_vault.hub.search_hint',
                            ),
                            style: Theme.of(context).textTheme.bodyMedium,
                          ),
                        ),
                        const SizedBox(width: 8),
                        const Icon(Icons.search_rounded),
                      ],
                    ),
                  ),
                ),
              ),
              const SizedBox(height: 8),
              _buildBoundaryNote(context, colorScheme),
              const SizedBox(height: 8),
              QuickAccessSection(
                modules: quickModules,
                onAdd: () => _showAddQuickModuleSheet(context, allModules),
                onRemove: (id) =>
                    _saveShortcut(context, controller.removeQuickModule(id)),
                onMove: (id, delta) => _saveShortcut(
                  context,
                  controller.moveQuickModule(id, delta),
                ),
              ),
              const SizedBox(height: 18),
              for (final section in sections) ...<Widget>[
                HubSection(
                  id: section.id,
                  title: section.title,
                  modules: section.modules,
                  collapsed: controller.collapsedHubSectionIds.contains(
                    section.id,
                  ),
                  onToggle: (collapsed) =>
                      controller.setHubSectionCollapsed(section.id, collapsed),
                ),
                const SizedBox(height: 18),
              ],
            ],
          ),
        ),
      ),
    );
  }

  Widget _buildBoundaryNote(BuildContext context, ColorScheme colorScheme) {
    final title = cryptoToolText(context, 'cipher_vault.hub.boundary_title');
    return Material(
      color: colorScheme.secondaryContainer.withValues(alpha: 0.36),
      borderRadius: BorderRadius.circular(ToolboxUiTokens.cardRadius),
      child: InkWell(
        borderRadius: BorderRadius.circular(ToolboxUiTokens.cardRadius),
        onTap: () => showCryptoInfoSheet(
          context,
          title: title,
          description: cryptoToolText(
            context,
            'cipher_vault.hub.boundary_note',
          ),
        ),
        child: Container(
          constraints: const BoxConstraints(minHeight: 48),
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 6),
          child: Row(
            children: [
              Icon(
                Icons.security_rounded,
                size: 20,
                color: colorScheme.primary,
              ),
              const SizedBox(width: 10),
              Expanded(
                child: Text(
                  title,
                  style: Theme.of(context).textTheme.titleSmall
                      ?.copyWith(fontWeight: FontWeight.w700),
                ),
              ),
              Icon(
                Icons.help_outline_rounded,
                size: 19,
                color: colorScheme.onSurfaceVariant,
              ),
            ],
          ),
        ),
      ),
    );
  }

  void _showAddQuickModuleSheet(
    BuildContext context,
    List<HubModule> allModules,
  ) {
    final controller = CipherVaultSettingsScope.of(context);
    final pinnedIds = controller.quickModuleIds.toSet();
    final availableModules = allModules
        .where((module) => !pinnedIds.contains(module.id))
        .toList(growable: false);
    showModalBottomSheet<void>(
      context: context,
      showDragHandle: true,
      isScrollControlled: true,
      useSafeArea: true,
      builder: (sheetContext) => HubAddQuickModuleSheet(
        modules: availableModules,
        onAdd: (id) => _saveShortcut(context, controller.addQuickModule(id)),
      ),
    );
  }
}

class HubAddQuickModuleSheet extends StatelessWidget {
  const HubAddQuickModuleSheet({
    required this.modules,
    required this.onAdd,
    super.key,
  });

  final List<HubModule> modules;
  final Future<void> Function(String moduleId) onAdd;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Padding(
      padding: const EdgeInsets.fromLTRB(18, 0, 18, 18),
      child: ConstrainedBox(
        constraints: BoxConstraints(
          maxHeight: MediaQuery.sizeOf(context).height * 0.72,
        ),
        child: ListView(
          shrinkWrap: true,
          children: <Widget>[
            Text(
              cryptoToolText(context, 'cipher_vault.hub.quick.sheet_title'),
              style: theme.textTheme.titleMedium?.copyWith(
                fontWeight: FontWeight.w800,
              ),
            ),
            const SizedBox(height: 4),
            Text(
              cryptoToolText(context, 'cipher_vault.hub.quick.sheet_subtitle'),
              style: theme.textTheme.bodySmall?.copyWith(
                color: theme.colorScheme.onSurfaceVariant,
                height: 1.35,
              ),
            ),
            const SizedBox(height: 14),
            if (modules.isEmpty)
              Center(
                child: Text(
                  cryptoToolText(context, 'cipher_vault.hub.quick.all_added'),
                  textAlign: TextAlign.center,
                  style: theme.textTheme.bodyMedium?.copyWith(
                    color: theme.colorScheme.onSurfaceVariant,
                  ),
                ),
              )
            else
              _buildModuleList(context, theme),
          ],
        ),
      ),
    );
  }

  Widget _buildModuleList(BuildContext context, ThemeData theme) {
    return ListView.separated(
      primary: false,
      physics: const NeverScrollableScrollPhysics(),
      shrinkWrap: true,
      itemCount: modules.length,
      separatorBuilder: (_, _) => const SizedBox(height: 8),
      itemBuilder: (itemContext, index) {
        final module = modules[index];
        return Material(
          color: theme.colorScheme.surfaceContainerLowest,
          borderRadius: BorderRadius.circular(ToolboxUiTokens.cardRadius),
          child: ListTile(
            shape: RoundedRectangleBorder(
              borderRadius: BorderRadius.circular(ToolboxUiTokens.cardRadius),
              side: BorderSide(color: module.accent.withValues(alpha: 0.18)),
            ),
            leading: CircleAvatar(
              backgroundColor: module.accent.withValues(alpha: 0.12),
              foregroundColor: module.accent,
              child: Icon(module.icon),
            ),
            title: CryptoInfoTitle(
              title: module.title,
              description: module.subtitle,
              style: theme.textTheme.titleSmall,
            ),
            trailing: const Icon(Icons.add_rounded),
            onTap: () {
              unawaited(onAdd(module.id));
              Navigator.of(context).pop();
            },
          ),
        );
      },
    );
  }
}

class _ToolSearch extends StatefulWidget {
  const _ToolSearch({required this.modules});
  final List<HubModule> modules;
  @override
  State<_ToolSearch> createState() => _ToolSearchState();
}

class _ToolSearchState extends State<_ToolSearch> {
  String _query = '';
  final _field = TextEditingController();
  @override
  void dispose() {
    _field.dispose();
    super.dispose();
  }

  static const _aliases = {
    'otp': 'otp totp hotp 验证码 动态口令 2fa authenticator',
    'asymmetric': '私钥 公钥 ml-dsa ecc sm2',
    'verify': '签名 验签 验证签名 sign verifysignature',
    'passwords': '生成密码 密码生成 generatepassword',
    'derive': '派生 密码派生 derivepassword derivation',
    'password_vault': '找密码 密码管理 密码库 导入密码 findpassword passwordvault',
    'file_crypto': '加密文件 encryptfile',
    'decrypt_file': '文件解密 打开.vsc .vsc decryptfile',
    'text_crypto': '加密文本 加密文字 文字加密 encrypttext',
    'decrypt_text': '文本解密 文字解密 解密文字 decrypttext',
    'file_hash': '校验文件 文件摘要 核对文件 verifyfile checksum',
    'hash': '摘要 校验 哈希 hash sha256 sha-256 md5',
    'key_files': '密钥文件 keyfile',
    'fingerprint_mapping': '指纹密钥映射 指纹口令 人脸验证 人脸识别 面容识别 生物识别 fingerprint biometric faceid facerecognition touchid hello',
    'shamir': '分片 秘密分享 shares',
    'text_steganography': '文本隐写 把内容藏进文本 irsc',
    'dense_text': '高容量 dense unicode',
    'steganography': '图片隐写 媒体隐写 把内容藏入现有图片 hide-image',
    'content_media': '内容转图片 内容转音频 把内容编码成新图片 生成音频 png wav',
    'public_space': '上传 share upload',
    'download': '下载 download',
    'secure_communication': '配对 聊天 我收到了邀请 pair chat invitation',
    'veracrypt': '加密卷 容器 volume',
  };

  String _normalize(String value) =>
      value.toLowerCase().replaceAll(RegExp(r'\s+'), '');

  int _rank(HubModule module, String query) {
    if (query.isEmpty) return 0;
    final title = _normalize(module.title);
    final aliases = (_aliases[module.id] ?? '').split(' ');
    if (title == query) return 0;
    if (aliases.contains(query)) return 1;
    if (title.contains(query)) return 2;
    if (module.id.contains(query) ||
        aliases.any((word) => word.contains(query))) {
      return 3;
    }
    return _normalize(module.subtitle).contains(query) ? 4 : 5;
  }

  List<HubModule> _matches(String query) =>
      widget.modules.where((m) => _rank(m, query) < 5).toList()..sort((a, b) {
        final rank = _rank(a, query).compareTo(_rank(b, query));
        return rank == 0
            ? widget.modules.indexOf(a).compareTo(widget.modules.indexOf(b))
            : rank;
      });

  @override
  Widget build(BuildContext context) {
    final matches = _matches(_query);
    return Scaffold(
      appBar: AppBar(
        title: TextField(
          autofocus: true,
          key: const ValueKey('tool_search_field'),
          controller: _field,
          decoration: InputDecoration(
            hintText: cryptoToolText(context, 'cipher_vault.hub.search'),
            border: InputBorder.none,
            suffixIcon: _query.isEmpty
                ? null
                : IconButton(
                    tooltip: cryptoToolText(
                      context,
                      'toolbox.crypto.common.clear',
                    ),
                    onPressed: () {
                      _field.clear();
                      setState(() => _query = '');
                    },
                    icon: const Icon(Icons.clear_rounded),
                  ),
          ),
          enableIMEPersonalizedLearning: false,
          autocorrect: false,
          enableSuggestions: false,
          onChanged: (value) => setState(() => _query = _normalize(value)),
          onSubmitted: (value) {
            final query = _normalize(value);
            final current = _matches(query);
            if (current.isNotEmpty &&
                query.isNotEmpty &&
                (current.length == 1 ||
                    _rank(current.first, query) < _rank(current[1], query))) {
              Navigator.pop(context, current.first);
            }
          },
        ),
      ),
      body: SafeArea(
        child: matches.isEmpty
            ? ListView(
                padding: const EdgeInsets.all(20),
                children: [
                  Text(cryptoToolText(context, 'cipher_vault.hub.no_match')),
                  const SizedBox(height: 12),
                  Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    children: [
                      for (final module in widget.modules)
                        if (const {
                          'decrypt_file',
                          'file_hash',
                          'otp',
                          'password_vault',
                        }.contains(module.id))
                          ActionChip(
                            label: Text(module.title),
                            onPressed: () => Navigator.pop(context, module),
                          ),
                    ],
                  ),
                ],
              )
            : ListView.separated(
                keyboardDismissBehavior:
                    ScrollViewKeyboardDismissBehavior.onDrag,
                padding: const EdgeInsets.all(16),
                itemCount: matches.length,
                separatorBuilder: (_, _) => const SizedBox(height: 10),
                itemBuilder: (context, index) {
                  final module = matches[index];
                  final kind = switch (module.routeId) {
                    'public_space' ||
                    'secure_communication' ||
                    'file_crypto' ||
                    'content_media' ||
                    'steganography' => 'cipher_vault.hub.network_option',
                    'text_steganography' ||
                    'dense_text' => 'cipher_vault.hub.experimental',
                    _ => 'cipher_vault.hub.offline',
                  };
                  return Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Row(
                        children: [
                          Expanded(
                            child: Text(
                              [
                                cryptoToolText(context, kind),
                                if (module.routeId == 'steganography')
                                  cryptoToolText(
                                    context,
                                    'cipher_vault.hub.experimental',
                                  ),
                              ].join(' · '),
                              style: Theme.of(context).textTheme.labelMedium,
                            ),
                          ),
                          if (!CipherVaultSettingsScope.of(context)
                              .quickModuleIds
                              .contains(module.id))
                            IconButton(
                              tooltip: cryptoToolText(
                                context,
                                'cipher_vault.hub.quick.add_tooltip',
                              ),
                              onPressed: () => _saveShortcut(
                                context,
                                CipherVaultSettingsScope.of(context)
                                    .addQuickModule(module.id),
                              ),
                              icon: const Icon(Icons.push_pin_outlined),
                            ),
                        ],
                      ),
                      const SizedBox(height: 4),
                      CryptoSecurityModuleCard(
                        module: module,
                        onTap: () => Navigator.pop(context, module),
                      ),
                    ],
                  );
                },
              ),
      ),
    );
  }
}
