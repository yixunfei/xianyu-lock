import '../../features/crypto_security_hub/crypto_security_hub_view.dart';
import '../../features/crypto_security_hub/hub_dependencies.dart';
import '../../features/crypto_security_hub/hub_models.dart';
import '../../features/otp/otp_tool_page.dart';
import '../../features/dense_text/dense_text_page.dart';
import '../../features/fingerprint_mapping/fingerprint_mapping_page.dart';
import '../../../services/toolbox_crypto_extra_service.dart';
import '../../features/password_generator/password_generator_page.dart';
import 'toolbox_crypto_security_asymmetric.dart';
import 'toolbox_crypto_security_authenticator.dart';
import 'toolbox_crypto_security_content_media.dart';
import 'toolbox_crypto_security_file_crypto.dart';
import 'toolbox_crypto_security_hash_check.dart';
import 'toolbox_crypto_security_hmac.dart';
import 'toolbox_crypto_security_image_capacity.dart';
import 'toolbox_crypto_security_key_files.dart';
import 'toolbox_crypto_security_password_vault.dart';
import 'toolbox_crypto_security_public_space.dart';
import 'toolbox_crypto_security_settings.dart';
import 'toolbox_crypto_security_shamir.dart';
import 'toolbox_crypto_security_steganography.dart';
import 'toolbox_crypto_security_text_crypto.dart';
import 'toolbox_crypto_security_text_steganography.dart';
import 'toolbox_crypto_security_veracrypt.dart';
import '../../features/secure_communication/secure_communication_page.dart';

Widget _buildOtpToolPage(BuildContext _) => OtpToolPage(
  authenticatorBuilder: (_) => buildAuthenticatorRepositoryPanel(),
);

void _openAsymmetricKeyManager(BuildContext context) {
  unawaited(
    Navigator.of(context).push<void>(
      MaterialPageRoute<void>(
        settings: const RouteSettings(name: '/tool/asymmetric'),
        builder: (_) => buildAsymmetricCryptoToolPage(),
      ),
    ),
  );
}

class CryptoSecurityHubPage extends StatelessWidget {
  const CryptoSecurityHubPage({super.key});

  @override
  Widget build(BuildContext context) {
    return CryptoSecurityHubView(
      sectionsBuilder: _buildHubSections,
      settingsPageBuilder: (_) => buildCipherVaultSettingsPage(),
    );
  }
}

List<HubSectionModel> _buildHubSections(BuildContext context) =>
    <HubSectionModel>[
      _buildPrimaryHubSection(context),
      _buildSecretsHubSection(context),
      _buildCryptoHubSection(context),
      _buildVerifyHubSection(context),
    ];

HubSectionModel _buildPrimaryHubSection(
  BuildContext context,
) => HubSectionModel(
  id: 'primary',
  title: cryptoToolText(context, 'cipher_vault.hub.section.primary'),
  modules: <HubModule>[
    HubModule(
      id: 'password_vault',
      icon: Icons.admin_panel_settings_rounded,
      accent: const Color(0xFF7A3F4D),
      title: cryptoToolText(context, 'toolbox.crypto.password_vault.title'),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.password_vault.hub_subtitle',
      ),
      builder: (moduleContext) => buildPasswordVaultPage(
        onManageKeys: () => _openAsymmetricKeyManager(moduleContext),
      ),
    ),
    HubModule(
      id: 'file_crypto',
      actions: [
        HubModule(
          id: 'decrypt_file',
          toolId: 'file_crypto',
          title: cryptoToolText(context, 'cipher_vault.hub.task.decrypt_file'),
          subtitle: cryptoToolText(
            context,
            'cipher_vault.hub.task.decrypt_file_hint',
          ),
          icon: Icons.lock_open_rounded,
          accent: hubAccent,
          builder: (ctx) => buildFileCryptoToolPage(
            initiallyDecrypt: true,
            onManageKeys: () => _openAsymmetricKeyManager(ctx),
          ),
        ),
      ],
      icon: Icons.lock_rounded,
      accent: hubAccent,
      title: cryptoToolText(context, 'toolbox.crypto.file.title'),
      subtitle: cryptoToolText(context, 'toolbox.crypto.file.hub_subtitle'),
      builder: (moduleContext) => buildFileCryptoToolPage(
        onManageKeys: () => _openAsymmetricKeyManager(moduleContext),
      ),
    ),
    HubModule(
      id: 'steganography',
      icon: Icons.hide_image_rounded,
      accent: const Color(0xFF2F6F5E),
      title: cryptoToolText(context, 'cipher_vault.stego.title'),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.stego.hub_subtitle_experimental',
      ),
      builder: (moduleContext) => buildSteganographyToolPage(
        onManageKeys: () => _openAsymmetricKeyManager(moduleContext),
      ),
    ),
    HubModule(
      id: 'text_steganography',
      actions: [
        HubModule(
          id: 'dense_text',
          toolId: 'dense_text',
          title: cryptoToolText(context, 'cipher_vault.hub.task.dense_text'),
          subtitle: cryptoToolText(
            context,
            'cipher_vault.hub.task.dense_text_hint',
          ),
          icon: Icons.short_text_rounded,
          accent: hubAccent,
          builder: (ctx) => const DenseTextPage(),
        ),
      ],
      icon: Icons.subject_rounded,
      accent: const Color(0xFF3F6658),
      title: cryptoToolText(context, 'toolbox.crypto.text_stego.title'),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.text_stego.hub_subtitle',
      ),
      builder: (_) => buildTextSteganographyToolPage(),
    ),
    HubModule(
      id: 'public_space',
      actions: [
        HubModule(
          id: 'download',
          toolId: 'public_space',
          title: cryptoToolText(context, 'cipher_vault.hub.task.download'),
          subtitle: cryptoToolText(
            context,
            'cipher_vault.hub.task.download_hint',
          ),
          icon: Icons.cloud_download_rounded,
          accent: hubAccent,
          builder: (ctx) => buildPublicSpaceToolPage(download: true),
        ),
      ],
      icon: Icons.cloud_sync_rounded,
      accent: const Color(0xFF287052),
      title: cryptoToolText(context, 'toolbox.crypto.public_space.title'),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.public_space.hub_subtitle',
      ),
      builder: (_) => buildPublicSpaceToolPage(),
    ),
    HubModule(
      id: 'secure_communication',
      icon: Icons.forum_rounded,
      accent: const Color(0xFF3B5F77),
      title: cryptoToolText(
        context,
        'toolbox.crypto.secure_communication.title',
      ),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.secure_communication.hub_subtitle',
      ),
      builder: (_) => buildSecureCommunicationPage(),
    ),
  ],
);

HubSectionModel _buildSecretsHubSection(
  BuildContext context,
) => HubSectionModel(
  id: 'secrets',
  title: cryptoToolText(context, 'cipher_vault.hub.section.secrets'),
  modules: <HubModule>[
    HubModule(
      id: 'passwords',
      actions: [
        HubModule(
          id: 'derive',
          toolId: 'passwords',
          title: cryptoToolText(context, 'cipher_vault.hub.task.derive'),
          subtitle: cryptoToolText(
            context,
            'cipher_vault.hub.task.derive_hint',
          ),
          icon: Icons.password_rounded,
          accent: hubAccent,
          builder: (ctx) => const PasswordGeneratorPage(
            initialMode: ToolboxCryptoPasswordMode.derivation,
          ),
        ),
      ],
      icon: Icons.password_rounded,
      accent: const Color(0xFF5E6B2D),
      title: cryptoToolText(context, 'toolbox.crypto.password.title'),
      subtitle: cryptoToolText(context, 'toolbox.crypto.password.hub_subtitle'),
      builder: (_) => const PasswordGeneratorPage(),
    ),
    HubModule(
      id: 'otp',
      icon: Icons.pin_rounded,
      accent: const Color(0xFF2F6F5E),
      title: cryptoToolText(context, 'toolbox.crypto.otp.title'),
      subtitle: cryptoToolText(context, 'toolbox.crypto.otp.hub_subtitle'),
      builder: _buildOtpToolPage,
    ),
    HubModule(
      id: 'key_files',
      icon: Icons.vpn_key_rounded,
      accent: const Color(0xFF6D5E9C),
      title: cryptoToolText(context, 'toolbox.crypto.keyfile.title'),
      subtitle: cryptoToolText(context, 'toolbox.crypto.keyfile.hub_subtitle'),
      builder: (_) => buildKeyFileManagerPage(),
    ),
    HubModule(
      id: 'fingerprint_mapping',
      icon: Icons.fingerprint_rounded,
      accent: const Color(0xFF316B75),
      title: cryptoToolText(context, 'toolbox.crypto.mapping.title'),
      subtitle: cryptoToolText(context, 'toolbox.crypto.mapping.subtitle'),
      builder: (_) => const FingerprintMappingPage(),
    ),
    HubModule(
      id: 'shamir',
      icon: Icons.call_split_rounded,
      accent: const Color(0xFF7A4E86),
      title: cryptoToolText(context, 'toolbox.crypto.shamir.title'),
      subtitle: cryptoToolText(context, 'toolbox.crypto.shamir.hub_subtitle'),
      builder: (_) => buildShamirToolPage(),
    ),
  ],
);

HubSectionModel _buildCryptoHubSection(BuildContext context) => HubSectionModel(
  id: 'crypto',
  title: cryptoToolText(context, 'cipher_vault.hub.section.crypto'),
  modules: <HubModule>[
    HubModule(
      id: 'text_crypto',
      actions: [
        HubModule(
          id: 'decrypt_text',
          toolId: 'text_crypto',
          title: cryptoToolText(context, 'cipher_vault.hub.task.decrypt_text'),
          subtitle: cryptoToolText(
            context,
            'cipher_vault.hub.task.decrypt_text_hint',
          ),
          icon: Icons.text_snippet_rounded,
          accent: hubAccent,
          builder: (ctx) => buildTextCryptoToolPage(
            initiallyDecrypt: true,
            onManageKeys: () => _openAsymmetricKeyManager(ctx),
          ),
        ),
      ],
      icon: Icons.text_fields_rounded,
      accent: hubAccent,
      title: cryptoToolText(context, 'toolbox.crypto.text.title'),
      subtitle: cryptoToolText(context, 'toolbox.crypto.text.hub_subtitle'),
      builder: (ctx) => buildTextCryptoToolPage(
        onManageKeys: () => _openAsymmetricKeyManager(ctx),
      ),
    ),
    HubModule(
      id: 'content_media',
      icon: Icons.graphic_eq_rounded,
      accent: const Color(0xFF315F92),
      title: cryptoToolText(context, 'toolbox.crypto.content_media.title'),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.content_media.hub_subtitle',
      ),
      builder: (moduleContext) => buildContentMediaToolPage(
        onManageKeys: () => _openAsymmetricKeyManager(moduleContext),
      ),
    ),
    HubModule(
      id: 'asymmetric',
      actions: [
        HubModule(
          id: 'verify',
          toolId: 'asymmetric',
          title: cryptoToolText(context, 'cipher_vault.hub.task.verify'),
          subtitle: cryptoToolText(
            context,
            'cipher_vault.hub.task.verify_hint',
          ),
          icon: Icons.verified_rounded,
          accent: hubAccent,
          builder: (ctx) => buildAsymmetricCryptoToolPage(signVerify: true),
        ),
      ],
      icon: Icons.key_rounded,
      accent: const Color(0xFF6D5E9C),
      title: cryptoToolText(context, 'toolbox.crypto.asymmetric.title'),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.asymmetric.hub_subtitle',
      ),
      builder: (_) => buildAsymmetricCryptoToolPage(),
    ),
    HubModule(
      id: 'veracrypt',
      icon: Icons.enhanced_encryption_rounded,
      accent: const Color(0xFF315F92),
      title: cryptoToolText(context, 'toolbox.crypto.veracrypt.title'),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.hub_subtitle',
      ),
      builder: (_) => buildVeraCryptToolPage(),
    ),
  ],
);

HubSectionModel _buildVerifyHubSection(BuildContext context) => HubSectionModel(
  id: 'verify',
  title: cryptoToolText(context, 'cipher_vault.hub.section.verify'),
  modules: <HubModule>[
    HubModule(
      id: 'hash',
      actions: [
        HubModule(
          id: 'file_hash',
          toolId: 'hash',
          title: cryptoToolText(context, 'cipher_vault.hub.task.file_hash'),
          subtitle: cryptoToolText(
            context,
            'cipher_vault.hub.task.file_hash_hint',
          ),
          icon: Icons.fact_check_rounded,
          accent: hubAccent,
          builder: (ctx) => buildHashCheckToolPage(file: true),
        ),
      ],
      icon: Icons.tag_rounded,
      accent: const Color(0xFF4B7A4F),
      title: cryptoToolText(context, 'toolbox.crypto.hash.title'),
      subtitle: cryptoToolText(context, 'toolbox.crypto.hash.hub_subtitle'),
      builder: (_) => buildHashCheckToolPage(),
    ),
    HubModule(
      id: 'hmac',
      icon: Icons.verified_user_rounded,
      accent: const Color(0xFF8A5A2B),
      title: cryptoToolText(context, 'toolbox.crypto.hmac.title'),
      subtitle: cryptoToolText(context, 'toolbox.crypto.hmac.hub_subtitle'),
      builder: (_) => buildHmacToolPage(),
    ),
    HubModule(
      id: 'image_capacity',
      icon: Icons.photo_size_select_large_rounded,
      accent: const Color(0xFF6F5A2A),
      title: cryptoToolText(context, 'cipher_vault.image_capacity.title'),
      subtitle: cryptoToolText(context, 'cipher_vault.image_capacity.subtitle'),
      builder: (_) => buildImageCapacityToolPage(),
    ),
  ],
);
