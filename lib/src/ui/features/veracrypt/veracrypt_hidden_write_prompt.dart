import '../../../features/veracrypt/infrastructure/service/veracrypt_hidden_protection.dart';
import 'veracrypt_page_base.dart';
import 'veracrypt_page_dependencies.dart';
import 'veracrypt_source_picker.dart';

mixin VeraCryptHiddenWritePrompt<T extends VeraCryptPageConfig>
    on VeraCryptPageStateBase<T> {
  @override
  Future<ToolboxVeraCryptSessionOpenResult> openVeraCryptWithWritePolicy({
    required ToolboxVeraCryptVolumeTarget target,
    VeraCryptContainerAccessLease? lease,
    required Future<ToolboxVeraCryptSessionOpenResult> Function(
      VeraCryptHiddenProtection?,
      bool,
    )
    open,
  }) => _openWithPolicy(this, target: target, lease: lease, open: open);
}

/// Acquires separate protection material for one write session, then disposes
/// it even when authentication or opening the stable container handle fails.
Future<ToolboxVeraCryptSessionOpenResult> _openWithPolicy(
  VeraCryptPageStateBase state, {
  required ToolboxVeraCryptVolumeTarget target,
  VeraCryptContainerAccessLease? lease,
  required Future<ToolboxVeraCryptSessionOpenResult> Function(
    VeraCryptHiddenProtection? protection,
    bool unprotected,
  )
  open,
}) async {
  if (target == ToolboxVeraCryptVolumeTarget.hidden) return open(null, false);
  final epoch = state.veraCryptOperationEpoch;
  NativeCryptoCredentialResult? credential;
  ToolboxVeraCryptKeyFileInspectionResult? keyFile;
  var transferred = false;
  try {
    final options = await _choosePolicy(state);
    if (options == null || !state.veraCryptIsOperationCurrent(epoch)) {
      throw const ToolboxVeraCryptOperationCancelledException();
    }
    if (options.protect) {
      if (options.keyFile) {
        keyFile = await _pickProtectionKeyFile(state);
        if (keyFile == null) {
          throw const ToolboxVeraCryptOperationCancelledException();
        }
      }
      if (!state.mounted || !state.veraCryptIsOperationCurrent(epoch)) {
        throw const ToolboxVeraCryptOperationCancelledException();
      }
      credential = await state.veraCryptCredential.prompt(
        context: state.context,
        argon2MemoryKib: 128 * 1024,
        confirmation: false,
        allowEmpty: keyFile != null,
        minimumUnicodeScalars: 0,
        purpose: NativeCryptoCredentialPurpose.veraCryptUnlock,
      );
      if (!credential.accepted || !state.veraCryptIsOperationCurrent(epoch)) {
        throw const ToolboxVeraCryptOperationCancelledException();
      }
    }
    transferred = true;
    return await open(
      options.protect
          ? VeraCryptHiddenProtection(
              credential: credential?.credential,
              pim: options.pim,
              keyFile: keyFile,
            )
          : null,
      !options.protect,
    );
  } finally {
    credential?.dispose();
    keyFile?.disposeSensitive();
    if (!transferred) await lease?.close();
  }
}

Future<ToolboxVeraCryptKeyFileInspectionResult?> _pickProtectionKeyFile(
  VeraCryptPageStateBase state,
) async {
  final file = await pickVeraCryptOpenFilePurposeBound(
    interactionCoordinator: state.veraCryptOpenPickerCoordinator,
    purpose: 'veracrypt-hidden-protection-key-file',
    pickerForTesting: state.widget.openPickerForTesting,
  );
  if (file == null) return null;
  return state.veraCryptService.inspectKeyFile(
    file: File(file.path),
    fileName: file.name,
    fileSize: file.size,
  );
}

typedef _Policy = ({bool protect, bool keyFile, int pim});

Future<_Policy?> _choosePolicy(VeraCryptPageStateBase state) async {
  final pim = TextEditingController(text: '0');
  var useKeyFile = false;
  try {
    return await showDialog<_Policy>(
      context: state.context,
      builder: (context) => StatefulBuilder(
        builder: (context, update) {
          String text(String suffix) => cryptoToolText(
            context,
            'toolbox.crypto.veracrypt.protection.$suffix',
          );
          return AlertDialog(
            title: Text(text('title')),
            content: SingleChildScrollView(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  Text(text('description')),
                  TextField(
                    controller: pim,
                    keyboardType: TextInputType.number,
                    onChanged: (_) => update(() {}),
                    decoration: InputDecoration(labelText: text('pim')),
                  ),
                  CheckboxListTile(
                    value: useKeyFile,
                    title: Text(text('keyfile')),
                    onChanged: (value) =>
                        update(() => useKeyFile = value ?? false),
                  ),
                ],
              ),
            ),
            actions: [
              TextButton(
                onPressed: () => Navigator.pop(context),
                child: Text(
                  MaterialLocalizations.of(context).cancelButtonLabel,
                ),
              ),
              TextButton(
                onPressed: () => Navigator.pop(context, (
                  protect: false,
                  keyFile: false,
                  pim: 0,
                )),
                child: Text(text('absent')),
              ),
              FilledButton(
                onPressed:
                    (int.tryParse(pim.text.trim()) ?? -1) < 0 ||
                        (int.tryParse(pim.text.trim()) ?? 5001) > 5000
                    ? null
                    : () {
                        final parsed = int.tryParse(pim.text.trim());
                        if (parsed == null || parsed < 0 || parsed > 5000) {
                          return;
                        }
                        Navigator.pop(context, (
                          protect: true,
                          keyFile: useKeyFile,
                          pim: parsed,
                        ));
                      },
                child: Text(text('protect')),
              ),
            ],
          );
        },
      ),
    );
  } finally {
    // The route may still be animating out when showDialog resolves.
    WidgetsBinding.instance.addPostFrameCallback((_) => pim.dispose());
  }
}
