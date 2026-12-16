import '../../shared/crypto_local_search.dart';
import '../../shared/crypto_picker/crypto_picker_formatters.dart';

import 'dart:async';
import 'dart:io';
import 'dart:ui' show ViewFocusEvent, ViewFocusState;

import 'package:flutter/material.dart';
import 'package:path/path.dart' as path;

import '../../../services/secure_input/high_risk_session_policy.dart';
import '../../../services/secure_input/secure_input_runtime.dart';
import '../../../services/toolbox_picker_interaction.dart';
import '../../pages/toolbox_tool_shell.dart';
import '../../shared/crypto_picker/crypto_android_document_save.dart';
import '../../shared/crypto_picker/crypto_open_picker.dart';
import '../../shared/crypto_picker/crypto_save_support.dart';
import '../../shared/crypto_tool_widgets.dart';
import '../../shared/sensitive_ui_operation_epoch.dart';
import 'saved_outputs_store.dart';

class SavedOutputsPage extends StatefulWidget {
  const SavedOutputsPage({super.key, this.store = const SavedOutputsStore()});
  final SavedOutputsStore store;
  @override
  State<SavedOutputsPage> createState() => _SavedOutputsPageState();
}

class _SavedOutputsPageState extends State<SavedOutputsPage>
    with WidgetsBindingObserver {
  final _picker = createCryptoPickerInteractionCoordinator();
  final _boundary = ToolboxPickerSoftBoundaryGuard();
  List<SavedOutput> _items = const [];
  String _query = '';
  SavedOutputFolder? _folder;
  SavedOutput? _deleting;
  int? _listingSession;
  bool _busy = false, _exporting = false, _incomplete = false;
  int _epoch = 0, _visible = 25;
  String? _status;

  String _t(String key) =>
      cryptoToolText(context, 'toolbox.crypto.outputs.$key');

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    final lifecycle = WidgetsBinding.instance.lifecycleState;
    if (lifecycle != null) {
      _picker.updateLifecycle(cryptoPickerHostLifecycle(lifecycle));
    }
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) unawaited(_refresh());
    });
  }

  @override
  void dispose() {
    _epoch++;
    WidgetsBinding.instance.removeObserver(this);
    _boundary.dispose();
    _picker.dispose();
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    _picker.updateLifecycle(cryptoPickerHostLifecycle(state));
    if (state == AppLifecycleState.resumed) return;
    if (!preserveSensitiveUiForPickerLifecycle(
      state: state,
      guard: _boundary,
      coordinators: [_picker],
      shouldClearAfterAbandonment: _abandoned,
      onAbandoned: _clear,
    )) {
      _clear();
    }
  }

  @override
  void didChangeViewFocus(ViewFocusEvent event) {
    if (!mounted || event.viewId != View.of(context).viewId) return;
    final focused = event.state == ViewFocusState.focused;
    _picker.updateViewFocused(focused);
    if (!focused &&
        !preserveSensitiveUiForPickerFocus(
          focused: focused,
          guard: _boundary,
          coordinators: [_picker],
          shouldClearAfterAbandonment: _abandoned,
          onAbandoned: _clear,
        )) {
      _clear();
    }
  }

  bool _abandoned() =>
      mounted &&
      !_picker.hostReady &&
      !_boundary.hasControlledBoundary([_picker]);

  void _clear() {
    if (!mounted) return;
    _epoch++;
    _picker.reset();
    setState(() {
      _items = const [];
      _query = '';
      _folder = null;
      _listingSession = null;
      _deleting = null;
      _status = _exporting ? 'uncertain' : 'refresh';
      _busy = false;
      _exporting = false;
      _incomplete = false;
    });
  }

  Future<void> _run(
    Future<void> Function(bool Function()) action, {
    bool exporting = false,
  }) async {
    if (_busy) return;
    final epoch = ++_epoch;
    final session = SecureInputRuntime.sessionInvalidationGeneration;
    final route = ModalRoute.of(context);
    bool current() =>
        mounted &&
        epoch == _epoch &&
        (route?.isCurrent ?? true) &&
        _picker.hostReady &&
        session == SecureInputRuntime.sessionInvalidationGeneration &&
        HighRiskSessionPolicy.canUseSensitiveSurface;
    setState(() {
      _busy = true;
      _exporting = exporting;
      _deleting = null;
      _status = null;
    });
    try {
      if (current()) await action(current);
    } on Object {
      if (current()) setState(() => _status = 'failed');
    } finally {
      if (mounted && epoch == _epoch) {
        if (!current()) {
          _clear();
        } else {
          setState(() {
            _busy = false;
            _exporting = false;
          });
        }
      }
    }
  }

  Future<void> _refresh() => _run((current) async {
    final list = await widget.store.list(current);
    if (current()) {
      setState(() {
        _items = list.items;
        _listingSession = SecureInputRuntime.sessionInvalidationGeneration;
        _incomplete = list.incomplete;
        _visible = 25;
      });
    }
  });

  bool _acceptListedItem(SavedOutput item) {
    if (_listingSession == SecureInputRuntime.sessionInvalidationGeneration &&
        _items.contains(item)) {
      return true;
    }
    _clear();
    return false;
  }

  Future<void> _delete(SavedOutput item) async {
    if (!identical(_deleting, item)) return;
    if (!_acceptListedItem(item)) return;
    await _run((current) async {
      await widget.store.delete(item, current);
      if (current()) {
        setState(() {
          _items.remove(item);
          _status = 'deleted';
        });
      }
    });
  }

  Future<void> _export(SavedOutput item) => _run((current) async {
    if (!_acceptListedItem(item)) return;
    final title = _t('export');
    await widget.store.validate(item, current);
    if (!current()) return;
    const purpose = 'saved-output-copy';
    final proposed = sanitizeCryptoFallbackFileName(item.name);
    final ToolboxPickerSaveResult result;
    if (Platform.isAndroid) {
      result =
          await const CryptoAndroidDocumentSave(
            writeTimeout: Duration(minutes: 10),
          ).save(
            coordinator: _picker,
            interaction: _picker.begin(purpose: purpose),
            fileName: proposed,
            savedOutput: (
              folder: item.folder.name,
              sourceName: item.name,
              size: item.size,
              modifiedMs: item.modified.millisecondsSinceEpoch,
            ),
            isCurrent: current,
            pickerTimeout: cryptoKeyFilePickerTimeout,
            adoptionTimeout: cryptoKeyFilePickerAdoptionTimeout,
          );
    } else {
      final bytes = await widget.store.readForBytePicker(item, current);
      try {
        if (!current()) return;
        result = await saveCryptoBytesPurposeBound(
          interactionCoordinator: _picker,
          purpose: purpose,
          dialogTitle: title,
          fileName: proposed,
          extension: path.extension(proposed),
          bytes: bytes,
          fallbackSegments: item.folder.segments,
          fallbackFileName: proposed,
          isCurrent: current,
          useAndroidDocumentSave: true,
          allowReplacingSelectedFile: false,
          // A missing system picker cannot be satisfied by a second internal copy.
          localSaveForTesting: ({
            required pickedPath,
            required bytes,
            required cancellationCheckpoint,
          }) async => throw const FileSystemException(),
        );
      } finally {
        wipeCryptoBytes(bytes);
      }
    }
    if (current()) {
      setState(
        () => _status = switch (result.outcome) {
          ToolboxPickerSaveOutcome.cancelledBeforeCommit => 'cancelled',
          ToolboxPickerSaveOutcome.indeterminate => 'uncertain',
          ToolboxPickerSaveOutcome.committed => 'saved',
        },
      );
    }
  }, exporting: true);

  @override
  Widget build(BuildContext context) {
    final query = _query.trim().toLowerCase();
    final filtered = _items
        .where(
          (item) =>
              (_folder == null || _folder == item.folder) &&
              (query.isEmpty || item.name.toLowerCase().contains(query)),
        )
        .take(_visible + 1)
        .toList();
    return CipherVaultToolPage(
      title: _t('title'),
      subtitle: _t('subtitle'),
      appBarActions: [
        IconButton(
          onPressed: _busy ? null : _refresh,
          icon: const Icon(Icons.refresh),
          tooltip: cryptoToolText(context, 'toolbox.crypto.common.refresh'),
        ),
      ],
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          if (_busy) const LinearProgressIndicator(),
          if (_exporting)
            TextButton(
              onPressed: _clear,
              child: Text(MaterialLocalizations.of(context).cancelButtonLabel),
            ),
          if (_incomplete) Text(_t('partial')),
          if (_status != null)
            Semantics(liveRegion: true, child: Text(_t(_status!))),
          if (!_busy && !_incomplete && _items.isEmpty && _status == null)
            Text(_t('empty')),
          if (_items.isNotEmpty) ...[
            CryptoLocalSearch(
              value: _query,
              enabled: !_busy,
              fieldKey: const ValueKey('saved_output_search'),
              onChanged: (text) => setState(() {
                _deleting = null;
                _query = text;
                _visible = 25;
              }),
            ),
            Wrap(
              spacing: 8,
              children: [
                for (final folder in SavedOutputFolder.values)
                  if (folder == _folder ||
                      _items.any((item) => item.folder == folder))
                    FilterChip(
                      label: Text(_t(folder.name)),
                      selected: _folder == folder,
                      onSelected: _busy
                          ? null
                          : (value) => setState(() {
                              _deleting = null;
                              _folder = value ? folder : null;
                              _visible = 25;
                            }),
                    ),
              ],
            ),
            if (filtered.isEmpty) Text(_t('no_match')),
          ],
          for (final item in filtered.take(_visible)) _card(item),
          if (filtered.length > _visible)
            TextButton(
              onPressed: () => setState(() => _visible += 25),
              child: Text(_t('more')),
            ),
        ],
      ),
    );
  }

  Widget _card(SavedOutput item) {
    final canExport = Platform.isAndroid || item.fitsBytePicker;
    final local = MaterialLocalizations.of(context);
    final confirmed = identical(_deleting, item);
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(item.name, style: Theme.of(context).textTheme.titleMedium),
            Text(
              '${_t(item.folder.name)} · ${formatCryptoBytes(item.size)} · ${local.formatShortDate(item.modified.toLocal())} ${local.formatTimeOfDay(TimeOfDay.fromDateTime(item.modified.toLocal()))}',
            ),
            if (!canExport) Text(_t('limit')),
            if (confirmed) Text(_t('confirm')),
            Wrap(
              spacing: 8,
              runSpacing: 6,
              children: [
                if (confirmed) ...[
                  TextButton(
                    onPressed: () => setState(() => _deleting = null),
                    child: Text(local.cancelButtonLabel),
                  ),
                  FilledButton(
                    onPressed: () => _delete(item),
                    child: Text(_t('delete')),
                  ),
                ] else ...[
                  OutlinedButton.icon(
                    onPressed: _busy || !canExport ? null : () => _export(item),
                    icon: const Icon(Icons.save_alt),
                    label: Text(_t('export')),
                  ),
                  TextButton(
                    onPressed: _busy
                        ? null
                        : () => setState(() => _deleting = item),
                    child: Text(_t('delete')),
                  ),
                ],
              ],
            ),
          ],
        ),
      ),
    );
  }
}
